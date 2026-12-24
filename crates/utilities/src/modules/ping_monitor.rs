//! « Ping continu et route (MTR) » : surveille en direct une ou plusieurs cibles (perte, latence, gigue, historique en barres),
//! ou, en mode route, chaque saut du chemin vers une destination pour voir **où** la liaison se dégrade.
//! Trois méthodes : connexion TCP (aucun droit nécessaire), ping système (ICMP, la commande `ping` de la machine)
//! et route (découverte avec `tracert` / `traceroute`, puis ping de chaque saut).
//! Utilise le mode « tableau remplacé en bloc » de l'afficheur en direct.

use std::collections::VecDeque;
use std::fs;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use multitool_core::{Field, Input, LiveDetail, LiveExport, LiveFeatures, LivePoll, LiveSession, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use super::network_diagnostics::traceroute;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(PingMonitor));
}

pub struct PingMonitor;

const MAX_TARGETS: usize = 12;
const HISTORY: usize = 30;
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

impl Utility for PingMonitor {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "ping_monitor",
            "Ping continu et route (MTR)",
            "Surveille en direct la perte et la latence de plusieurs cibles, ou de chaque saut vers une destination, pour trouver où la liaison se dégrade.",
            "Réseau",
        ).order(40)
        .live()
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select(
                "method",
                "Méthode",
                &[
                    ("tcp", "Connexion TCP (sans droits particuliers)"),
                    ("icmp", "Ping système (ICMP)"),
                    ("route", "Route : chaque saut vers la destination (traceroute + ping)"),
                ],
            ),
            Field::textarea("targets", "Cibles (une par ligne ou séparées par des virgules ; une seule en mode route)")
                .default_value(json!("1.1.1.1\n8.8.8.8\nwww.wikipedia.org"))
                .placeholder("192.168.1.1\nwww.exemple.com"),
            Field::number("port", "Port TCP (méthode TCP)").default_value(json!(443)).range(1.0, 65535.0).optional(),
            Field::number("interval", "Intervalle entre deux mesures (secondes)").default_value(json!(1)).range(0.2, 10.0),
        ]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Err(UtilityError::Failed("Cet outil fonctionne en direct : utilisez « Démarrer ».".into()))
    }

    fn start_live(&self, input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        let method = match input.string("method").as_str() {
            "icmp" => Method::Icmp,
            "route" => Method::Route,
            _ => Method::Tcp,
        };
        let targets = parse_targets(&input.string("targets")).map_err(UtilityError::InvalidInput)?;
        if method == Method::Route && targets.len() != 1 {
            return Err(UtilityError::InvalidInput("Le mode route suit une seule destination : gardez une seule cible.".into()));
        }
        let port = input.number("port").map(|p| p as u16).unwrap_or(443);
        let interval = Duration::from_millis((input.number("interval").unwrap_or(1.0).clamp(0.2, 10.0) * 1000.0) as u64);
        Monitor::start(method, targets, port, interval).map(|m| m as Arc<dyn LiveSession>).map_err(UtilityError::Failed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Tcp,
    Icmp,
    Route,
}

/// Une cible par ligne ou séparée par une virgule / un point-virgule ; doublons retirés.
pub fn parse_targets(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for t in text.split(['\n', ',', ';']).map(str::trim).filter(|t| !t.is_empty()) {
        let t = t.trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("");
        let valid = !t.is_empty() && t.len() <= 253 && !t.starts_with('-') && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
        if !valid {
            return Err(format!("« {t} » n'est pas un nom de machine ou une adresse valide."));
        }
        if !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    if out.is_empty() {
        return Err("Saisissez au moins une cible, par exemple 1.1.1.1.".into());
    }
    if out.len() > MAX_TARGETS {
        return Err(format!("{MAX_TARGETS} cibles au plus."));
    }
    Ok(out)
}

/// Durée en ms lue dans la sortie de la commande `ping` (Windows, Linux, macOS, quelle que soit la langue).
/// Une réponse valide contient « ttl » ; les messages « hôte inaccessible » n'en contiennent pas.
pub fn parse_ping_output(output: &str) -> Option<f64> {
    let lower = output.to_lowercase();
    lower.find("ttl")?;
    let bytes = lower.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'=' && b != b'<' {
            continue;
        }
        let rest = lower[i + 1..].trim_start();
        let number: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ',').collect();
        if number.is_empty() {
            continue;
        }
        let after = rest[number.len()..].trim_start();
        if after.starts_with("ms") {
            let value = number.replace(',', ".").parse::<f64>().ok()?;
            return Some(if b == b'<' { 0.5 } else { value }); // « <1ms » : on retient une demi-milliseconde
        }
    }
    None
}

/// Commande `ping` du système : un seul paquet, avec une attente maximale d'une seconde (l'option diffère selon Windows, macOS et Linux).
fn ping_command(host: &str) -> (String, Vec<String>) {
    if cfg!(windows) {
        ("ping".into(), vec!["-n".into(), "1".into(), "-w".into(), "1000".into(), host.into()])
    } else if cfg!(target_os = "macos") {
        ("ping".into(), vec!["-c".into(), "1".into(), "-W".into(), "1000".into(), host.into()])
    } else {
        ("ping".into(), vec!["-c".into(), "1".into(), "-W".into(), "1".into(), host.into()])
    }
}

/// Mesure ICMP : lance un `ping` et renvoie le temps de réponse en millisecondes, ou `None` si la cible ne répond pas.
fn icmp_probe(host: &str) -> Option<f64> {
    let (program, args) = ping_command(host);
    let mut command = multitool_core::hidden_command(program);
    command.args(&args).stdout(Stdio::piped()).stderr(Stdio::null()).stdin(Stdio::null());
    let output = command.output().ok()?;
    parse_ping_output(&String::from_utf8_lossy(&output.stdout))
}

/// Mesure TCP : temps d'établissement d'une connexion en millisecondes, ou `None` si elle échoue ou si l'adresse est introuvable.
fn tcp_probe(addr: Option<SocketAddr>) -> Option<f64> {
    let addr = addr?;
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).ok().map(|_| start.elapsed().as_secs_f64() * 1000.0)
}

#[derive(Debug, Clone, Default)]
pub struct Entry {
    pub label: String,
    pub address: String,
    pub sent: u64,
    pub received: u64,
    pub last: Option<f64>,
    pub min: f64,
    pub max: f64,
    pub sum: f64,
    jitter_sum: f64,
    jitter_n: u64,
    prev: Option<f64>,
    /// Pertes consécutives en cours et nombre de pannes (3 pertes d'affilée ou plus) déjà vues.
    lost_in_a_row: u64,
    outages: u64,
    history: VecDeque<Option<f64>>,
}

impl Entry {
    pub fn new(label: &str, address: &str) -> Self {
        Entry { label: label.into(), address: address.into(), min: f64::MAX, ..Entry::default() }
    }

    /// Enregistre une mesure (`None` = perdue) : compteurs, minimum, maximum, gigue (écart avec la mesure précédente), pertes d'affilée, pannes et historique.
    pub fn record(&mut self, sample: Option<f64>) {
        self.sent += 1;
        self.last = sample;
        if sample.is_none() {
            self.lost_in_a_row += 1;
            if self.lost_in_a_row == OUTAGE_AFTER {
                self.outages += 1;
            }
        } else {
            self.lost_in_a_row = 0;
        }
        if let Some(v) = sample {
            self.received += 1;
            self.sum += v;
            self.min = self.min.min(v);
            self.max = self.max.max(v);
            if let Some(p) = self.prev {
                self.jitter_sum += (v - p).abs();
                self.jitter_n += 1;
            }
            self.prev = Some(v);
        }
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(sample);
    }

    /// « En ligne », « Instable » (pertes ≥ 5 % ou gigue forte) ou « Hors ligne » (3 pertes d'affilée ou plus en ce moment).
    pub fn state(&self) -> &'static str {
        if self.sent == 0 {
            "…"
        } else if self.lost_in_a_row >= OUTAGE_AFTER {
            "Hors ligne"
        } else if self.sent >= 5 && (self.loss() >= 5.0 || self.jitter().zip(self.mean()).is_some_and(|(j, m)| j > m.max(20.0))) {
            "Instable"
        } else {
            "En ligne"
        }
    }

    /// Pourcentage de mesures perdues.
    pub fn loss(&self) -> f64 {
        if self.sent == 0 { 0.0 } else { (self.sent - self.received) as f64 * 100.0 / self.sent as f64 }
    }

    /// Latence moyenne en millisecondes, ou `None` sans aucune réponse.
    pub fn mean(&self) -> Option<f64> {
        (self.received > 0).then(|| self.sum / self.received as f64)
    }

    /// Gigue moyenne (écart moyen entre deux mesures consécutives), ou `None` s'il y a moins de deux réponses.
    pub fn jitter(&self) -> Option<f64> {
        (self.jitter_n > 0).then(|| self.jitter_sum / self.jitter_n as f64)
    }

    /// Barres proportionnelles à la latence ; « ✕ » pour une mesure perdue.
    pub fn sparkline(&self) -> String {
        const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        let top = self.history.iter().flatten().copied().fold(0.0, f64::max).max(1.0);
        self.history
            .iter()
            .map(|s| match s {
                None => '✕',
                Some(v) => BARS[(((v / top) * 7.0).round() as usize).min(7)],
            })
            .collect()
    }

    /// Ligne du tableau pour cette cible, numérotée `id`.
    fn row(&self, id: usize) -> Vec<String> {
        let ms = |v: Option<f64>| v.map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into());
        vec![
            id.to_string(),
            self.label.clone(),
            self.address.clone(),
            self.sent.to_string(),
            self.received.to_string(),
            format!("{:.0} %", self.loss()),
            ms(self.last),
            ms(self.mean()),
            ms((self.received > 0).then_some(self.min)),
            ms((self.received > 0).then_some(self.max)),
            ms(self.jitter()),
            self.state().to_string(),
            self.outages.to_string(),
            self.sparkline(),
        ]
    }
}

type Probe = Arc<dyn Fn() -> Option<f64> + Send + Sync>;

pub struct Monitor {
    entries: Arc<Mutex<Vec<Entry>>>,
    running: Arc<AtomicBool>,
    status: Arc<Mutex<String>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    interval: Duration,
}

impl Monitor {
    /// Démarre la surveillance : une tâche par cible, selon la méthode (TCP, ICMP ou chaque saut d'un chemin découvert). Erreur si la méthode est inutilisable.
    pub fn start(method: Method, targets: Vec<String>, port: u16, interval: Duration) -> Result<Arc<Self>, String> {
        let monitor = Arc::new(Monitor {
            entries: Arc::new(Mutex::new(Vec::new())),
            running: Arc::new(AtomicBool::new(true)),
            status: Arc::new(Mutex::new(String::new())),
            workers: Arc::new(Mutex::new(Vec::new())),
            interval,
        });
        match method {
            Method::Tcp => {
                for t in &targets {
                    let addr = if t.contains(':') && t.parse::<std::net::IpAddr>().is_err() { t.to_socket_addrs() } else { (t.as_str(), port).to_socket_addrs() }.ok().and_then(|mut a| a.next());
                    let label = if addr.is_some() { t.clone() } else { format!("{t} (introuvable)") };
                    let shown = addr.map(|a| a.to_string()).unwrap_or_else(|| "—".into());
                    monitor.add_target(Entry::new(&label, &shown), Arc::new(move || tcp_probe(addr)));
                }
            }
            Method::Icmp => {
                if icmp_probe_available().is_none() {
                    return Err("La commande `ping` est introuvable sur cette machine : utilisez la méthode TCP.".into());
                }
                for t in &targets {
                    let host = t.clone();
                    monitor.add_target(Entry::new(t, t), Arc::new(move || icmp_probe(&host)));
                }
            }
            Method::Route => {
                let host = targets[0].clone();
                let (program, args) = traceroute::command_for(&host).ok_or("Aucune commande de traceroute trouvée sur cette machine (`traceroute` ou `tracepath` à installer) : utilisez la méthode TCP.")?;
                *monitor.status.lock().unwrap() = format!("Découverte de la route vers {host}…");
                let m = Arc::clone(&monitor);
                let handle = thread::spawn(move || {
                    let hops = discover_route(program, &args, &m.running);
                    if hops.is_empty() {
                        *m.status.lock().unwrap() = "Aucun saut trouvé : la route est introuvable ou bloquée.".into();
                        m.running.store(false, Ordering::Relaxed);
                        return;
                    }
                    for (number, address) in hops {
                        match address {
                            Some(a) => {
                                let host = a.clone();
                                m.add_target(Entry::new(&format!("Saut {number}"), &a), Arc::new(move || icmp_probe(&host)));
                            }
                            None => m.add_target(Entry::new(&format!("Saut {number}"), "pas de réponse"), Arc::new(|| None)),
                        }
                    }
                    *m.status.lock().unwrap() = String::new();
                });
                monitor.workers.lock().unwrap().push(handle);
            }
        }
        Ok(monitor)
    }

    /// Ajoute une cible et lance sa tâche de mesure, qui répète la sonde à chaque intervalle jusqu'à l'arrêt.
    fn add_target(self: &Arc<Self>, entry: Entry, probe: Probe) {
        let index = {
            let mut e = self.entries.lock().unwrap();
            e.push(entry);
            e.len() - 1
        };
        let (entries, running, interval) = (Arc::clone(&self.entries), Arc::clone(&self.running), self.interval);
        let handle = thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                let began = Instant::now();
                let sample = probe();
                if let Some(e) = entries.lock().unwrap().get_mut(index) {
                    e.record(sample);
                }
                while began.elapsed() < interval && running.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        });
        self.workers.lock().unwrap().push(handle);
    }

    /// Copie de l'état de toutes les cibles à cet instant.
    fn snapshot(&self) -> Vec<Entry> {
        self.entries.lock().unwrap().clone()
    }
}

/// Vérifie que la commande `ping` existe sur cette machine.
fn icmp_probe_available() -> Option<()> {
    multitool_core::hidden_command("ping").arg(if cfg!(windows) { "/?" } else { "-V" }).stdout(Stdio::null()).stderr(Stdio::null()).status().ok().map(|_| ())
}

/// Découvre les sauts du chemin avec `traceroute` (ou `tracert`) et renvoie leur numéro et leur adresse ; interrompu proprement à l'arrêt.
fn discover_route(program: &str, args: &[String], running: &AtomicBool) -> Vec<(usize, Option<String>)> {
    use std::io::{BufRead, BufReader};
    let mut command = multitool_core::hidden_command(program);
    command.args(args).stdout(Stdio::piped()).stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else { return Vec::new() };
    let mut hops: Vec<(usize, Option<String>)> = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        for line in BufReader::new(stdout).split(b'\n').map_while(Result::ok) {
            if !running.load(Ordering::Relaxed) {
                let _ = child.kill();
                break;
            }
            if let Some(hop) = traceroute::parse_hop(&String::from_utf8_lossy(&line)) {
                if !hops.iter().any(|(n, _)| *n == hop.number) {
                    hops.push((hop.number, hop.address));
                }
            }
        }
    }
    let _ = child.wait();
    hops
}

/// Protège une cellule pour le CSV (guillemets si elle contient une virgule, un point-virgule, un guillemet ou un saut de ligne).
fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', ';']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

/// Nombre de pertes d'affilée à partir duquel on parle de panne.
const OUTAGE_AFTER: u64 = 3;

const COLUMNS: [&str; 13] = ["Cible", "Adresse", "Envoyés", "Reçus", "Perte", "Dernier (ms)", "Moyenne (ms)", "Min (ms)", "Max (ms)", "Gigue (ms)", "État", "Pannes", "Historique"];

impl LiveSession for Monitor {
    fn features(&self) -> LiveFeatures {
        LiveFeatures {
            filter_hint: None,
            exports: vec![LiveExport::new("csv", "Exporter .csv", "csv")],
            summary: false,
            clear: true,
            follow: false,
            detail: false,
            empty: "Démarrage des mesures…".into(),
        }
    }

    fn columns(&self) -> Vec<String> {
        // Chaque ligne commence par son numéro : il faut un titre de plus que dans l'export CSV.
        std::iter::once("N°").chain(COLUMNS).map(str::to_string).collect()
    }

    fn poll(&self, _cursor: u64, _filter: &str) -> Result<LivePoll, String> {
        let entries = self.snapshot();
        let rows: Vec<Vec<String>> = entries.iter().enumerate().map(|(i, e)| e.row(i)).collect();
        let lossy = entries.iter().filter(|e| e.sent >= 3 && e.loss() >= 5.0).count();
        let offline = entries.iter().filter(|e| e.state() == "Hors ligne").count();
        let mut status = self.status.lock().unwrap().clone();
        if status.is_empty() {
            let total: u64 = entries.iter().map(|e| e.sent).sum();
            status = format!("{} cible(s), {total} mesure(s)", entries.len());
            if offline > 0 {
                status.push_str(&format!(" · {offline} hors ligne"));
            }
            if lossy > 0 {
                status.push_str(&format!(" · {lossy} avec perte de paquets"));
            }
        }
        let total = rows.len() as u64;
        Ok(LivePoll { rows, cursor: total, running: self.running.load(Ordering::Relaxed), status, total, snapshot: true })
    }

    fn detail(&self, _id: u64) -> Option<LiveDetail> {
        None
    }

    fn summary(&self, _filter: &str) -> Output {
        Output::text("Pas de synthèse pour cet outil : le tableau est déjà un récapitulatif.")
    }

    fn export(&self, format: &str, _filter: &str, path: &str) -> Result<String, String> {
        if format != "csv" {
            return Err(format!("Format inconnu : {format}"));
        }
        let mut text = COLUMNS.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(",") + "\n";
        for (i, e) in self.snapshot().iter().enumerate() {
            text.push_str(&e.row(i)[1..].iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
            text.push('\n');
        }
        fs::write(path, text).map_err(|e| format!("Écriture impossible : {e}"))?;
        Ok(path.to_string())
    }

    fn clear(&self) {
        for e in self.entries.lock().unwrap().iter_mut() {
            let (label, address) = (e.label.clone(), e.address.clone());
            *e = Entry::new(&label, &address);
        }
    }

    fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        let handles: Vec<_> = self.workers.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn targets_are_parsed_and_checked() {
        assert_eq!(parse_targets("1.1.1.1\n8.8.8.8, www.exemple.com;1.1.1.1").unwrap(), vec!["1.1.1.1", "8.8.8.8", "www.exemple.com"]);
        assert_eq!(parse_targets("https://exemple.com/page").unwrap(), vec!["exemple.com"]);
        assert!(parse_targets("  \n ").is_err());
        assert!(parse_targets("-oProxyCommand=x").is_err());
        assert!(parse_targets("a b").is_err());
        let many = (1..=13).map(|i| format!("10.0.0.{i}")).collect::<Vec<_>>().join("\n");
        assert!(parse_targets(&many).is_err());
    }

    #[test]
    fn ping_output_is_read_in_every_system_and_language() {
        assert_eq!(parse_ping_output("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.4 ms"), Some(12.4));
        assert_eq!(parse_ping_output("Reply from 8.8.8.8: bytes=32 time=14ms TTL=117"), Some(14.0));
        assert_eq!(parse_ping_output("Réponse de 8.8.8.8 : octets=32 temps=9 ms TTL=117"), Some(9.0));
        assert_eq!(parse_ping_output("Réponse de 192.168.1.1 : octets=32 temps<1ms TTL=64"), Some(0.5));
        assert_eq!(parse_ping_output("64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=0,512 ms"), Some(0.512));
        assert_eq!(parse_ping_output("Reply from 192.168.1.5: Destination host unreachable."), None);
        assert_eq!(parse_ping_output("Request timed out."), None);
        assert_eq!(parse_ping_output("Délai d'attente de la demande dépassé."), None);
        assert_eq!(parse_ping_output(""), None);
    }

    #[test]
    fn statistics_follow_the_samples() {
        let mut e = Entry::new("x", "1.2.3.4");
        for s in [Some(10.0), Some(20.0), None, Some(30.0)] {
            e.record(s);
        }
        assert_eq!((e.sent, e.received), (4, 3));
        assert_eq!(e.loss(), 25.0);
        assert_eq!(e.mean(), Some(20.0));
        assert_eq!((e.min, e.max), (10.0, 30.0));
        assert_eq!(e.last, Some(30.0));
        assert_eq!(e.jitter(), Some(10.0));
        let row = e.row(3);
        assert_eq!(row[0], "3");
        assert_eq!(row[5], "25 %");
        assert_eq!(row[6], "30.0");
        assert_eq!(e.sparkline().chars().count(), 4);
        assert_eq!(e.sparkline().chars().nth(2), Some('✕'));
        assert_eq!(e.sparkline().chars().last(), Some('█'));
    }

    #[test]
    fn an_entry_without_replies_shows_dashes() {
        let mut e = Entry::new("x", "y");
        e.record(None);
        e.record(None);
        let row = e.row(0);
        assert_eq!(row[5], "100 %");
        assert_eq!(&row[6..11], &["—", "—", "—", "—", "—"]);
        assert_eq!(row[13], "✕✕");
    }

    #[test]
    fn history_is_bounded() {
        let mut e = Entry::new("x", "y");
        for i in 0..100 {
            e.record(Some(i as f64));
        }
        assert_eq!(e.sparkline().chars().count(), HISTORY);
        assert_eq!(e.sent, 100);
    }

    fn wait_for(monitor: &Monitor, min_sent: u64) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            let s = monitor.snapshot();
            if !s.is_empty() && s.iter().all(|e| e.sent >= min_sent) {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("mesures trop lentes : {:?}", monitor.snapshot());
    }

    #[test]
    fn tcp_monitoring_measures_a_live_port_and_a_dead_one() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let alive = listener.local_addr().unwrap().port();
        thread::spawn(move || while listener.accept().is_ok() {});
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let monitor = Monitor::start(Method::Tcp, vec![format!("127.0.0.1:{alive}"), format!("127.0.0.1:{dead}")], 443, Duration::from_millis(200)).unwrap();
        wait_for(&monitor, 3);
        let poll = monitor.poll(0, "").unwrap();
        assert!(poll.snapshot && poll.running);
        assert_eq!(poll.rows.len(), 2);
        assert_eq!(poll.rows[0][5], "0 %", "{:?}", poll.rows[0]);
        assert_eq!(poll.rows[1][5], "100 %", "{:?}", poll.rows[1]);
        assert!(poll.status.contains("2 cible(s)") && poll.status.contains("1 avec perte"), "{}", poll.status);
        monitor.stop();
        let after = monitor.poll(0, "").unwrap();
        assert!(!after.running);
        let sent = monitor.snapshot()[0].sent;
        thread::sleep(Duration::from_millis(300));
        assert_eq!(monitor.snapshot()[0].sent, sent, "plus aucune mesure après l'arrêt");
    }

    #[test]
    fn an_unresolvable_target_is_listed_and_lost() {
        let monitor = Monitor::start(Method::Tcp, vec!["nom-qui-n-existe-pas.invalid".into()], 443, Duration::from_millis(200)).unwrap();
        wait_for(&monitor, 2);
        let row = monitor.poll(0, "").unwrap().rows.remove(0);
        monitor.stop();
        assert!(row[1].contains("introuvable"), "{row:?}");
        assert_eq!(row[5], "100 %");
    }

    #[test]
    fn clearing_resets_counters_but_keeps_targets() {
        let monitor = Monitor::start(Method::Tcp, vec!["127.0.0.1:9".into()], 443, Duration::from_millis(200)).unwrap();
        wait_for(&monitor, 2);
        monitor.stop();
        monitor.clear();
        let e = monitor.snapshot();
        assert_eq!((e.len(), e[0].sent), (1, 0));
    }

    #[test]
    fn export_writes_a_csv_with_quoted_fields() {
        let monitor = Monitor::start(Method::Tcp, vec!["127.0.0.1:9".into()], 443, Duration::from_millis(200)).unwrap();
        wait_for(&monitor, 2);
        monitor.stop();
        let dir = std::env::temp_dir().join(format!("mt-ping-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ping.csv");
        monitor.export("csv", "", path.to_str().unwrap()).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], COLUMNS.join(","));
        assert!(lines[1].starts_with("127.0.0.1:9,127.0.0.1:9,"), "{}", lines[1]);
        assert!(monitor.export("pcap", "", "x").is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn route_mode_requires_a_single_target() {
        let input = Input::new().with("method", "route").with("targets", "1.1.1.1\n8.8.8.8");
        assert!(matches!(PingMonitor.start_live(&input), Err(UtilityError::InvalidInput(_))));
    }

    #[test]
    fn sessions_never_outlive_a_dropped_monitor() {
        let monitor = Monitor::start(Method::Tcp, vec!["127.0.0.1:9".into()], 443, Duration::from_millis(200)).unwrap();
        let running = Arc::clone(&monitor.running);
        // Les fils gardent des références aux données, pas au moniteur : l'abandon seul doit les arrêter.
        drop(monitor);
        assert!(!running.load(Ordering::Relaxed));
    }

    #[test]
    fn every_row_has_one_cell_per_column() {
        let monitor = Monitor::start(Method::Tcp, vec!["127.0.0.1:9".into()], 443, Duration::from_millis(200)).unwrap();
        let poll = monitor.poll(0, "").unwrap();
        assert_eq!(monitor.columns().len(), poll.rows[0].len(), "titres et cellules alignés");
    }

    #[test]
    fn outages_and_state_follow_consecutive_losses() {
        let mut e = Entry::new("x", "y");
        assert_eq!(e.state(), "…");
        for _ in 0..6 {
            e.record(Some(10.0));
        }
        assert_eq!(e.state(), "En ligne");
        e.record(None);
        e.record(None);
        assert_eq!(e.outages, 0);
        e.record(None);
        assert_eq!((e.outages, e.state()), (1, "Hors ligne"));
        e.record(None);
        assert_eq!(e.outages, 1, "une panne qui dure ne compte qu'une fois");
        e.record(Some(10.0));
        assert_ne!(e.state(), "Hors ligne");
        for _ in 0..3 {
            e.record(None);
        }
        assert_eq!(e.outages, 2);
        let row = e.row(0);
        assert_eq!(row[row.len() - 2], "2", "Pannes juste avant l'historique, qui reste la dernière colonne");
    }
}
