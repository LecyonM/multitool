//! « Ping continu et route (MTR) » : surveille en direct une ou plusieurs cibles (perte, latence, gigue, historique en barres),
//! ou, en mode route, chaque saut du chemin vers une destination pour voir **où** la liaison se dégrade.
//! Trois méthodes : connexion TCP (aucun droit nécessaire), ping système (ICMP, la commande `ping` de la machine)
//! et route (découverte avec `tracert` / `traceroute`, puis ping de chaque saut).
//! Utilise le mode « tableau remplacé en bloc » de l'afficheur en direct.
//! Alertes (seuils, hors ligne) : `alerts.rs`. Disponibilité mensuelle (SLA) : `sla.rs`.

/// Le journal des alertes sert aussi au « Moniteur de performances ».
pub mod alerts;
mod sla;

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, LiveChart, LiveDetail, LiveExport, LiveFeatures, LivePoll, LiveSection, LiveSession, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use self::alerts::{AlertLog, Thresholds};
use self::sla::Sla;
use super::network_diagnostics::traceroute;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(PingMonitor));
}

pub struct PingMonitor;

const MAX_TARGETS: usize = 12;
/// Barres de l'historique affiché dans le tableau.
const SPARK: usize = 30;
/// Mesures gardées par cible pour la courbe du détail (10 minutes à une mesure par seconde).
const TRACE: usize = 600;
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

impl Utility for PingMonitor {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "ping_monitor",
            tr("Ping continu et route (MTR)", "Continuous ping and route (MTR)"),
            tr("Surveille en direct la perte et la latence de plusieurs cibles, ou de chaque saut vers une destination, pour trouver où la liaison se dégrade.", "Watches the loss and latency of several targets live, or of each hop to a destination, to find where the link degrades."),
            "Réseau",
        ).order(40)
        .live(multitool_core::LiveWords::new(
tr("Démarrer le ping", "Start the ping"),
tr("Fermer le ping", "Close the ping"),
tr("Ping en direct", "Live ping"),
tr("Cibles suivies", "Monitored targets"),
tr("Ping arrêté. Les mesures restent consultables.", "Ping stopped. The measurements remain available."),
tr("Ping fermé.", "Ping closed."),
tr("Cette cible n'est plus suivie.", "This target is no longer monitored."),
"ping",
))
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select(
                "method",
                tr("Méthode", "Method"),
                &[
                    ("tcp", tr("Connexion TCP (sans droits particuliers)", "TCP connection (no special rights)")),
                    ("icmp", tr("Ping système (ICMP)", "System ping (ICMP)")),
                    ("route", tr("Route : chaque saut vers la destination (traceroute + ping)", "Route: each hop to the destination (traceroute + ping)")),
                ],
            ),
            Field::textarea("targets", tr("Cibles (une par ligne ou séparées par des virgules ; une seule en mode route)", "Targets (one per line or separated by commas; only one in route mode)"))
                .default_value(json!("1.1.1.1\n8.8.8.8\nwww.wikipedia.org"))
                .placeholder(tr("192.168.1.1\nwww.exemple.com", "192.168.1.1\nwww.example.com")),
            Field::number("port", tr("Port TCP (méthode TCP)", "TCP port (TCP method)")).default_value(json!(443)).range(1.0, 65535.0).optional(),
            Field::number("interval", tr("Intervalle entre deux mesures (secondes)", "Interval between two measurements (seconds)")).default_value(json!(1)).range(0.2, 10.0),
            Field::number("alert_latency", tr("Alerte si la latence dépasse (ms, trois mesures de suite ; vide = pas d'alerte)", "Alert if the latency exceeds (ms, three measurements in a row; empty = no alert)")).range(1.0, 10000.0).placeholder("150").optional().advanced(),
            Field::number("alert_loss", tr("Alerte si la perte dépasse (%, sur les 20 dernières mesures ; vide = pas d'alerte)", "Alert if the loss exceeds (%, over the last 20 measurements; empty = no alert)")).range(1.0, 100.0).placeholder("10").optional().advanced(),
            Field::folder("sla_folder", tr("Dossier du SLA mensuel (fichier ping_sla.json repris à chaque session ; vide = en mémoire seulement)", "Folder of the monthly SLA (ping_sla.json file picked up again at each session; empty = in memory only)")).default_value(json!("")).optional(),
        ]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Err(UtilityError::Failed(tr("Cet outil fonctionne en direct : utilisez « Démarrer le ping ».", "This tool works live: use “Start the ping”.").into()))
    }

    fn start_live(&self, input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        let method = match input.string("method").as_str() {
            "icmp" => Method::Icmp,
            "route" => Method::Route,
            _ => Method::Tcp,
        };
        let targets = parse_targets(&input.string("targets")).map_err(UtilityError::InvalidInput)?;
        if method == Method::Route && targets.len() != 1 {
            return Err(UtilityError::InvalidInput(tr("Le mode route suit une seule destination : gardez une seule cible.", "Route mode follows a single destination: keep a single target.").into()));
        }
        let port = input.number("port").map(|p| p as u16).unwrap_or(443);
        let interval = Duration::from_millis((input.number("interval").unwrap_or(1.0).clamp(0.2, 10.0) * 1000.0) as u64);
        let thresholds = Thresholds { latency_ms: input.number("alert_latency").filter(|v| *v > 0.0), loss_percent: input.number("alert_loss").filter(|v| *v > 0.0) };
        let folder = input.string("sla_folder");
        let sla_dir = (!folder.trim().is_empty()).then(|| PathBuf::from(folder.trim()));
        let sla = Sla::open(sla_dir.as_deref()).map_err(UtilityError::InvalidInput)?;
        Monitor::start_with(method, targets, port, interval, Options { thresholds, sla }).map(|m| m as Arc<dyn LiveSession>).map_err(UtilityError::Failed)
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
            return Err(tf!("« {t} » n'est pas un nom de machine ou une adresse valide.", "“{t}” is not a valid machine name or address."));
        }
        if !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    if out.is_empty() {
        return Err(tr("Saisissez au moins une cible, par exemple 1.1.1.1.", "Enter at least one target, for example 1.1.1.1.").into());
    }
    if out.len() > MAX_TARGETS {
        return Err(tf!("{MAX_TARGETS} cibles au plus.", "{MAX_TARGETS} targets at most."));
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
    /// Dernières mesures (`None` = perdue), la plus récente en dernier : historique en barres et courbe du détail.
    trace: VecDeque<Option<f64>>,
    /// Nom sous lequel la cible est comptée dans le SLA (son libellé, sauf pour les sauts d'une route).
    key: String,
    /// Épisodes d'alerte en cours.
    flags: alerts::Flags,
}

impl Entry {
    pub fn new(label: &str, address: &str) -> Self {
        Entry { label: label.into(), address: address.into(), min: f64::MAX, key: label.into(), ..Entry::default() }
    }

    /// Même cible, comptée dans le SLA sous un autre nom (les sauts d'une route : numéro et adresse).
    fn keyed(mut self, key: String) -> Self {
        self.key = key;
        self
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
        if self.trace.len() == TRACE {
            self.trace.pop_front();
        }
        self.trace.push_back(sample);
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

    /// Libellé de l'état dans la langue choisie (l'état lui-même reste une clé française, comparée plus loin).
    pub fn state_label(&self) -> &'static str {
        match self.state() {
            "Hors ligne" => tr("Hors ligne", "Offline"),
            "Instable" => tr("Instable", "Unstable"),
            "En ligne" => tr("En ligne", "Online"),
            other => other,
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
        let recent = || self.trace.iter().skip(self.trace.len().saturating_sub(SPARK));
        let top = recent().flatten().copied().fold(0.0, f64::max).max(1.0);
        recent()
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
            self.state_label().to_string(),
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
    thresholds: Thresholds,
    alerts: Arc<Mutex<AlertLog>>,
    sla: Arc<Mutex<Sla>>,
}

/// Réglages facultatifs d'une surveillance : seuils d'alerte et suivi du SLA mensuel.
pub struct Options {
    thresholds: Thresholds,
    sla: Sla,
}

impl Monitor {
    /// Démarre la surveillance : une tâche par cible, selon la méthode (TCP, ICMP ou chaque saut d'un chemin découvert). Erreur si la méthode est inutilisable.
    #[cfg(test)]
    pub fn start(method: Method, targets: Vec<String>, port: u16, interval: Duration) -> Result<Arc<Self>, String> {
        Self::start_with(method, targets, port, interval, Options { thresholds: Thresholds::default(), sla: Sla::open(None)? })
    }

    /// Comme [`Monitor::start`], avec des seuils d'alerte et un suivi du SLA mensuel.
    pub fn start_with(method: Method, targets: Vec<String>, port: u16, interval: Duration, options: Options) -> Result<Arc<Self>, String> {
        let monitor = Arc::new(Monitor {
            entries: Arc::new(Mutex::new(Vec::new())),
            running: Arc::new(AtomicBool::new(true)),
            status: Arc::new(Mutex::new(String::new())),
            workers: Arc::new(Mutex::new(Vec::new())),
            interval,
            thresholds: options.thresholds,
            alerts: Arc::new(Mutex::new(AlertLog::default())),
            sla: Arc::new(Mutex::new(options.sla)),
        });
        match method {
            Method::Tcp => {
                for t in &targets {
                    let addr = if t.contains(':') && t.parse::<std::net::IpAddr>().is_err() { t.to_socket_addrs() } else { (t.as_str(), port).to_socket_addrs() }.ok().and_then(|mut a| a.next());
                    let label = if addr.is_some() { t.clone() } else { tf!("{t} (introuvable)", "{t} (not found)") };
                    let shown = addr.map(|a| a.to_string()).unwrap_or_else(|| "—".into());
                    monitor.add_target(Entry::new(&label, &shown), Arc::new(move || tcp_probe(addr)));
                }
            }
            Method::Icmp => {
                if icmp_probe_available().is_none() {
                    return Err(tr("La commande `ping` est introuvable sur cette machine : utilisez la méthode TCP.", "The `ping` command cannot be found on this machine: use the TCP method.").into());
                }
                for t in &targets {
                    let host = t.clone();
                    monitor.add_target(Entry::new(t, t), Arc::new(move || icmp_probe(&host)));
                }
            }
            Method::Route => {
                let host = targets[0].clone();
                let (program, args) = traceroute::command_for(&host).ok_or(tr("Aucune commande de traceroute trouvée sur cette machine (`traceroute` ou `tracepath` à installer) : utilisez la méthode TCP.", "No traceroute command found on this machine (`traceroute` or `tracepath` must be installed): use the TCP method."))?;
                *monitor.status.lock().unwrap() = tf!("Découverte de la route vers {host}…", "Discovering the route to {host}…");
                let m = Arc::clone(&monitor);
                let handle = thread::spawn(move || {
                    let hops = discover_route(program, &args, &m.running);
                    if hops.is_empty() {
                        *m.status.lock().unwrap() = tr("Aucun saut trouvé : la route est introuvable ou bloquée.", "No hop found: the route cannot be found or is blocked.").into();
                        m.running.store(false, Ordering::Relaxed);
                        return;
                    }
                    for (number, address) in hops {
                        match address {
                            Some(a) => {
                                let host = a.clone();
                                m.add_target(Entry::new(&tf!("Saut {number}", "Hop {number}"), &a).keyed(tf!("Saut {number} · {a}", "Hop {number} · {a}")), Arc::new(move || icmp_probe(&host)));
                            }
                            None => m.add_target(Entry::new(&tf!("Saut {number}", "Hop {number}"), tr("pas de réponse", "no reply")), Arc::new(|| None)),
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
        let (alerts, sla, thresholds) = (Arc::clone(&self.alerts), Arc::clone(&self.sla), self.thresholds);
        let handle = thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                let began = Instant::now();
                let sample = probe();
                let recorded = entries.lock().unwrap().get_mut(index).map(|e| {
                    e.record(sample);
                    (e.key.clone(), alerts::evaluate(e, &thresholds))
                });
                if let Some((key, news)) = recorded {
                    sla.lock().unwrap().record(&key, &sla::current_month(), sample);
                    if !news.is_empty() {
                        let time = local_time();
                        let mut log = alerts.lock().unwrap();
                        for text in &news {
                            log.push(&time, text);
                        }
                    }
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

fn column_names() -> [&'static str; 13] {
    [tr("Cible", "Target"), tr("Adresse", "Address"), tr("Envoyés", "Sent"), tr("Reçus", "Received"), tr("Perte", "Loss"), tr("Dernier (ms)", "Last (ms)"), tr("Moyenne (ms)", "Mean (ms)"), tr("Min (ms)", "Min (ms)"), tr("Max (ms)", "Max (ms)"), tr("Gigue (ms)", "Jitter (ms)"), tr("État", "State"), tr("Pannes", "Outages"), tr("Historique", "History")]
}

impl LiveSession for Monitor {
    fn features(&self) -> LiveFeatures {
        LiveFeatures {
            filter_hint: None,
            exports: vec![LiveExport::new("csv", tr("Exporter .csv", "Export .csv"), "csv"), LiveExport::new("sla", tr("Exporter le SLA mensuel .csv", "Export monthly SLA .csv"), "csv")],
            summary: true,
            clear: true,
            follow: false,
            detail: true,
            empty: tr("Démarrage des mesures…", "Starting measurements…").into(),
            select_first: false,
        }
    }

    fn columns(&self) -> Vec<String> {
        // Chaque ligne commence par son numéro : il faut un titre de plus que dans l'export CSV.
        std::iter::once(tr("N°", "No.")).chain(column_names()).map(str::to_string).collect()
    }

    fn poll(&self, cursor: u64, _filter: &str) -> Result<LivePoll, String> {
        let entries = self.snapshot();
        let rows: Vec<Vec<String>> = entries.iter().enumerate().map(|(i, e)| e.row(i + 1)).collect();
        let lossy = entries.iter().filter(|e| e.sent >= 3 && e.loss() >= 5.0).count();
        let offline = entries.iter().filter(|e| e.state() == "Hors ligne").count();
        let mut status = self.status.lock().unwrap().clone();
        if status.is_empty() {
            let total: u64 = entries.iter().map(|e| e.sent).sum();
            status = tf!("{} cible(s), {total} mesure(s)", "{} target(s), {total} measurement(s)", entries.len());
            if offline > 0 {
                status.push_str(&tf!(" · {offline} hors ligne", " · {offline} offline"));
            }
            if lossy > 0 {
                status.push_str(&tf!(" · {lossy} avec perte de paquets", " · {lossy} with packet loss"));
            }
            let active: usize = entries.iter().map(|e| e.flags.active()).sum();
            if active > 0 {
                status.push_str(&tf!(" · ⚠ {active} alerte(s) en cours", " · ⚠ {active} alert(s) ongoing"));
            }
            if let Some(error) = lock(&self.sla).error() {
                status.push_str(&format!(" · {error}"));
            }
        }
        // Le curseur numérote les alertes (le tableau, lui, est remplacé en entier à chaque fois).
        let (alerts, cursor) = lock(&self.alerts).since(cursor);
        let total = rows.len() as u64;
        Ok(LivePoll { rows, cursor, running: self.running.load(Ordering::Relaxed), status, total, snapshot: true, alerts })
    }

    fn detail(&self, id: u64) -> Option<LiveDetail> {
        let entry = self.snapshot().into_iter().nth((id as usize).checked_sub(1)?)?; // les lignes sont numérotées à partir de 1
        let months = lock(&self.sla).months_of(&entry.key);
        Some(self.describe(&entry, &months))
    }

    fn summary(&self, _filter: &str) -> Output {
        let (sla_rows, file, error) = {
            let sla = lock(&self.sla);
            (sla.rows(), sla.file().map(|f| f.display().to_string()), sla.error().map(str::to_string))
        };
        let log = lock(&self.alerts).lines();
        let mut rows = vec![(tr("Alertes déclenchées", "Alerts triggered").to_string(), log.len().to_string())];
        rows.push((tr("Seuil de latence", "Latency threshold").into(), self.thresholds.latency_ms.map(|v| tf!("{v:.0} ms (trois mesures de suite)", "{v:.0} ms (three measurements in a row)")).unwrap_or_else(|| tr("aucun", "none").into())));
        rows.push((tr("Seuil de perte", "Loss threshold").into(), self.thresholds.loss_percent.map(|v| tf!("{v:.0} % (20 dernières mesures)", "{v:.0} % (last 20 measurements)")).unwrap_or_else(|| tr("aucun", "none").into())));
        rows.push((tr("Suivi du SLA", "SLA tracking").into(), file.map(|f| tf!("enregistré dans {f}", "saved in {f}")).unwrap_or_else(|| tr("en mémoire : perdu à la fermeture (choisissez un dossier pour le garder)", "in memory: lost on closing (choose a folder to keep it)").into())));
        if let Some(error) = error {
            rows.push((tr("Problème d'enregistrement", "Saving problem").into(), error));
        }
        let mut grid = Grid::new(&sla::Sla::columns());
        for row in sla_rows {
            grid.push(row);
        }
        let text = if log.is_empty() { tr("Aucune alerte depuis le début de la surveillance.", "No alert since monitoring began.").to_string() } else { tf!("Alertes (heure locale, la plus ancienne en premier) :\n{}", "Alerts (local time, oldest first):\n{}", log.join("\n")) };
        Output::table(rows).with_grid(grid).with_text(text)
    }

    fn export(&self, format: &str, _filter: &str, path: &str) -> Result<String, String> {
        let text = match format {
            "csv" => {
                let mut text = column_names().iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(",") + "\n";
                for (i, e) in self.snapshot().iter().enumerate() {
                    text.push_str(&e.row(i)[1..].iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
                    text.push('\n');
                }
                text
            }
            "sla" => lock(&self.sla).csv(),
            other => return Err(tf!("Format inconnu : {other}", "Unknown format: {other}")),
        };
        fs::write(path, text).map_err(|e| tf!("Écriture impossible : {e}", "Cannot write: {e}"))?;
        Ok(path.to_string())
    }

    /// Remet à zéro le tableau, les courbes et les alertes ; le SLA mensuel n'est pas touché (supprimez son fichier pour le remettre à zéro).
    fn clear(&self) {
        for e in self.entries.lock().unwrap().iter_mut() {
            let (label, address, key) = (e.label.clone(), e.address.clone(), e.key.clone());
            *e = Entry::new(&label, &address).keyed(key);
        }
        lock(&self.alerts).clear();
    }

    fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        let handles: Vec<_> = self.workers.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        lock(&self.sla).save();
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        lock(&self.sla).save();
    }
}

impl Monitor {
    /// Détail d'une cible : état, statistiques, disponibilité par mois et courbe de latence.
    fn describe(&self, e: &Entry, months: &[(String, sla::Counters)]) -> LiveDetail {
        let ms = |v: Option<f64>| v.map(|v| format!("{v:.1} ms")).unwrap_or_else(|| "—".into());
        let mut sections = vec![LiveSection {
            title: tr("Mesures de la session", "Session measurements").into(),
            rows: vec![
                (tr("État", "State").into(), e.state_label().to_string()),
                (tr("Envoyées / reçues", "Sent / received").into(), format!("{} / {}", e.sent, e.received)),
                (tr("Perte", "Loss").into(), format!("{:.1} %", e.loss())),
                (tr("Dernière", "Last").into(), ms(e.last)),
                (tr("Moyenne", "Mean").into(), ms(e.mean())),
                (tr("Minimum / maximum", "Minimum / maximum").into(), if e.received > 0 { format!("{:.1} / {:.1} ms", e.min, e.max) } else { "—".into() }),
                (tr("Gigue", "Jitter").into(), ms(e.jitter())),
                (tr("Pannes (3 pertes de suite ou plus)", "Outages (3 or more losses in a row)").into(), e.outages.to_string()),
            ],
        }];
        if !months.is_empty() {
            sections.push(LiveSection {
                title: tr("Disponibilité par mois (UTC, toutes sessions du dossier choisi)", "Availability per month (UTC, all sessions of the chosen folder)").into(),
                rows: months.iter().map(|(month, c)| (month.clone(), tf!("{:.3} % · {} mesures · {} panne(s)", "{:.3} % · {} measurements · {} outage(s)", c.availability(), c.sent, c.outages))).collect(),
            });
        }
        let known: Vec<f64> = e.trace.iter().flatten().copied().collect();
        let lost = e.trace.len() - known.len();
        let summary = if known.is_empty() {
            tf!("Courbe de latence de {} : aucune réponse sur les {} dernières mesures.", "Latency curve of {}: no answer in the last {} measurements.", e.label, e.trace.len())
        } else {
            let (low, high) = known.iter().fold((f64::MAX, 0.0_f64), |(lo, hi), v| (lo.min(*v), hi.max(*v)));
            tf!("Courbe de latence de {} sur les {} dernières mesures : de {low:.0} à {high:.0} ms, {lost} perdue(s).", "Latency curve of {} over the last {} measurements: from {low:.0} to {high:.0} ms, {lost} lost.", e.label, e.trace.len())
        };
        LiveDetail {
            title: format!("{} ({})", e.label, e.address),
            explain: match e.state() {
                "Hors ligne" => tf!("{} ne répond plus depuis au moins {OUTAGE_AFTER} mesures.", "{} has not answered for at least {OUTAGE_AFTER} measurements.", e.label),
                "Instable" => tf!("{} répond, mais avec des pertes ou une latence irrégulière.", "{} answers, but with losses or irregular latency.", e.label),
                "…" => tr("Aucune mesure pour l'instant.", "No measurement yet.").to_string(),
                _ => tf!("{} répond normalement.", "{} answers normally.", e.label),
            },
            sections,
            hex: String::new(),
            chart: Some(LiveChart { title: tf!("Latence des {} dernières mesures", "Latency of the last {} measurements", e.trace.len()), unit: "ms".into(), points: e.trace.iter().copied().collect(), threshold: self.thresholds.latency_ms, ceiling: None, since: None, summary }),
        }
    }
}

/// Verrou d'un `Mutex` même si un autre fil a paniqué en le tenant (les compteurs restent lisibles).
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Heure locale `HH:MM:SS`, pour le journal des alertes.
fn local_time() -> String {
    jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::system()).strftime("%H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn states_and_columns_follow_the_language() {
        use multitool_core::i18n::{with_lang, Lang};
        let mut entry = Entry::new("a", "a");
        for _ in 0..OUTAGE_AFTER {
            entry.record(None);
        }
        assert_eq!(entry.state(), "Hors ligne", "la clé reste française");
        assert_eq!(with_lang(Lang::En, || entry.state_label()), "Offline");
        assert_eq!(with_lang(Lang::Fr, || entry.state_label()), "Hors ligne");
        assert_eq!(with_lang(Lang::En, column_names)[0], "Target");
        assert_eq!(with_lang(Lang::En, sla::Sla::columns)[0], "Month (UTC)");
    }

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
        assert_eq!(e.sparkline().chars().count(), SPARK);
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
        assert_eq!(lines[0], column_names().join(","));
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

    /// Surveillance dont la cible rend, mesure après mesure, les valeurs du scénario (puis 5 ms indéfiniment).
    fn scripted(script: Vec<Option<f64>>, options: Options) -> Arc<Monitor> {
        let monitor = Monitor::start_with(Method::Tcp, Vec::new(), 443, Duration::from_millis(5), options).unwrap();
        let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        monitor.add_target(Entry::new("cible", "10.0.0.1"), Arc::new(move || script.get(next.fetch_add(1, Ordering::Relaxed)).copied().unwrap_or(Some(5.0))));
        monitor
    }

    fn options(latency: Option<f64>, loss: Option<f64>, dir: Option<&std::path::Path>) -> Options {
        Options { thresholds: Thresholds { latency_ms: latency, loss_percent: loss }, sla: Sla::open(dir).unwrap() }
    }

    fn wait_alerts(monitor: &Monitor, count: usize) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if lock(&monitor.alerts).len() >= count {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("alertes trop lentes : {:?}", lock(&monitor.alerts).lines());
    }

    #[test]
    fn alerts_reach_the_poll_once_and_the_status_counts_the_active_ones() {
        let mut script = vec![Some(10.0), Some(10.0), None, None, None, Some(10.0)];
        script.extend([Some(500.0); 3]);
        let monitor = scripted(script, options(Some(100.0), None, None));
        wait_alerts(&monitor, 3);
        let first = monitor.poll(0, "").unwrap();
        assert_eq!(first.alerts.len(), 3, "{:?}", first.alerts);
        assert!(first.alerts[0].starts_with("⚠ cible est hors ligne"), "{:?}", first.alerts);
        assert_eq!(first.alerts[1], "✔ cible répond de nouveau.");
        assert!(first.alerts[2].starts_with("⚠ cible : latence au-dessus de 100 ms depuis 3 mesures"), "{:?}", first.alerts);
        assert!(first.cursor >= 3);
        assert!(first.snapshot && first.rows.len() == 1);
        assert!(monitor.poll(first.cursor, "").unwrap().alerts.is_empty(), "chaque alerte n'est remise qu'une fois");
        // La cible revient ensuite à 5 ms : l'alerte de latence se termine d'elle-même.
        wait_alerts(&monitor, 4);
        let later = monitor.poll(first.cursor, "").unwrap();
        assert_eq!(later.alerts, vec!["✔ cible : latence revenue sous 100 ms."]);
        assert!(!later.status.contains("alerte(s) en cours"), "{}", later.status);
        monitor.stop();
    }

    #[test]
    fn the_status_shows_alerts_that_are_still_active() {
        // La cible reste muette (400 mesures de 5 ms, soit 2 s) : l'alerte est encore en cours quand on lit l'état.
        let mut script = vec![Some(10.0)];
        script.extend(vec![None; 400]);
        let monitor = scripted(script, options(None, None, None));
        wait_alerts(&monitor, 1);
        let poll = monitor.poll(0, "").unwrap();
        assert!(poll.status.contains("1 hors ligne") && poll.status.contains("⚠ 1 alerte(s) en cours"), "{}", poll.status);
        monitor.stop();
    }

    #[test]
    fn detail_shows_the_chart_the_statistics_and_the_monthly_availability() {
        let monitor = scripted(vec![Some(10.0), Some(20.0), None, Some(40.0)], options(Some(150.0), None, None));
        wait_for(&monitor, 6);
        monitor.stop();
        let detail = monitor.detail(1).expect("détail de la première cible");
        assert_eq!(detail.title, "cible (10.0.0.1)");
        assert!(detail.hex.is_empty());
        let chart = detail.chart.expect("courbe");
        assert_eq!(chart.unit, "ms");
        assert_eq!(chart.threshold, Some(150.0));
        assert_eq!(&chart.points[..4], &[Some(10.0), Some(20.0), None, Some(40.0)]);
        assert!(chart.summary.contains("de 5 à 40 ms") && chart.summary.contains("1 perdue(s)"), "{}", chart.summary);
        let stats = &detail.sections[0];
        assert_eq!(stats.title, "Mesures de la session");
        assert!(stats.rows.iter().any(|(k, v)| k == "Minimum / maximum" && v == "5.0 / 40.0 ms"), "{:?}", stats.rows);
        let months = detail.sections.iter().find(|s| s.title.starts_with("Disponibilité par mois")).expect("section SLA");
        assert_eq!(months.rows[0].0, sla::current_month());
        assert!(months.rows[0].1.contains("mesures") && months.rows[0].1.contains("0 panne(s)"), "{:?}", months.rows);
        assert!(monitor.detail(7).is_none() && monitor.detail(0).is_none(), "cible inconnue");
    }

    #[test]
    fn summary_and_sla_export_list_availability_and_alerts() {
        let dir = std::env::temp_dir().join(format!("mt-ping-sla-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let monitor = scripted(vec![Some(10.0), None, None, None, Some(10.0)], options(None, None, Some(&dir)));
        wait_for(&monitor, 8);
        wait_alerts(&monitor, 2);
        monitor.stop();
        let summary = monitor.summary("");
        let value = |label: &str| summary.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert_eq!(value("Alertes déclenchées").as_deref(), Some("2"));
        assert_eq!(value("Seuil de latence").as_deref(), Some("aucun"));
        assert!(value("Suivi du SLA").unwrap().starts_with("enregistré dans "), "{:?}", value("Suivi du SLA"));
        let grid = summary.grid.expect("tableau SLA");
        assert_eq!(grid.columns[4], "Disponibilité (%)");
        assert_eq!((grid.rows[0][0].as_str(), grid.rows[0][1].as_str()), (sla::current_month().as_str(), "cible"));
        assert!(grid.rows[0][5] == "1", "une panne : {:?}", grid.rows[0]);
        assert!(summary.text.starts_with("Alertes (heure locale") && summary.text.contains("est hors ligne") && summary.text.contains("répond de nouveau"), "{}", summary.text);

        let csv = dir.join("sla.csv");
        monitor.export("sla", "", csv.to_str().unwrap()).unwrap();
        let text = fs::read_to_string(&csv).unwrap();
        assert!(text.starts_with("Mois (UTC),Cible,Mesures,Réponses,Disponibilité (%),Pannes,Latence moyenne (ms)\n"), "{text}");
        assert_eq!(text.lines().count(), 2);
        // L'arrêt a écrit le fichier du SLA, qu'une nouvelle session reprend.
        let reopened = Sla::open(Some(&dir)).unwrap();
        assert_eq!(reopened.months_of("cible")[0].1.outages, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_forgets_alerts_and_curves_but_keeps_the_sla() {
        let monitor = scripted(vec![None, None, None], options(None, None, None));
        wait_alerts(&monitor, 1);
        monitor.stop();
        monitor.clear();
        let poll = monitor.poll(0, "").unwrap();
        assert!(poll.alerts.is_empty() && poll.cursor == 0, "{poll:?}");
        assert_eq!(monitor.snapshot()[0].sent, 0);
        assert!(monitor.detail(1).unwrap().chart.unwrap().points.is_empty());
        assert!(!lock(&monitor.sla).rows().is_empty(), "le SLA mensuel survit à « Vider »");
        assert_eq!(monitor.snapshot()[0].key, "cible");
    }

    #[test]
    fn start_live_reads_thresholds_and_checks_the_sla_folder() {
        let fields: Vec<String> = PingMonitor.fields().into_iter().map(|f| f.id).collect();
        assert!(["alert_latency", "alert_loss", "sla_folder"].iter().all(|id| fields.iter().any(|f| f == id)), "{fields:?}");
        let blocker = std::env::temp_dir().join(format!("mt-ping-blocker-{}", std::process::id()));
        fs::write(&blocker, "x").unwrap();
        let input = Input::new().with("method", "tcp").with("targets", "127.0.0.1:9").with("sla_folder", blocker.join("sous").to_str().unwrap());
        assert!(matches!(PingMonitor.start_live(&input), Err(UtilityError::InvalidInput(m)) if m.contains("Dossier du SLA")));
        let _ = fs::remove_file(&blocker);
        let ok = Input::new().with("method", "tcp").with("targets", "127.0.0.1:9").with("alert_latency", 0.0).with("alert_loss", 20.0);
        let session = PingMonitor.start_live(&ok).expect("démarre sans dossier de SLA");
        let summary = session.summary("");
        assert_eq!(summary.table.iter().find(|e| e.label == "Seuil de latence").map(|e| e.value.as_str()), Some("aucun"), "0 = pas de seuil");
        assert_eq!(summary.table.iter().find(|e| e.label == "Seuil de perte").map(|e| e.value.as_str()), Some("20 % (20 dernières mesures)"));
        session.stop();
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
