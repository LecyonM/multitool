//! « Récepteur syslog » : écoute les messages syslog (UDP et TCP) envoyés par des routeurs, commutateurs, pare-feu, serveurs
//! Linux ou NAS, et les affiche en direct, traduits en français (gravité, origine, programme). Comprend les formats
//! RFC 3164 (historique) et RFC 5424 (moderne). Filtre, synthèse, export `.csv` et `.log`.
//! Le port standard 514 demande les droits administrateur sous Linux et macOS : prenez 5514 sinon.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use multitool_core::{Field, Grid, Input, LiveDetail, LiveExport, LiveFeatures, LivePoll, LiveSection, LiveSession, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(SyslogReceiver));
}

pub struct SyslogReceiver;

const CAPACITY: usize = 50_000;
const POLL_BATCH: usize = 2_000;
const MAX_MESSAGE: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 50;

impl Utility for SyslogReceiver {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "syslog_receiver",
            "Récepteur syslog",
            "Reçoit en direct les journaux (syslog) des routeurs, pare-feu, serveurs et NAS du réseau, avec gravité, origine et filtre.",
            "Réseau",
        ).order(150)
        .live()
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::number("port", "Port d'écoute (UDP et TCP)").default_value(json!(514)).range(1.0, 65535.0).placeholder("514 est le port standard (droits administrateur) ; 5514 sans droits")]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Err(UtilityError::Failed("Cet outil fonctionne en direct : utilisez « Démarrer ».".into()))
    }

    fn start_live(&self, input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        let port = input.number("port").unwrap_or(514.0) as u16;
        if port == 0 {
            return Err(UtilityError::InvalidInput("Port invalide.".into()));
        }
        Receiver::start(port, port).map(|r| r as Arc<dyn LiveSession>).map_err(UtilityError::Failed)
    }
}

const SEVERITIES: [&str; 8] = ["Urgence", "Alerte", "Critique", "Erreur", "Avertissement", "Notice", "Info", "Débogage"];
const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub pri: Option<u8>,
    pub format: &'static str,
    pub timestamp: String,
    pub host: String,
    pub program: String,
    pub pid: String,
    pub text: String,
}

impl Parsed {
    /// Gravité (0 = urgence … 7 = débogage) : les 3 bits de poids faible de la valeur PRI.
    pub fn severity(&self) -> Option<u8> {
        self.pri.map(|p| p & 7)
    }
    /// Origine du message (noyau, mail, authentification…) : la valeur PRI divisée par 8.
    pub fn facility(&self) -> Option<u8> {
        self.pri.map(|p| p >> 3)
    }
    /// Nom français de la gravité, ou « — » si le message n'en indique pas.
    pub fn severity_name(&self) -> &'static str {
        self.severity().map(|s| SEVERITIES[s as usize]).unwrap_or("—")
    }
    /// Nom de l'origine du message, ou « — » si elle est inconnue.
    pub fn facility_name(&self) -> &'static str {
        self.facility().and_then(|f| FACILITIES.get(f as usize).copied()).unwrap_or("—")
    }
}

/// Valeur vide pour le tiret « - » que la RFC 5424 utilise quand un champ est absent.
fn nil(s: &str) -> String {
    if s == "-" { String::new() } else { s.to_string() }
}

/// Décode un message syslog (RFC 3164 ou 5424) ; tout texte illisible est conservé tel quel.
pub fn parse(raw: &str) -> Parsed {
    let raw = raw.trim_end_matches(['\n', '\r', '\0']);
    let mut rest = raw;
    let mut pri = None;
    if let Some(r) = rest.strip_prefix('<') {
        if let Some((n, after)) = r.split_once('>') {
            if let Ok(v) = n.parse::<u16>() {
                if n.len() <= 3 && v <= 191 {
                    pri = Some(v as u8);
                    rest = after;
                }
            }
        }
    }
    // RFC 5424 : « 1 » puis horodatage, hôte, application, pid, msgid, données structurées, message.
    if let Some(r) = rest.strip_prefix("1 ") {
        let mut it = r.splitn(6, ' ');
        if let (Some(ts), Some(host), Some(app), Some(pid), Some(_msgid), Some(tail)) = (it.next(), it.next(), it.next(), it.next(), it.next(), it.next()) {
            let tail = tail.trim_start();
            let message = if let Some(after) = tail.strip_prefix("- ") {
                after
            } else if tail == "-" {
                ""
            } else if tail.starts_with('[') {
                skip_structured_data(tail)
            } else {
                tail
            };
            return Parsed { pri, format: "RFC 5424", timestamp: nil(ts), host: nil(host), program: nil(app), pid: nil(pid), text: message.trim_start_matches('\u{feff}').to_string() };
        }
    }
    // RFC 3164 : « Mmm jj hh:mm:ss hôte étiquette[pid]: message ».
    let b = rest.as_bytes();
    let looks_3164 = rest.len() > 16
        && b[3] == b' '
        && b[6] == b' '
        && b[9] == b':'
        && b[12] == b':'
        && b[15] == b' '
        && ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].contains(&&rest[..3]);
    if looks_3164 {
        let timestamp = rest[..15].to_string();
        let after = &rest[16..];
        let (host, tail) = after.split_once(' ').unwrap_or((after, ""));
        let (tag, message) = match tail.split_once(": ") {
            Some((t, m)) if !t.contains(' ') => (t, m),
            _ => match tail.split_once(':') {
                Some((t, m)) if !t.contains(' ') && !t.is_empty() => (t, m.trim_start()),
                _ => ("", tail),
            },
        };
        let (program, pid) = match tag.split_once('[') {
            Some((p, q)) => (p.to_string(), q.trim_end_matches(']').to_string()),
            None => (tag.to_string(), String::new()),
        };
        return Parsed { pri, format: "RFC 3164", timestamp, host: host.to_string(), program, pid, text: message.to_string() };
    }
    Parsed { pri, format: if pri.is_some() { "syslog sans en-tête" } else { "texte brut" }, timestamp: String::new(), host: String::new(), program: String::new(), pid: String::new(), text: rest.to_string() }
}

/// Saute les groupes `[id param="valeur"]` (les guillemets peuvent contenir `\]`).
fn skip_structured_data(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b'[' {
        let mut quoted = false;
        i += 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if quoted => i += 1,
                b'"' => quoted = !quoted,
                b']' if !quoted => break,
                _ => {}
            }
            i += 1;
        }
        i += 1;
    }
    s.get(i..).unwrap_or("").trim_start()
}

/// Phrase en français qui résume le message : qui l'envoie, sur quelle machine et ce que sa gravité signifie.
fn explain(p: &Parsed, source: &str) -> String {
    let who = if p.program.is_empty() { "un programme non identifié".to_string() } else { format!("le programme « {} »", p.program) };
    let host = if p.host.is_empty() { source.to_string() } else { p.host.clone() };
    let meaning = match p.severity() {
        Some(0..=2) => "grave : une intervention est probablement nécessaire",
        Some(3) => "une erreur s'est produite",
        Some(4) => "un avertissement : à surveiller",
        Some(5) => "un événement notable, sans problème",
        Some(6) => "une information de fonctionnement courant",
        Some(_) => "un message de débogage, utile aux développeurs",
        None => "sans niveau de gravité indiqué",
    };
    format!("Message de {who} sur {host} ({}) : {meaning}.", p.severity_name())
}

#[derive(Debug, Clone)]
struct Msg {
    id: u64,
    received: i64,
    source: String,
    parsed: Parsed,
    raw: String,
}

/// Heure (UTC) au format HH:MM:SS d'un horodatage en secondes.
fn hhmmss(secs: i64) -> String {
    let d = secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", d / 3600, d % 3600 / 60, d % 60)
}

struct Inner {
    msgs: VecDeque<Msg>,
    next_id: u64,
}

struct Store {
    inner: Mutex<Inner>,
}

/// Verrouille un mutex même si une autre tâche a planté en le tenant (les données restent utilisables).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    text: Vec<String>,
    max_severity: Option<u8>,
    host: Vec<String>,
    program: Vec<String>,
    source: Vec<String>,
}

/// Gravité désignée par un mot (français ou anglais, avec ou sans « s » final) ou un chiffre de 0 à 7.
fn severity_from(word: &str) -> Option<u8> {
    let w = word.to_lowercase();
    if let Ok(n) = w.parse::<u8>() {
        return (n <= 7).then_some(n);
    }
    Some(match w.trim_end_matches('s') {
        "urgence" | "emerg" | "emergency" | "panic" => 0,
        "alerte" | "alert" => 1,
        "critique" | "crit" | "critical" => 2,
        "erreur" | "err" | "error" => 3,
        "avertissement" | "warn" | "warning" | "attention" => 4,
        "notice" => 5,
        "info" | "information" => 6,
        "debogage" | "débogage" | "debug" => 7,
        _ => return None,
    })
}

impl Filter {
    /// Lit la saisie du filtre : `gravité:erreur`, `hôte:…`, `programme:…`, `source:…` ; tout autre mot est un texte à retrouver. Erreur si la gravité est inconnue.
    pub fn parse(text: &str) -> Result<Filter, String> {
        let mut f = Filter::default();
        for token in text.split_whitespace() {
            let lower = token.to_lowercase();
            if let Some((key, value)) = lower.split_once(':').filter(|(k, v)| !v.is_empty() && ["gravite", "gravité", "hote", "hôte", "programme", "source"].contains(k)) {
                match key {
                    "gravite" | "gravité" => f.max_severity = Some(severity_from(value).ok_or_else(|| format!("Gravité inconnue « {value} » : essayez erreur, avertissement, info… ou un chiffre de 0 à 7."))?),
                    "hote" | "hôte" => f.host.push(value.to_string()),
                    "programme" => f.program.push(value.to_string()),
                    _ => f.source.push(value.to_string()),
                }
            } else {
                f.text.push(lower);
            }
        }
        Ok(f)
    }

    /// Vrai si le message passe le filtre : gravité au plus égale, et chaque critère retrouvé (sans tenir compte des majuscules).
    fn matches(&self, m: &Msg) -> bool {
        if let Some(max) = self.max_severity {
            // Sans gravité connue, un message ne passe pas un filtre de gravité.
            if m.parsed.severity().is_none_or(|s| s > max) {
                return false;
            }
        }
        let has = |hay: &str, needles: &[String]| needles.iter().all(|n| hay.to_lowercase().contains(n));
        has(&m.parsed.host, &self.host)
            && has(&m.parsed.program, &self.program)
            && has(&m.source, &self.source)
            && self.text.iter().all(|t| m.raw.to_lowercase().contains(t))
    }
}

impl Store {
    /// Ajoute un message reçu (horodaté et décodé) ; le plus ancien est oublié au-delà de la capacité maximale.
    fn push(&self, source: String, raw: String) {
        let received = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let parsed = parse(&raw);
        let mut inner = lock(&self.inner);
        inner.next_id += 1;
        let id = inner.next_id;
        inner.msgs.push_back(Msg { id, received, source, parsed, raw });
        if inner.msgs.len() > CAPACITY {
            inner.msgs.pop_front();
        }
    }

    /// Ligne du tableau pour un message.
    fn row(m: &Msg) -> Vec<String> {
        vec![
            m.id.to_string(),
            hhmmss(m.received),
            m.source.clone(),
            m.parsed.severity_name().to_string(),
            m.parsed.facility_name().to_string(),
            m.parsed.host.clone(),
            if m.parsed.pid.is_empty() { m.parsed.program.clone() } else { format!("{}[{}]", m.parsed.program, m.parsed.pid) },
            m.parsed.text.clone(),
        ]
    }

    fn poll(&self, cursor: u64, filter: &Filter) -> LivePoll {
        let inner = lock(&self.inner);
        let mut poll = LivePoll { cursor, total: inner.msgs.len() as u64, ..LivePoll::default() };
        for m in inner.msgs.iter().filter(|m| m.id > cursor) {
            poll.cursor = m.id;
            if filter.matches(m) {
                poll.rows.push(Store::row(m));
                if poll.rows.len() >= POLL_BATCH {
                    break;
                }
            }
        }
        poll
    }

    /// Copie des messages qui passent le filtre.
    fn selected(&self, filter: &Filter) -> Vec<Msg> {
        lock(&self.inner).msgs.iter().filter(|m| filter.matches(m)).cloned().collect()
    }
}

/// Affichage hexadécimal par lignes de 16 octets, avec la version texte à droite.
fn hexdump(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(i, c)| {
            let hex: Vec<String> = c.iter().map(|b| format!("{b:02x}")).collect();
            let ascii: String = c.iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
            format!("{:04x}  {:<47}  {}", i * 16, hex.join(" "), ascii)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub struct Receiver {
    store: Arc<Store>,
    running: Arc<AtomicBool>,
    udp_port: u16,
    tcp_port: u16,
    workers: Mutex<Vec<JoinHandle<()>>>,
    hint: String,
}

/// Adresses IPv4 de cette machine sur le réseau local, à communiquer aux équipements qui envoient leurs journaux.
fn lan_addresses() -> Vec<String> {
    if_addrs::get_if_addrs()
        .map(|list| list.into_iter().filter(|i| !i.is_loopback()).filter_map(|i| match i.ip() { IpAddr::V4(v) if !v.is_link_local() => Some(v.to_string()), _ => None }).collect())
        .unwrap_or_default()
}

/// Message d'erreur clair quand l'ouverture du port échoue (droits insuffisants, port déjà utilisé…).
fn bind_error(e: &std::io::Error, port: u16, proto: &str) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!("Droits insuffisants pour écouter le port {port} : lancez Multitool en administrateur, ou choisissez un port au-dessus de 1024 (5514 par exemple) et indiquez-le sur vos équipements."),
        std::io::ErrorKind::AddrInUse => format!("Le port {proto} {port} est déjà utilisé (un autre récepteur syslog tourne peut-être) : choisissez un autre port."),
        _ => format!("Écoute impossible sur le port {proto} {port} : {e}"),
    }
}

impl Receiver {
    /// Ouvre les ports UDP et TCP puis lance l'écoute : un récepteur UDP et un accepteur TCP, avec une tâche par connexion (limitée).
    pub fn start(udp_port: u16, tcp_port: u16) -> Result<Arc<Self>, String> {
        let udp = UdpSocket::bind(("0.0.0.0", udp_port)).map_err(|e| bind_error(&e, udp_port, "UDP"))?;
        let udp_port = udp.local_addr().map(|a| a.port()).unwrap_or(udp_port);
        let tcp = TcpListener::bind(("0.0.0.0", if tcp_port == 0 { udp_port } else { tcp_port })).or_else(|e| if tcp_port == 0 { TcpListener::bind(("0.0.0.0", 0)) } else { Err(e) }).map_err(|e| bind_error(&e, tcp_port, "TCP"))?;
        let tcp_port = tcp.local_addr().map(|a| a.port()).unwrap_or(tcp_port);
        udp.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| e.to_string())?;
        tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
        let store = Arc::new(Store { inner: Mutex::new(Inner { msgs: VecDeque::new(), next_id: 0 }) });
        let running = Arc::new(AtomicBool::new(true));
        let addrs = lan_addresses();
        let hint = if addrs.is_empty() { String::new() } else { format!(" · à indiquer sur vos équipements : {}", addrs.join(" ou ")) };
        let mut workers = Vec::new();
        {
            let (store, running) = (Arc::clone(&store), Arc::clone(&running));
            workers.push(thread::spawn(move || {
                let mut buf = vec![0u8; 65_536];
                while running.load(Ordering::Relaxed) {
                    if let Ok((n, from)) = udp.recv_from(&mut buf) {
                        store.push(from.ip().to_string(), String::from_utf8_lossy(&buf[..n.min(MAX_MESSAGE)]).into_owned());
                    }
                }
            }));
        }
        {
            let (store, running) = (Arc::clone(&store), Arc::clone(&running));
            workers.push(thread::spawn(move || {
                let open = Arc::new(AtomicUsize::new(0));
                let mut children: Vec<JoinHandle<()>> = Vec::new();
                while running.load(Ordering::Relaxed) {
                    match tcp.accept() {
                        Ok((stream, from)) => {
                            if open.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                                continue;
                            }
                            open.fetch_add(1, Ordering::Relaxed);
                            let (store, running, open) = (Arc::clone(&store), Arc::clone(&running), Arc::clone(&open));
                            children.push(thread::spawn(move || {
                                read_stream(stream, from, &store, &running);
                                open.fetch_sub(1, Ordering::Relaxed);
                            }));
                            children.retain(|c| !c.is_finished());
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
                        Err(_) => thread::sleep(Duration::from_millis(200)),
                    }
                }
                for c in children {
                    let _ = c.join();
                }
            }));
        }
        Ok(Arc::new(Receiver { store, running, udp_port, tcp_port, workers: Mutex::new(workers), hint }))
    }

    #[cfg(test)]
    pub fn ports(&self) -> (u16, u16) {
        (self.udp_port, self.tcp_port)
    }
}

/// Lit une connexion TCP : messages séparés par un saut de ligne, ou précédés de leur longueur (« 42 <34>… »).
fn read_stream(mut stream: TcpStream, from: SocketAddr, store: &Store, running: &AtomicBool) {
    stream.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let source = from.ip().to_string();
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    while running.load(Ordering::Relaxed) {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                for message in split_frames(&mut pending) {
                    store.push(source.clone(), String::from_utf8_lossy(&message).into_owned());
                }
                if pending.len() > MAX_MESSAGE * 2 {
                    pending.clear(); // flux sans séparateur : on abandonne ce qui s'accumule
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
    if !pending.is_empty() {
        store.push(source, String::from_utf8_lossy(&pending).into_owned());
    }
}

/// Extrait de `pending` tous les messages complets (retirés du tampon).
pub fn split_frames(pending: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        if pending.is_empty() {
            break;
        }
        if pending[0].is_ascii_digit() {
            // Comptage d'octets : « 12 message… »
            let Some(space) = pending.iter().position(|&b| b == b' ') else { break };
            let Ok(len) = std::str::from_utf8(&pending[..space]).unwrap_or("x").parse::<usize>() else {
                // Pas une longueur : on retombe sur le découpage par lignes.
                match take_line(pending) {
                    Some(l) => {
                        if !l.is_empty() {
                            out.push(l);
                        }
                        continue;
                    }
                    None => break,
                }
            };
            if len > MAX_MESSAGE {
                pending.clear();
                break;
            }
            if pending.len() < space + 1 + len {
                break;
            }
            out.push(pending[space + 1..space + 1 + len].to_vec());
            pending.drain(..space + 1 + len);
        } else {
            match take_line(pending) {
                Some(l) => {
                    if !l.is_empty() {
                        out.push(l); // les lignes vides sont ignorées sans bloquer la suite
                    }
                }
                None => break,
            }
        }
    }
    out
}

fn take_line(pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    let pos = pending.iter().position(|&b| b == b'\n')?;
    let mut line: Vec<u8> = pending.drain(..=pos).collect();
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Some(line)
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

impl LiveSession for Receiver {
    fn features(&self) -> LiveFeatures {
        LiveFeatures {
            filter_hint: Some("texte libre, gravite:erreur (erreur et plus grave), hote:nom, programme:nom, source:192.168.1.1".into()),
            exports: vec![LiveExport::new("csv", "Exporter .csv", "csv"), LiveExport::new("log", "Exporter .log", "log")],
            summary: true,
            clear: true,
            follow: true,
            detail: true,
            empty: "En attente de messages syslog : configurez vos équipements pour envoyer leurs journaux à cette machine.".into(),
        }
    }

    fn columns(&self) -> Vec<String> {
        ["Reçu (UTC)", "Source", "Gravité", "Facilité", "Hôte", "Programme", "Message"].iter().map(|s| s.to_string()).collect()
    }

    fn poll(&self, cursor: u64, filter: &str) -> Result<LivePoll, String> {
        let filter = Filter::parse(filter)?;
        let mut poll = self.store.poll(cursor, &filter);
        poll.running = self.running.load(Ordering::Relaxed);
        poll.status = if self.udp_port == self.tcp_port { format!("Écoute sur le port {} (UDP et TCP){} · {} message(s)", self.udp_port, self.hint, poll.total) } else { format!("Écoute UDP {} et TCP {}{} · {} message(s)", self.udp_port, self.tcp_port, self.hint, poll.total) };
        if !poll.running {
            poll.status = format!("Arrêté · {} message(s) conservés", poll.total);
        }
        Ok(poll)
    }

    fn detail(&self, id: u64) -> Option<LiveDetail> {
        let inner = lock(&self.store.inner);
        let m = inner.msgs.iter().find(|m| m.id == id)?;
        let p = &m.parsed;
        let rows = |v: Vec<(&str, String)>| v.into_iter().filter(|(_, x)| !x.is_empty()).map(|(k, x)| (k.to_string(), x)).collect::<Vec<_>>();
        Some(LiveDetail {
            title: format!("Message syslog n° {id}"),
            explain: explain(p, &m.source),
            sections: vec![
                LiveSection { title: "Étiquette (PRI)".into(), rows: rows(vec![("Gravité", match p.severity() { Some(s) => format!("{s} : {}", p.severity_name()), None => String::new() }), ("Facilité", match p.facility() { Some(f) => format!("{f} : {}", p.facility_name()), None => String::new() }), ("Format", p.format.to_string())]) },
                LiveSection { title: "Origine".into(), rows: rows(vec![("Adresse source", m.source.clone()), ("Hôte déclaré", p.host.clone()), ("Programme", p.program.clone()), ("Identifiant de processus", p.pid.clone()), ("Horodatage du message", p.timestamp.clone())]) },
                LiveSection { title: "Contenu".into(), rows: rows(vec![("Message", p.text.clone())]) },
            ],
            hex: hexdump(m.raw.as_bytes()),
        })
    }

    fn summary(&self, filter: &str) -> Output {
        let filter = match Filter::parse(filter) {
            Ok(f) => f,
            Err(e) => return Output::text(e),
        };
        let msgs = self.store.selected(&filter);
        let mut by_severity = [0usize; 8];
        let mut unknown = 0usize;
        let mut sources: BTreeMap<String, (String, usize, Option<u8>)> = BTreeMap::new();
        for m in &msgs {
            match m.parsed.severity() {
                Some(s) => by_severity[s as usize] += 1,
                None => unknown += 1,
            }
            let e = sources.entry(m.source.clone()).or_insert_with(|| (String::new(), 0, None));
            if !m.parsed.host.is_empty() {
                e.0 = m.parsed.host.clone();
            }
            e.1 += 1;
            e.2 = m.parsed.severity().or(e.2);
        }
        let mut rows = vec![("Messages".to_string(), msgs.len().to_string())];
        for (i, n) in by_severity.iter().enumerate() {
            if *n > 0 {
                rows.push((format!("Gravité : {}", SEVERITIES[i]), n.to_string()));
            }
        }
        if unknown > 0 {
            rows.push(("Sans gravité".into(), unknown.to_string()));
        }
        let mut grid = Grid::new(&["Source", "Hôte", "Messages", "Dernière gravité"]);
        let mut list: Vec<_> = sources.into_iter().collect();
        list.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(a.0.cmp(&b.0)));
        for (src, (host, n, sev)) in list.into_iter().take(50) {
            grid.push(vec![src, host, n.to_string(), sev.map(|s| SEVERITIES[s as usize].to_string()).unwrap_or_else(|| "—".into())]);
        }
        Output::table(rows).with_grid(grid)
    }

    fn export(&self, format: &str, filter: &str, path: &str) -> Result<String, String> {
        let msgs = self.store.selected(&Filter::parse(filter)?);
        let text = match format {
            "csv" => {
                let mut t = ["Numéro", "Reçu (UTC)", "Source", "Gravité", "Facilité", "Hôte", "Programme", "Message"].join(",") + "\n";
                for m in &msgs {
                    t.push_str(&Store::row(m).iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
                    t.push('\n');
                }
                t
            }
            "log" => msgs.iter().map(|m| format!("{}\n", m.raw)).collect(),
            other => return Err(format!("Format inconnu : {other}")),
        };
        fs::write(path, text).map_err(|e| format!("Écriture impossible : {e}"))?;
        Ok(path.to_string())
    }

    fn clear(&self) {
        lock(&self.store.inner).msgs.clear();
    }

    fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        let handles: Vec<_> = lock(&self.workers).drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rfc3164_messages_are_decoded() {
        let p = parse("<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed on /dev/pts/8");
        assert_eq!((p.pri, p.severity(), p.facility()), (Some(34), Some(2), Some(4)));
        assert_eq!((p.severity_name(), p.facility_name()), ("Critique", "auth"));
        assert_eq!(p.format, "RFC 3164");
        assert_eq!((p.timestamp.as_str(), p.host.as_str(), p.program.as_str(), p.pid.as_str()), ("Oct 11 22:14:15", "mymachine", "su", "123"));
        assert_eq!(p.text, "'su root' failed on /dev/pts/8");
        let no_pid = parse("<13>Dec  1 03:04:05 routeur kernel: eth0 up");
        assert_eq!((no_pid.program.as_str(), no_pid.pid.as_str(), no_pid.text.as_str()), ("kernel", "", "eth0 up"));
        assert_eq!(no_pid.severity_name(), "Notice");
    }

    #[test]
    fn rfc5424_messages_are_decoded() {
        let p = parse("<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog 111 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"App [x\\]\"] BOMAn application event");
        assert_eq!(p.format, "RFC 5424");
        assert_eq!((p.severity_name(), p.facility_name()), ("Notice", "local4"));
        assert_eq!((p.host.as_str(), p.program.as_str(), p.pid.as_str()), ("mymachine.example.com", "evntslog", "111"));
        assert_eq!(p.timestamp, "2003-10-11T22:14:15.003Z");
        assert_eq!(p.text, "BOMAn application event");
        let nil = parse("<14>1 2024-01-02T03:04:05Z - app - - - message simple");
        assert_eq!((nil.host.as_str(), nil.program.as_str(), nil.pid.as_str(), nil.text.as_str()), ("", "app", "", "message simple"));
        let sd_only = parse("<14>1 2024-01-02T03:04:05Z h a 1 m -");
        assert_eq!(sd_only.text, "");
    }

    #[test]
    fn unstructured_text_is_kept() {
        let p = parse("juste du texte\r\n");
        assert_eq!((p.pri, p.format, p.text.as_str()), (None, "texte brut", "juste du texte"));
        assert_eq!(p.severity_name(), "—");
        let only_pri = parse("<11>quelque chose");
        assert_eq!((only_pri.severity(), only_pri.text.as_str(), only_pri.format), (Some(3), "quelque chose", "syslog sans en-tête"));
        let bad = parse("<999>x");
        assert_eq!(bad.pri, None);
        assert_eq!(parse("").text, "");
        assert_eq!(parse("<34>Oct").text, "Oct");
    }

    #[test]
    fn tcp_frames_are_split_both_ways() {
        let mut buf = b"<14>un\n<14>deux\r\n<14>troi".to_vec();
        let out = split_frames(&mut buf);
        assert_eq!(out, vec![b"<14>un".to_vec(), b"<14>deux".to_vec()]);
        assert_eq!(buf, b"<14>troi");
        let mut counted = b"6 <14>ab12 <14>abcdefgh7 <14>x".to_vec();
        let out = split_frames(&mut counted);
        assert_eq!(out, vec![b"<14>ab".to_vec(), b"<14>abcdefgh".to_vec()]);
        assert_eq!(counted, b"7 <14>x".to_vec(), "message incomplet gardé en attente");
        let mut blanks = b"\n\r\n<14>apres\n".to_vec();
        assert_eq!(split_frames(&mut blanks), vec![b"<14>apres".to_vec()]);
        let mut huge = b"99999999 x".to_vec();
        assert!(split_frames(&mut huge).is_empty());
        assert!(huge.is_empty());
    }

    fn msg(raw: &str, source: &str) -> Msg {
        Msg { id: 1, received: 0, source: source.into(), parsed: parse(raw), raw: raw.into() }
    }

    #[test]
    fn filters_combine_text_severity_and_fields() {
        let err = msg("<27>Oct 11 22:14:15 sw1 sshd[9]: Failed password for root", "10.0.0.5");
        let info = msg("<30>Oct 11 22:14:16 sw2 dhcpd: DHCPACK on 10.0.0.9", "10.0.0.6");
        let plain = msg("pas de niveau", "10.0.0.7");
        let f = |s: &str| Filter::parse(s).unwrap();
        assert!(f("").matches(&err));
        assert!(f("failed").matches(&err) && !f("failed").matches(&info));
        assert!(f("gravite:erreur").matches(&err) && !f("gravite:erreur").matches(&info) && !f("gravite:erreur").matches(&plain));
        assert!(f("gravite:info").matches(&info) && f("gravite:6").matches(&err));
        assert!(f("hote:sw2").matches(&info) && !f("hote:sw2").matches(&err));
        assert!(f("programme:SSHD source:10.0.0.5 failed").matches(&err));
        assert!(f("source:10.0.0.7").matches(&plain));
        assert!(Filter::parse("gravite:bizarre").unwrap_err().contains("Gravité inconnue"));
        assert!(!f("hote:").matches(&err), "« hote: » sans valeur est du texte libre, pas un filtre");
    }

    fn wait_messages(r: &Receiver, n: u64) {
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if r.store.poll(0, &Filter::default()).total >= n {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("messages non reçus : {}", r.store.poll(0, &Filter::default()).total);
    }

    #[test]
    fn udp_and_tcp_messages_are_received_for_real() {
        let r = Receiver::start(0, 0).unwrap();
        let (udp_port, tcp_port) = r.ports();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"<27>Oct 11 22:14:15 sw1 sshd[9]: Failed password", ("127.0.0.1", udp_port)).unwrap();
        let mut tcp = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
        tcp.write_all(b"<14>1 2024-01-02T03:04:05Z nas backup 5 - - Sauvegarde terminee\n").unwrap();
        tcp.write_all(b"<11>Dec  1 03:04:05 pare-feu fw: refus\n").unwrap();
        wait_messages(&r, 3);
        let poll = r.poll(0, "").unwrap();
        assert_eq!(poll.rows.len(), 3);
        assert!(poll.running && !poll.snapshot);
        assert_eq!(poll.cursor, 3);
        assert!(poll.rows.iter().all(|row| row[2] == "127.0.0.1"));
        let ssh = poll.rows.iter().find(|row| row[6] == "sshd[9]").unwrap();
        assert_eq!((ssh[3].as_str(), ssh[4].as_str(), ssh[5].as_str(), ssh[7].as_str()), ("Erreur", "daemon", "sw1", "Failed password"));
        assert!(r.poll(poll.cursor, "").unwrap().rows.is_empty(), "rien de nouveau");
        assert_eq!(r.poll(0, "gravite:erreur").unwrap().rows.len(), 2);
        assert_eq!(r.poll(0, "programme:backup").unwrap().rows.len(), 1);
        assert_eq!(r.poll(u64::MAX, "").unwrap().rows.len(), 0, "curseur énorme (validation du filtre) sans plantage");
        assert!(r.poll(0, "gravite:zzz").is_err());

        let detail = r.detail(ssh[0].parse().unwrap()).unwrap();
        assert!(detail.explain.contains("sshd") && detail.explain.contains("une erreur"), "{}", detail.explain);
        assert!(detail.sections.iter().any(|s| s.title == "Origine" && s.rows.iter().any(|(k, v)| k == "Hôte déclaré" && v == "sw1")));
        assert!(detail.hex.starts_with("0000  3c 32 37 3e"), "{}", detail.hex);

        let summary = r.summary("");
        assert!(summary.table.iter().any(|e| e.label == "Messages" && e.value == "3"));
        assert!(summary.table.iter().any(|e| e.label == "Gravité : Erreur" && e.value == "2"));
        assert_eq!(summary.grid.unwrap().rows[0][..3], ["127.0.0.1", "pare-feu", "3"]);

        let dir = std::env::temp_dir().join(format!("mt-syslog-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("j.csv");
        r.export("csv", "gravite:erreur", csv.to_str().unwrap()).unwrap();
        let text = fs::read_to_string(&csv).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.contains("Failed password"));
        let log = dir.join("j.log");
        r.export("log", "", log.to_str().unwrap()).unwrap();
        assert_eq!(fs::read_to_string(&log).unwrap().lines().count(), 3);
        assert!(r.export("pcap", "", "x").is_err());
        let _ = fs::remove_dir_all(dir);

        r.clear();
        assert_eq!(r.poll(0, "").unwrap().total, 0);
        sender.send_to(b"<14>apres", ("127.0.0.1", udp_port)).unwrap();
        wait_messages(&r, 1);
        assert_eq!(r.poll(0, "").unwrap().rows[0][0], "4", "la numérotation continue après « Vider »");
        r.stop();
        assert!(!r.poll(0, "").unwrap().running);
        assert!(r.poll(0, "").unwrap().status.starts_with("Arrêté"));
    }

    #[test]
    fn a_busy_port_gives_a_readable_error() {
        let first = Receiver::start(0, 0).unwrap();
        let (udp, _) = first.ports();
        let err = Receiver::start(udp, udp).err().expect("le port est pris");
        assert!(err.contains("déjà utilisé"), "{err}");
        first.stop();
    }

    #[test]
    fn memory_is_bounded() {
        let store = Store { inner: Mutex::new(Inner { msgs: VecDeque::new(), next_id: 0 }) };
        for i in 0..(CAPACITY + 10) {
            store.push("s".into(), format!("<14>{i}"));
        }
        let poll = store.poll(0, &Filter::default());
        assert_eq!(poll.total as usize, CAPACITY);
        assert_eq!(poll.rows.len(), POLL_BATCH);
        assert_eq!(poll.rows[0][0], "11", "les plus anciens sont écartés, la numérotation est conservée");
    }

    #[test]
    fn hex_dump_is_formatted() {
        assert_eq!(hexdump(b"AB"), "0000  41 42                                            AB");
        assert_eq!(hhmmss(3661), "01:01:01");
    }
}
