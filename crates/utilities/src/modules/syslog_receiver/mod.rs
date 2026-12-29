//! « Récepteur syslog » : écoute les messages syslog (UDP et TCP) envoyés par des routeurs, commutateurs, pare-feu, serveurs
//! Linux ou NAS, et les affiche en direct, traduits en français (gravité, origine, programme). Comprend les formats
//! RFC 3164 (historique) et RFC 5424 (moderne). Filtre, synthèse, export `.csv` et `.log`.
//! Le port standard 514 demande les droits administrateur sous Linux et macOS : prenez 5514 sinon.
//! Règles d'alerte (mêmes critères que le filtre) et enregistrement dans des fichiers qui tournent : voir `alerts.rs`.

mod alerts;

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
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
            tr("Récepteur syslog", "Syslog receiver"),
            tr("Reçoit en direct les journaux (syslog) des routeurs, pare-feu, serveurs et NAS du réseau, avec gravité, origine et filtre.", "Receives live the logs (syslog) of the routers, firewalls, servers and NAS of the network, with severity, origin and filter."),
            "Réseau",
        ).order(150)
        .live(multitool_core::LiveWords::new(
tr("Démarrer l'écoute", "Start listening"),
tr("Fermer l'écoute", "Close the listener"),
tr("Messages en direct", "Live messages"),
tr("Messages reçus", "Received messages"),
tr("Écoute arrêtée. Les messages restent consultables.", "Listening stopped. The messages remain available."),
tr("Écoute fermée.", "Listener closed."),
tr("Ce message n'est plus en mémoire (trop ancien).", "This message is no longer in memory (too old)."),
"syslog",
))
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::number("port", tr("Port d'écoute (UDP et TCP)", "Listening port (UDP and TCP)")).default_value(json!(514)).range(1.0, 65535.0).placeholder(tr("514 est le port standard (droits administrateur) ; 5514 sans droits", "514 is the standard port (administrator rights); 5514 without rights")),
            Field::textarea("alerts", tr("Règles d'alerte (une par ligne, mêmes critères que le filtre : gravite:erreur, programme:sshd, Failed password…)", "Alert rules (one per line, same criteria as the filter: severity:error, program:sshd, Failed password…)"))
                .placeholder(tr("gravite:erreur\nFailed password\nprogramme:sshd hote:routeur", "severity:error\nFailed password\nprogram:sshd host:router"))
                .optional().advanced(),
            Field::folder("folder", tr("Enregistrer aussi chaque message dans un dossier (journal « syslog.log » qui tourne ; vide = pas d'enregistrement)", "Also save every message in a folder (rotating “syslog.log” log; empty = no saving)")).default_value(json!("")).optional(),
            Field::number("max_mb", tr("Taille d'un fichier journal avant rotation (Mo, 5 fichiers conservés)", "Size of a log file before rotation (MB, 5 files kept)")).default_value(json!(10)).range(1.0, 1000.0).optional().advanced(),
        ]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Err(UtilityError::Failed(tr("Cet outil fonctionne en direct : utilisez « Démarrer l'écoute ».", "This tool works live: use “Start listening”.").into()))
    }

    fn start_live(&self, input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        let port = input.number("port").unwrap_or(514.0) as u16;
        if port == 0 {
            return Err(UtilityError::InvalidInput(tr("Port invalide.", "Invalid port.").into()));
        }
        let rules = alerts::parse_rules(&input.string("alerts")).map_err(UtilityError::InvalidInput)?;
        let folder = input.string("folder");
        let sink = if folder.trim().is_empty() {
            None
        } else {
            let max_bytes = (input.number("max_mb").unwrap_or(10.0).clamp(1.0, 1000.0) * 1_048_576.0) as u64;
            Some(alerts::Sink::open(&PathBuf::from(folder.trim()), max_bytes).map_err(UtilityError::InvalidInput)?)
        };
        Receiver::start_with(port, port, Options { rules, sink }).map(|r| r as Arc<dyn LiveSession>).map_err(UtilityError::Failed)
    }
}

fn severities() -> [&'static str; 8] {
    [tr("Urgence", "Emergency"), tr("Alerte", "Alert"), tr("Critique", "Critical"), tr("Erreur", "Error"), tr("Avertissement", "Warning"), tr("Notice", "Notice"), tr("Info", "Info"), tr("Débogage", "Debug")]
}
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
        self.severity().map(|s| severities()[s as usize]).unwrap_or("—")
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

/// Libellé du format de décodage dans la langue choisie (en interne, le format reste une clé française).
fn format_label(format: &'static str) -> &'static str {
    match format {
        "syslog sans en-tête" => tr("syslog sans en-tête", "syslog without header"),
        "texte brut" => tr("texte brut", "plain text"),
        other => other,
    }
}

/// Phrase en français qui résume le message : qui l'envoie, sur quelle machine et ce que sa gravité signifie.
fn explain(p: &Parsed, source: &str) -> String {
    let who = if p.program.is_empty() { tr("d'un programme non identifié", "an unidentified program").to_string() } else { tf!("du programme « {} »", "the program “{}”", p.program) };
    let host = if p.host.is_empty() { source.to_string() } else { p.host.clone() };
    let meaning = match p.severity() {
        Some(0..=2) => tr("grave : une intervention est probablement nécessaire", "serious: an intervention is probably needed"),
        Some(3) => tr("une erreur s'est produite", "an error occurred"),
        Some(4) => tr("un avertissement : à surveiller", "a warning: worth watching"),
        Some(5) => tr("un événement notable, sans problème", "a notable event, not a problem"),
        Some(6) => tr("une information de fonctionnement courant", "routine operating information"),
        Some(_) => tr("un message de débogage, utile aux développeurs", "a debugging message, useful to developers"),
        None => tr("sans niveau de gravité indiqué", "no severity level given"),
    };
    tf!("Message {who} sur {host} ({}) : {meaning}.", "Message from {who} on {host} ({}): {meaning}.", p.severity_name())
}

#[derive(Debug, Clone)]
struct Msg {
    id: u64,
    received: i64,
    source: String,
    parsed: Parsed,
    raw: String,
    /// Numéros des règles d'alerte déclenchées par ce message.
    alerts: Vec<usize>,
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
    rules: Vec<alerts::Rule>,
    extras: Mutex<Extras>,
}

/// Réglages facultatifs d'une écoute : règles d'alerte et fichier journal.
#[derive(Default)]
pub struct Options {
    rules: Vec<alerts::Rule>,
    sink: Option<alerts::Sink>,
}

/// État des alertes et de l'enregistrement dans un fichier.
#[derive(Default)]
struct Extras {
    /// Messages ayant déclenché chaque règle depuis le début de l'écoute.
    hits: Vec<usize>,
    sink: Option<alerts::Sink>,
    sink_error: Option<String>,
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
            if let Some((key, value)) = lower.split_once(':').filter(|(k, v)| !v.is_empty() && ["gravite", "gravité", "severity", "hote", "hôte", "host", "programme", "program", "source"].contains(k)) {
                match key {
                    "gravite" | "gravité" | "severity" => f.max_severity = Some(severity_from(value).ok_or_else(|| tf!("Gravité inconnue « {value} » : essayez erreur, avertissement, info… ou un chiffre de 0 à 7.", "Unknown severity “{value}”: try error, warning, info… or a number from 0 to 7."))?),
                    "hote" | "hôte" | "host" => f.host.push(value.to_string()),
                    "programme" | "program" => f.program.push(value.to_string()),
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
    fn new(options: Options) -> Store {
        let extras = Extras { hits: vec![0; options.rules.len()], sink: options.sink, sink_error: None };
        Store { inner: Mutex::new(Inner { msgs: VecDeque::new(), next_id: 0 }), rules: options.rules, extras: Mutex::new(extras) }
    }

    fn push(&self, source: String, raw: String) {
        let received = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let parsed = parse(&raw);
        let mut msg = Msg { id: 0, received, source, parsed, raw, alerts: Vec::new() };
        msg.alerts = self.rules.iter().enumerate().filter(|(_, rule)| rule.filter.matches(&msg)).map(|(i, _)| i).collect();
        {
            let mut extras = lock(&self.extras);
            for i in &msg.alerts {
                extras.hits[*i] += 1;
            }
            let written = extras.sink.as_mut().map(|sink| sink.write_line(msg.received, &msg.source, &msg.raw));
            match written {
                Some(Err(e)) => extras.sink_error = Some(e),
                Some(Ok(())) => extras.sink_error = None,
                None => {}
            }
        }
        let mut inner = lock(&self.inner);
        inner.next_id += 1;
        msg.id = inner.next_id;
        inner.msgs.push_back(msg);
        if inner.msgs.len() > CAPACITY {
            inner.msgs.pop_front();
        }
    }

    /// Nombre total d'alertes déclenchées depuis le début de l'écoute et état de l'enregistrement, pour la ligne d'état.
    fn status_extras(&self) -> String {
        let extras = lock(&self.extras);
        let total: usize = extras.hits.iter().sum();
        let mut text = String::new();
        if total > 0 {
            text.push_str(&tf!(" · ⚠ {total} alerte(s)", " · ⚠ {total} alert(s)"));
        }
        if let Some(sink) = &extras.sink {
            text.push_str(&tf!(" · journal : {}", " · log: {}", sink.dir().display()));
        }
        if let Some(error) = &extras.sink_error {
            text.push_str(&format!(" · {error}"));
        }
        text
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
            if m.alerts.is_empty() { m.parsed.text.clone() } else { format!("⚠ {}", m.parsed.text) },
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

/// Adresses IP publiques citées dans le texte des messages, les plus fréquentes d'abord (texte de la synthèse ; vide s'il n'y en a pas).
fn cited_addresses(msgs: &[Msg]) -> String {
    let mut counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
    for m in msgs {
        for (ip, n) in super::ip_geolocation::batch::extract_ips(&m.parsed.text) {
            if super::ip_geolocation::is_public(ip) {
                *counts.entry(ip).or_default() += n;
            }
        }
    }
    let mut list: Vec<(IpAddr, usize)> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if list.is_empty() {
        return String::new();
    }
    let shown = list.iter().take(15).map(|(ip, n)| format!("  {ip}  ×{n}")).collect::<Vec<_>>().join("\n");
    tf!("Adresses IP publiques citées dans les messages (les plus fréquentes) :\n{shown}\n\nPour savoir d'où elles viennent, collez-les dans « Géolocalisation d'une adresse IP » (champ « Plusieurs adresses »).", "Public IP addresses mentioned in the messages (most frequent):\n{shown}\n\nTo find out where they come from, paste them into “IP address geolocation” (“Several addresses” field).")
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
        std::io::ErrorKind::PermissionDenied => tf!("Droits insuffisants pour écouter le port {port} : lancez Multitool en administrateur, ou choisissez un port au-dessus de 1024 (5514 par exemple) et indiquez-le sur vos équipements.", "Not enough rights to listen on port {port}: run Multitool as administrator, or choose a port above 1024 (5514 for example) and give it to your devices."),
        std::io::ErrorKind::AddrInUse => tf!("Le port {proto} {port} est déjà utilisé (un autre récepteur syslog tourne peut-être) : choisissez un autre port.", "The {proto} port {port} is already in use (another syslog receiver may be running): choose another port."),
        _ => tf!("Écoute impossible sur le port {proto} {port} : {e}", "Cannot listen on {proto} port {port}: {e}"),
    }
}

impl Receiver {
    /// Ouvre les ports UDP et TCP puis lance l'écoute : un récepteur UDP et un accepteur TCP, avec une tâche par connexion (limitée).
    #[cfg(test)]
    pub fn start(udp_port: u16, tcp_port: u16) -> Result<Arc<Self>, String> {
        Self::start_with(udp_port, tcp_port, Options::default())
    }

    /// Comme [`Receiver::start`], avec des règles d'alerte et un fichier journal facultatifs.
    pub fn start_with(udp_port: u16, tcp_port: u16, options: Options) -> Result<Arc<Self>, String> {
        let udp = UdpSocket::bind(("0.0.0.0", udp_port)).map_err(|e| bind_error(&e, udp_port, "UDP"))?;
        let udp_port = udp.local_addr().map(|a| a.port()).unwrap_or(udp_port);
        let tcp = TcpListener::bind(("0.0.0.0", if tcp_port == 0 { udp_port } else { tcp_port })).or_else(|e| if tcp_port == 0 { TcpListener::bind(("0.0.0.0", 0)) } else { Err(e) }).map_err(|e| bind_error(&e, tcp_port, "TCP"))?;
        let tcp_port = tcp.local_addr().map(|a| a.port()).unwrap_or(tcp_port);
        udp.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| e.to_string())?;
        tcp.set_nonblocking(true).map_err(|e| e.to_string())?;
        let store = Arc::new(Store::new(options));
        let running = Arc::new(AtomicBool::new(true));
        let addrs = lan_addresses();
        let hint = if addrs.is_empty() { String::new() } else { tf!(" · à indiquer sur vos équipements : {}", " · to give to your devices: {}", addrs.join(" ou ")) };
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

/// Prépare une connexion acceptée : lecture bloquante, avec un délai de 200 ms pour vérifier régulièrement l'arrêt. Sous
/// macOS et les BSD, la connexion acceptée hérite du mode non bloquant de l'écouteur (sous Linux, non) : sans cette remise
/// en mode bloquant, la lecture rendrait la main aussitôt et la boucle tournerait à vide sur un cœur.
fn prepare_stream(stream: &TcpStream) {
    stream.set_nonblocking(false).ok();
    stream.set_read_timeout(Some(Duration::from_millis(200))).ok();
}

/// Lit une connexion TCP : messages séparés par un saut de ligne, ou précédés de leur longueur (« 42 <34>… »).
fn read_stream(mut stream: TcpStream, from: SocketAddr, store: &Store, running: &AtomicBool) {
    prepare_stream(&stream);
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
            filter_hint: Some(tr("texte libre, gravite:erreur (erreur et plus grave), hote:nom, programme:nom, source:192.168.1.1", "free text, severity:error (error and worse), host:name, program:name, source:192.168.1.1").into()),
            exports: vec![LiveExport::new("csv", tr("Exporter .csv", "Export .csv"), "csv"), LiveExport::new("log", tr("Exporter .log", "Export .log"), "log")],
            summary: true,
            clear: true,
            follow: true,
            detail: true,
            empty: tr("En attente de messages syslog : configurez vos équipements pour envoyer leurs journaux à cette machine.", "Waiting for syslog messages: configure your devices to send their logs to this machine.").into(),
            select_first: false,
        }
    }

    fn columns(&self) -> Vec<String> {
        [tr("N°", "No."), tr("Reçu (UTC)", "Received (UTC)"), tr("Source", "Source"), tr("Gravité", "Severity"), tr("Facilité", "Facility"), tr("Hôte", "Host"), tr("Programme", "Program"), tr("Message", "Message")].iter().map(|s| s.to_string()).collect()
    }

    fn poll(&self, cursor: u64, filter: &str) -> Result<LivePoll, String> {
        let filter = Filter::parse(filter)?;
        let mut poll = self.store.poll(cursor, &filter);
        poll.running = self.running.load(Ordering::Relaxed);
        poll.status = if self.udp_port == self.tcp_port { tf!("Écoute sur le port {} (UDP et TCP){} · {} message(s)", "Listening on port {} (UDP and TCP){} · {} message(s)", self.udp_port, self.hint, poll.total) } else { tf!("Écoute UDP {} et TCP {}{} · {} message(s)", "Listening on UDP {} and TCP {}{} · {} message(s)", self.udp_port, self.tcp_port, self.hint, poll.total) };
        if !poll.running {
            poll.status = tf!("Arrêté · {} message(s) conservés", "Stopped · {} message(s) kept", poll.total);
        }
        poll.status.push_str(&self.store.status_extras());
        Ok(poll)
    }

    fn detail(&self, id: u64) -> Option<LiveDetail> {
        let inner = lock(&self.store.inner);
        let m = inner.msgs.iter().find(|m| m.id == id)?;
        let p = &m.parsed;
        let rows = |v: Vec<(&str, String)>| v.into_iter().filter(|(_, x)| !x.is_empty()).map(|(k, x)| (k.to_string(), x)).collect::<Vec<_>>();
        Some(LiveDetail {
            title: tf!("Message syslog n° {id}", "Syslog message no. {id}"),
            explain: if m.alerts.is_empty() {
                explain(p, &m.source)
            } else {
                tf!("{} ⚠ Règle d'alerte déclenchée : {}.", "{} ⚠ Alert rule triggered: {}.", explain(p, &m.source), m.alerts.iter().map(|i| tf!("« {} »", "“{}”", self.store.rules[*i].text)).collect::<Vec<_>>().join(", "))
            },
            sections: vec![
                LiveSection { title: tr("Étiquette (PRI)", "Label (PRI)").into(), rows: rows(vec![(tr("Gravité", "Severity"), match p.severity() { Some(s) => tf!("{s} : {}", "{s}: {}", p.severity_name()), None => String::new() }), (tr("Facilité", "Facility"), match p.facility() { Some(f) => tf!("{f} : {}", "{f}: {}", p.facility_name()), None => String::new() }), (tr("Format", "Format"), format_label(p.format).to_string())]) },
                LiveSection { title: tr("Origine", "Origin").into(), rows: rows(vec![(tr("Adresse source", "Source address"), m.source.clone()), (tr("Hôte déclaré", "Declared host"), p.host.clone()), (tr("Programme", "Program"), p.program.clone()), (tr("Identifiant de processus", "Process ID"), p.pid.clone()), (tr("Horodatage du message", "Message timestamp"), p.timestamp.clone())]) },
                LiveSection { title: tr("Contenu", "Content").into(), rows: rows(vec![(tr("Message", "Message"), p.text.clone())]) },
            ],
            hex: hexdump(m.raw.as_bytes()),
            chart: None,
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
        let mut rule_hits = vec![0usize; self.store.rules.len()];
        for m in &msgs {
            for i in &m.alerts {
                rule_hits[*i] += 1;
            }
        }
        let mut rows = vec![(tr("Messages", "Messages").to_string(), msgs.len().to_string())];
        if !rule_hits.is_empty() {
            rows.push((tr("Alertes déclenchées", "Alerts triggered").to_string(), rule_hits.iter().sum::<usize>().to_string()));
            for (rule, n) in self.store.rules.iter().zip(&rule_hits) {
                rows.push((tf!("Alerte : {}", "Alert: {}", rule.text), n.to_string()));
            }
        }
        for (i, n) in by_severity.iter().enumerate() {
            if *n > 0 {
                rows.push((tf!("Gravité : {}", "Severity: {}", severities()[i]), n.to_string()));
            }
        }
        if unknown > 0 {
            rows.push((tr("Sans gravité", "No severity").into(), unknown.to_string()));
        }
        let mut grid = Grid::new(&[tr("Source", "Source"), tr("Hôte", "Host"), tr("Messages", "Messages"), tr("Dernière gravité", "Last severity")]);
        let mut list: Vec<_> = sources.into_iter().collect();
        list.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(a.0.cmp(&b.0)));
        for (src, (host, n, sev)) in list.into_iter().take(50) {
            grid.push(vec![src, host, n.to_string(), sev.map(|s| severities()[s as usize].to_string()).unwrap_or_else(|| "—".into())]);
        }
        Output::table(rows).with_grid(grid).with_text(cited_addresses(&msgs))
    }

    fn export(&self, format: &str, filter: &str, path: &str) -> Result<String, String> {
        let msgs = self.store.selected(&Filter::parse(filter)?);
        let text = match format {
            "csv" => {
                let mut t = [tr("Numéro", "Number"), tr("Reçu (UTC)", "Received (UTC)"), tr("Source", "Source"), tr("Gravité", "Severity"), tr("Facilité", "Facility"), tr("Hôte", "Host"), tr("Programme", "Program"), tr("Message", "Message"), tr("Alertes", "Alerts")].join(",") + "\n";
                for m in &msgs {
                    let mut cells = Store::row(m);
                    if let Some(last) = cells.last_mut() {
                        *last = m.parsed.text.clone();
                    }
                    cells.push(m.alerts.iter().map(|i| self.store.rules[*i].text.clone()).collect::<Vec<_>>().join(" | "));
                    t.push_str(&cells.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
                    t.push('\n');
                }
                t
            }
            "log" => msgs.iter().map(|m| format!("{}\n", m.raw)).collect(),
            other => return Err(tf!("Format inconnu : {other}", "Unknown format: {other}")),
        };
        fs::write(path, text).map_err(|e| tf!("Écriture impossible : {e}", "Cannot write: {e}"))?;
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
        Msg { id: 1, received: 0, source: source.into(), parsed: parse(raw), raw: raw.into(), alerts: Vec::new() }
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

    #[test]
    fn english_filters_labels_and_explanations_work() {
        use multitool_core::i18n::{with_lang, Lang};
        let err = msg("<27>Oct 11 22:14:15 sw1 sshd[9]: Failed password for root", "10.0.0.5");
        let info = msg("<30>Oct 11 22:14:16 sw2 dhcpd: DHCPACK on 10.0.0.9", "10.0.0.6");
        let f = |s: &str| Filter::parse(s).unwrap();
        assert!(f("severity:error").matches(&err) && !f("severity:error").matches(&info));
        assert!(f("host:sw2").matches(&info) && f("program:sshd").matches(&err));
        with_lang(Lang::En, || {
            assert_eq!(err.parsed.severity_name(), "Error");
            assert!(explain(&err.parsed, "10.0.0.5").starts_with("Message from the program “sshd” on sw1 (Error): an error occurred"));
            assert!(Filter::parse("severity:odd").unwrap_err().contains("Unknown severity"));
            assert_eq!(format_label("texte brut"), "plain text");
        });
        assert_eq!(err.parsed.severity_name(), "Erreur");
    }

    fn wait_messages(r: &Receiver, n: u64) {
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if r.store.poll(0, &Filter::default()).total >= n {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("messages non reçus : {}", r.store.poll(0, &Filter::default()).total);
    }

    #[test]
    fn an_accepted_connection_waits_for_data_even_if_it_inherited_the_non_blocking_mode() {
        use std::io::Read;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap(); // ce que l'héritage donne sous macOS et les BSD
        prepare_stream(&server);
        let start = std::time::Instant::now();
        let err = server.read(&mut [0u8; 8]).unwrap_err();
        assert!(matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut), "{err}");
        assert!(start.elapsed() >= Duration::from_millis(150), "la lecture doit attendre le délai : {:?}", start.elapsed());
        drop(client);
    }

    #[test]
    fn the_summary_sentence_reads_correctly_in_french() {
        let named = parse("<36>Dec 26 08:13:42 nas sshd[415]: Failed password");
        assert!(explain(&named, "10.0.0.5").starts_with("Message du programme « sshd » sur nas (Avertissement) : "), "{}", explain(&named, "10.0.0.5"));
        let unknown = Parsed { program: String::new(), ..named };
        assert!(explain(&unknown, "10.0.0.5").starts_with("Message d'un programme non identifié sur nas"), "{}", explain(&unknown, "10.0.0.5"));
    }

    #[test]
    fn udp_and_tcp_messages_are_received_for_real() {
        let r = Receiver::start(0, 0).unwrap();
        let (udp_port, tcp_port) = r.ports();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"<27>Oct 11 22:14:15 sw1 sshd[9]: Failed password", ("127.0.0.1", udp_port)).unwrap();
        // UDP d'abord, puis TCP : les deux transports arrivent sur des fils différents, l'ordre n'est sûr qu'ainsi
        // (le tableau de synthèse retient l'hôte du dernier message de chaque source).
        wait_messages(&r, 1);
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
        let store = Store::new(Options::default());
        for i in 0..(CAPACITY + 10) {
            store.push("s".into(), format!("<14>{i}"));
        }
        let poll = store.poll(0, &Filter::default());
        assert_eq!(poll.total as usize, CAPACITY);
        assert_eq!(poll.rows.len(), POLL_BATCH);
        assert_eq!(poll.rows[0][0], "11", "les plus anciens sont écartés, la numérotation est conservée");
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-syslog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn column_titles_match_the_cells_of_a_row() {
        let r = Receiver::start(0, 0).unwrap();
        r.store.push("10.0.0.5".into(), "<27>Oct 11 22:14:15 sw1 sshd[9]: Failed password".into());
        let columns = r.columns();
        let poll = r.poll(0, "").unwrap();
        assert_eq!(columns.len(), poll.rows[0].len(), "{columns:?} / {:?}", poll.rows[0]);
        assert_eq!((columns[0].as_str(), columns[7].as_str()), ("N°", "Message"));
        r.stop();
    }

    #[test]
    fn alert_rules_mark_messages_count_hits_and_appear_everywhere() {
        let rules = alerts::parse_rules("gravite:erreur\nFailed password\nprogramme:backup").unwrap();
        let r = Receiver::start_with(0, 0, Options { rules, sink: None }).unwrap();
        let (udp_port, _) = r.ports();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"<27>Oct 11 22:14:15 sw1 sshd[9]: Failed password for root from 203.0.113.9", ("127.0.0.1", udp_port)).unwrap();
        sender.send_to(b"<14>Oct 11 22:14:16 nas backup[5]: Sauvegarde terminee", ("127.0.0.1", udp_port)).unwrap();
        sender.send_to(b"<30>Oct 11 22:14:17 nas cron[1]: tache ok", ("127.0.0.1", udp_port)).unwrap();
        wait_messages(&r, 3);

        let poll = r.poll(0, "").unwrap();
        let ssh = poll.rows.iter().find(|row| row[6] == "sshd[9]").unwrap();
        assert!(ssh[7].starts_with("⚠ Failed password"), "{}", ssh[7]);
        assert!(poll.rows.iter().find(|row| row[6] == "backup[5]").unwrap()[7].starts_with("⚠ "));
        assert!(!poll.rows.iter().find(|row| row[6] == "cron[1]").unwrap()[7].starts_with('⚠'));
        assert!(poll.status.contains("⚠ 3 alerte(s)"), "deux règles pour le premier message, une pour le second : {}", poll.status);

        // Le filtre d'affichage ne change pas le compteur global, mais la synthèse suit le filtre.
        let detail = r.detail(ssh[0].parse().unwrap()).unwrap();
        assert!(detail.explain.contains("Règle d'alerte déclenchée : « gravite:erreur », « Failed password »"), "{}", detail.explain);
        let summary = r.summary("");
        let value = |label: &str| summary.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert_eq!(value("Alertes déclenchées").as_deref(), Some("3"));
        assert_eq!(value("Alerte : gravite:erreur").as_deref(), Some("1"));
        assert_eq!(value("Alerte : programme:backup").as_deref(), Some("1"));
        assert!(!summary.text.contains("203.0.113.9"), "les adresses de documentation ne sont pas publiques");

        let dir = temp_dir("csv");
        fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("j.csv");
        r.export("csv", "", csv.to_str().unwrap()).unwrap();
        let text = fs::read_to_string(&csv).unwrap();
        assert!(text.lines().next().unwrap().ends_with(",Message,Alertes"), "{text}");
        assert!(text.contains("Failed password for root from 203.0.113.9,gravite:erreur | Failed password"), "{text}");
        assert!(!text.contains("⚠"), "le marqueur n'est qu'un affichage : {text}");
        let _ = fs::remove_dir_all(dir);
        r.stop();
    }

    #[test]
    fn messages_are_written_to_rotating_files_and_write_errors_do_not_stop_reception() {
        let dir = temp_dir("sink");
        let sink = alerts::Sink::open(&dir, 1024).unwrap();
        let store = Store::new(Options { rules: Vec::new(), sink: Some(sink) });
        for i in 0..40 {
            store.push("10.0.0.1".into(), format!("<14>Oct 11 22:14:15 h p[1]: ligne {i:02} {}", "y".repeat(80)));
        }
        assert!(dir.join("syslog.log").exists() && dir.join("syslog.1.log").exists(), "rotation faite");
        let current = fs::read_to_string(dir.join("syslog.log")).unwrap();
        assert!(current.lines().last().unwrap().contains("ligne 39"), "{current}");
        assert!(store.status_extras().contains(&format!("journal : {}", dir.display())), "{}", store.status_extras());
        assert_eq!(lock(&store.inner).msgs.len(), 40);

        // Le dossier disparaît (disque retiré…) : l'erreur est signalée, la réception continue.
        fs::remove_dir_all(&dir).unwrap();
        fs::write(&dir, "un fichier prend la place").unwrap();
        for i in 0..40 {
            store.push("10.0.0.1".into(), format!("<14>apres {i} {}", "z".repeat(80)));
        }
        assert_eq!(lock(&store.inner).msgs.len(), 80, "aucun message perdu à l'affichage");
        assert!(store.status_extras().contains("Rotation des journaux impossible"), "{}", store.status_extras());
        let _ = fs::remove_file(&dir);
    }

    #[test]
    fn summary_lists_the_public_addresses_cited_in_messages() {
        let r = Receiver::start(0, 0).unwrap();
        for text in ["<27>Oct 11 sw sshd[9]: Failed password from 8.8.8.8 port 22", "<27>Oct 11 sw sshd[9]: Failed password from 8.8.8.8 port 23 puis 1.1.1.1", "<27>Oct 11 sw sshd[9]: connexion de 192.168.1.5 et 127.0.0.1"] {
            r.store.push("10.0.0.5".into(), text.into());
        }
        let summary = r.summary("");
        let lines: Vec<&str> = summary.text.lines().collect();
        assert!(lines[0].starts_with("Adresses IP publiques citées"), "{}", summary.text);
        assert_eq!((lines[1].trim(), lines[2].trim()), ("8.8.8.8  ×2", "1.1.1.1  ×1"), "{}", summary.text);
        assert!(!summary.text.contains("192.168.1.5") && !summary.text.contains("127.0.0.1"));
        assert!(summary.text.contains("Géolocalisation d'une adresse IP"));
        r.stop();
        let none = Receiver::start(0, 0).unwrap();
        none.store.push("s".into(), "<14>rien a signaler".into());
        assert!(none.summary("").text.is_empty());
        none.stop();
    }

    #[test]
    fn start_live_validates_alert_rules_and_the_journal_folder() {
        let tool = SyslogReceiver;
        let bad_rule = Input::new().with("port", json!(5514)).with("alerts", json!("gravite:nimportequoi"));
        assert!(matches!(tool.start_live(&bad_rule), Err(UtilityError::InvalidInput(m)) if m.contains("Règle d'alerte")));
        let blocker = temp_dir("blocker");
        fs::write(&blocker, "x").unwrap();
        let bad_dir = Input::new().with("port", json!(5514)).with("folder", json!(blocker.join("sous").to_str().unwrap()));
        assert!(matches!(tool.start_live(&bad_dir), Err(UtilityError::InvalidInput(m)) if m.contains("Dossier des journaux")));
        let _ = fs::remove_file(&blocker);
    }

    #[test]
    fn hex_dump_is_formatted() {
        assert_eq!(hexdump(b"AB"), "0000  41 42                                            AB");
        assert_eq!(hhmmss(3661), "01:01:01");
    }
}
