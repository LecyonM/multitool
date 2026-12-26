//! Journaux d'accès web au format « common » ou « combined » (Apache, nginx) : lecture d'une ligne, statistiques, détection des sondes.

use std::collections::HashMap;

use super::counter::{Counter, Table};
use super::timefmt::parse_web_time;
use crate::util::percent_decode;

pub struct Entry<'a> {
    pub ip: &'a [u8],
    /// Secondes depuis 1970 (UTC).
    pub time: i64,
    /// Décalage du fuseau du journal, en secondes.
    pub offset: i64,
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub status: u16,
    pub bytes: u64,
    pub agent: &'a [u8],
    /// Vrai si la requête ressemble à `METHODE chemin HTTP/x` (sinon : octets de bruit, TLS envoyé en clair, etc.).
    pub well_formed: bool,
}

/// Texte entre guillemets à partir de `pos` (qui doit désigner le guillemet ouvrant) ; renvoie le contenu et la position après le guillemet fermant.
fn quoted(line: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    if line.get(pos) != Some(&b'"') {
        return None;
    }
    let mut i = pos + 1;
    while i < line.len() {
        match line[i] {
            b'\\' => i += 2,
            b'"' => return Some((&line[pos + 1..i], i + 1)),
            _ => i += 1,
        }
    }
    None
}

fn skip_spaces(line: &[u8], mut pos: usize) -> usize {
    while line.get(pos) == Some(&b' ') {
        pos += 1;
    }
    pos
}

fn is_method(token: &[u8]) -> bool {
    (1..=12).contains(&token.len()) && token.iter().all(|b| b.is_ascii_uppercase())
}

pub fn parse(line: &[u8]) -> Option<Entry<'_>> {
    let space = line.iter().position(|&b| b == b' ')?;
    let ip = &line[..space];
    if ip.is_empty() || ip.len() > 255 || ip.iter().any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_'))) {
        return None;
    }
    let open = space + line[space..].iter().position(|&b| b == b'[')?;
    let close = open + line[open..].iter().position(|&b| b == b']')?;
    let (time, offset) = parse_web_time(&line[open + 1..close])?;
    let (request, mut pos) = quoted(line, skip_spaces(line, close + 1))?;
    pos = skip_spaces(line, pos);
    let digits = line.get(pos..pos + 3)?;
    if !digits.iter().all(u8::is_ascii_digit) || !matches!(line.get(pos + 3), None | Some(b' ')) {
        return None;
    }
    let status = std::str::from_utf8(digits).ok()?.parse::<u16>().ok().filter(|s| (100..=599).contains(s))?;
    pos = skip_spaces(line, pos + 3);
    let end = line[pos..].iter().position(|&b| b == b' ').map_or(line.len(), |i| pos + i);
    let bytes = match &line[pos..end] {
        b"-" => 0,
        text if !text.is_empty() && text.iter().all(u8::is_ascii_digit) => std::str::from_utf8(text).ok()?.parse().unwrap_or(u64::MAX),
        _ => return None,
    };
    // Référent puis navigateur, absents du format « common ».
    let mut agent: &[u8] = b"";
    if let Some((_, after)) = quoted(line, skip_spaces(line, end)) {
        if let Some((value, _)) = quoted(line, skip_spaces(line, after)) {
            agent = value;
        }
    }
    let (method, target, well_formed) = split_request(request);
    Some(Entry { ip, time, offset, method, target, status, bytes, agent, well_formed })
}

/// `GET /page?x=1 HTTP/1.1` → (`GET`, `/page?x=1`, vrai) ; autre chose → (`?`, texte brut, faux).
fn split_request(request: &[u8]) -> (&[u8], &[u8], bool) {
    let Some(first) = request.iter().position(|&b| b == b' ') else { return (b"?", request, false) };
    let method = &request[..first];
    if !is_method(method) {
        return (b"?", request, false);
    }
    let rest = &request[first + 1..];
    match rest.iter().rposition(|&b| b == b' ') {
        Some(last) if rest[last + 1..].starts_with(b"HTTP/") => (method, &rest[..last], true),
        _ => (method, rest, true),
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Sondes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Fichiers de configuration, de secrets ou de sauvegarde.
    Secrets,
    /// Outils d'administration.
    Admin,
    /// Remontée de chemin ou injection.
    Injection,
}

impl Probe {
    pub fn label(self) -> &'static str {
        match self {
            Probe::Secrets => multitool_core::i18n::tr("fichiers de configuration ou de secrets", "configuration or secret files"),
            Probe::Admin => multitool_core::i18n::tr("outils d'administration", "administration tools"),
            Probe::Injection => multitool_core::i18n::tr("remontée de chemin ou injection", "path traversal or injection"),
        }
    }
}

/// Motifs cherchés dans la requête (en minuscules, une fois décodée). La liste est montrée dans l'aide de l'outil.
pub const SECRETS: &[&str] = &["/.env", "/.git/", "/.git/config", "/.svn/", "/.aws/", "/.ssh/", "/.htpasswd", "/.bash_history", "wp-config", "id_rsa", "web.config", "/.ds_store"];
pub const ADMIN: &[&str] = &["/phpmyadmin", "/pma/", "/adminer", "/manager/html", "/solr/admin", "/actuator/", "/server-status", "/boaform", "/hnap1", "/vendor/phpunit"];
pub const INJECTION: &[&str] = &["../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self", "win.ini", "boot.ini", "union select", "<script", "or 1=1", "' or '", "sleep(", "${jndi:", "cmd.exe", "/bin/sh", "base64_decode", "eval(", "phpinfo"];

/// Catégorie de sonde d'une requête, `None` si elle n'a rien de suspect.
pub fn probe_of(target: &[u8]) -> Option<Probe> {
    let text = String::from_utf8_lossy(target);
    let lowered = if text.contains('%') { percent_decode(&text).to_ascii_lowercase() } else { text.to_ascii_lowercase() };
    // L'ordre compte : une injection dans un chemin d'administration reste une injection.
    if INJECTION.iter().any(|p| lowered.contains(p)) {
        Some(Probe::Injection)
    } else if SECRETS.iter().any(|p| lowered.contains(p)) {
        Some(Probe::Secrets)
    } else if ADMIN.iter().any(|p| lowered.contains(p)) {
        Some(Probe::Admin)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Statistiques

#[derive(Default)]
pub struct IpWeb {
    pub requests: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    /// Réponses 401 ou 403.
    pub denied: u64,
    pub not_found: u64,
    pub probes: u64,
    pub bytes: u64,
    pub example_probe: Option<String>,
    pub kinds: Vec<Probe>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Client {
    Browser,
    Robot,
    Tool,
    Empty,
    Other,
}

pub const CLIENT_KINDS: [Client; 5] = [Client::Browser, Client::Robot, Client::Tool, Client::Empty, Client::Other];

impl Client {
    pub fn label(self) -> &'static str {
        use multitool_core::i18n::tr;
        match self {
            Client::Browser => tr("navigateurs", "browsers"),
            Client::Robot => tr("robots déclarés", "declared robots"),
            Client::Tool => tr("outils et bibliothèques", "tools and libraries"),
            Client::Empty => tr("sans identification", "no identification"),
            Client::Other => tr("autres", "others"),
        }
    }
}

pub fn client_of(agent: &[u8]) -> Client {
    let text = String::from_utf8_lossy(agent).to_ascii_lowercase();
    if text.is_empty() || text == "-" {
        return Client::Empty;
    }
    if ["bot", "spider", "crawl", "slurp"].iter().any(|w| text.contains(w)) {
        return Client::Robot;
    }
    if ["curl/", "wget/", "python-requests", "python-urllib", "go-http-client", "libwww-perl", "okhttp", "java/", "scrapy", "httpie", "apache-httpclient"].iter().any(|w| text.contains(w)) {
        return Client::Tool;
    }
    if text.contains("mozilla/") || text.contains("opera/") {
        return Client::Browser;
    }
    Client::Other
}

pub struct WebStats {
    pub requests: u64,
    pub malformed: u64,
    pub bytes: u64,
    pub first: Option<(i64, i64)>,
    pub last: Option<(i64, i64)>,
    pub statuses: Vec<u64>,
    pub hours: HashMap<i64, u64>,
    pub ips: Table<IpWeb>,
    pub paths: Counter,
    pub error_paths: Counter,
    pub methods: Counter,
    pub agents: Counter,
    pub clients: [u64; 5],
    pub probe_kinds: [u64; 3],
}

impl WebStats {
    pub fn new() -> WebStats {
        WebStats {
            requests: 0,
            malformed: 0,
            bytes: 0,
            first: None,
            last: None,
            statuses: vec![0; 600],
            hours: HashMap::new(),
            ips: Table::new(),
            paths: Counter::new(),
            error_paths: Counter::new(),
            methods: Counter::new(),
            agents: Counter::new(),
            clients: [0; 5],
            probe_kinds: [0; 3],
        }
    }

    pub fn add(&mut self, e: &Entry) {
        self.requests += 1;
        self.bytes = self.bytes.saturating_add(e.bytes);
        // Début et fin de période d'après l'heure réelle (les lignes ne sont pas toujours dans l'ordre).
        if self.first.is_none_or(|(t, _)| e.time < t) {
            self.first = Some((e.time, e.offset));
        }
        if self.last.is_none_or(|(t, _)| e.time > t) {
            self.last = Some((e.time, e.offset));
        }
        let bucket = (e.time + e.offset).div_euclid(3600);
        if self.hours.len() < 200_000 || self.hours.contains_key(&bucket) {
            *self.hours.entry(bucket).or_insert(0) += 1;
        }
        self.statuses[e.status as usize] += 1;
        let method = String::from_utf8_lossy(e.method);
        self.methods.add(&method);
        if !e.well_formed {
            self.malformed += 1;
        }
        let target = String::from_utf8_lossy(e.target);
        let path: String = target.split('?').next().unwrap_or("").chars().take(200).collect();
        self.paths.add(&path);
        if e.status == 404 || e.status >= 500 {
            self.error_paths.add(&format!("{} {path}", e.status));
        }
        let agent = String::from_utf8_lossy(e.agent);
        self.agents.add(&agent.chars().take(200).collect::<String>());
        let client = client_of(e.agent);
        self.clients[CLIENT_KINDS.iter().position(|c| *c == client).unwrap_or(4)] += 1;
        let probe = if e.well_formed { probe_of(e.target) } else { None };
        if let Some(kind) = probe {
            self.probe_kinds[kind as usize] += 1;
        }
        if let Some(ip) = self.ips.entry(&String::from_utf8_lossy(e.ip)) {
            ip.requests += 1;
            ip.bytes = ip.bytes.saturating_add(e.bytes);
            match e.status {
                401 | 403 => {
                    ip.denied += 1;
                    ip.client_errors += 1;
                }
                404 => {
                    ip.not_found += 1;
                    ip.client_errors += 1;
                }
                400..=499 => ip.client_errors += 1,
                500..=599 => ip.server_errors += 1,
                _ => {}
            }
            if let Some(kind) = probe {
                ip.probes += 1;
                if ip.example_probe.is_none() {
                    ip.example_probe = Some(format!("{} {}", String::from_utf8_lossy(e.method), target.chars().take(120).collect::<String>()));
                }
                if !ip.kinds.contains(&kind) {
                    ip.kinds.push(kind);
                }
            }
        }
    }
}

impl Default for WebStats {
    fn default() -> Self {
        WebStats::new()
    }
}
