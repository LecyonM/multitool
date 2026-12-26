//! Journaux d'authentification du serveur SSH (`/var/log/auth.log`, `/var/log/secure`, `journalctl -u ssh`) : lecture des lignes de
//! `sshd`, statistiques par adresse et par nom d'utilisateur.

use std::collections::HashMap;

use super::counter::{Counter, Table};

#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// `Failed password for [invalid user ]USER from IP port N ssh2` (ou `Failed publickey`…).
    Failed { method: &'a str, user: &'a str, invalid: bool, ip: &'a str },
    Accepted { method: &'a str, user: &'a str, ip: &'a str },
    /// `Invalid user USER from IP` : un nom qui n'existe pas sur la machine.
    InvalidUser { user: &'a str, ip: &'a str },
    /// Connexion fermée avant l'authentification, trop d'essais, protocole invalide, négociation impossible…
    Preauth { ip: &'a str },
    /// Ligne de `sshd` dont le contenu n'est pas interprété.
    Other,
}

/// Horodatage, puis le reste de la ligne après l'étiquette `sshd[pid]:`. `None` si ce n'est pas une ligne de `sshd`.
fn split_line(line: &str) -> Option<(&str, &str)> {
    let mut tokens = line.split_ascii_whitespace();
    let first = tokens.next()?;
    // Horodatage ISO (`2026-12-26T08:51:03+01:00`) ou syslog (`Dec 26 08:51:03`).
    let time_end = if first.as_bytes().first()?.is_ascii_digit() {
        first.len()
    } else {
        // Mois, jour (une ou deux chiffres, éventuellement après une double espace), heure.
        let day = tokens.next()?;
        if !day.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let clock = tokens.next()?;
        clock.as_ptr() as usize + clock.len() - line.as_ptr() as usize
    };
    // Le nom de la machine, puis l'étiquette du programme (`sshd[812]:` ou `sshd-session[812]:`).
    tokens.next()?;
    let tag = tokens.next()?;
    if !tag.starts_with("sshd") {
        return None;
    }
    let after = tag.as_ptr() as usize + tag.len() - line.as_ptr() as usize;
    Some((line[..time_end].trim_end(), line[after..].trim_start()))
}

pub fn is_sshd_line(line: &str) -> bool {
    split_line(line).is_some()
}

/// Vrai si le mot ressemble à une adresse (IPv4, IPv6) ou à un nom d'hôte : un mot sans point ni deux-points (« port », « user ») n'en est pas une.
fn looks_like_address(word: &str) -> bool {
    (word.contains('.') || word.contains(':')) && word.len() <= 255 && word.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_' | b'%'))
}

/// `for [invalid user ]USER from IP port N` → (utilisateur, inexistant, adresse).
fn user_from(rest: &str) -> Option<(&str, bool, &str)> {
    let rest = rest.strip_prefix("for ")?;
    let (rest, invalid) = match rest.strip_prefix("invalid user ") {
        Some(r) => (r, true),
        None => (rest, false),
    };
    // Le dernier « from » : un nom d'utilisateur peut en contenir un.
    let (user, tail) = rest.rsplit_once(" from ")?;
    let ip = tail.split_ascii_whitespace().next().filter(|ip| looks_like_address(ip))?;
    Some((user, invalid, ip))
}

/// Lit une ligne ; renvoie l'horodatage et l'événement, `None` si ce n'est pas une ligne de `sshd`.
pub fn parse(line: &str) -> Option<(&str, Event<'_>)> {
    let (when, message) = split_line(line)?;
    // `sshd-session` (OpenSSH 9.8 et suivants) écrit la même chose.
    let message = message.trim_start_matches(':').trim_start();
    let message = message.strip_prefix("error: ").unwrap_or(message);
    if let Some(rest) = message.strip_prefix("Failed ") {
        let method = rest.split_ascii_whitespace().next().unwrap_or("?");
        if let Some((user, invalid, ip)) = rest.strip_prefix(method).and_then(|r| user_from(r.trim_start())) {
            return Some((when, Event::Failed { method, user, invalid, ip }));
        }
    }
    if let Some(rest) = message.strip_prefix("Accepted ") {
        let method = rest.split_ascii_whitespace().next().unwrap_or("?");
        if let Some((user, _, ip)) = rest.strip_prefix(method).and_then(|r| user_from(r.trim_start())) {
            return Some((when, Event::Accepted { method, user, ip }));
        }
    }
    if let Some(rest) = message.strip_prefix("Invalid user ") {
        if let Some((user, tail)) = rest.rsplit_once(" from ") {
            if let Some(ip) = tail.split_ascii_whitespace().next().filter(|ip| looks_like_address(ip)) {
                return Some((when, Event::InvalidUser { user, ip }));
            }
        }
    }
    if let Some(ip) = preauth_ip(message) {
        return Some((when, Event::Preauth { ip }));
    }
    Some((when, Event::Other))
}

/// Dans une liste de mots, celui qui précède « port » (ou le dernier à défaut : les anciennes versions n'écrivent pas le port).
fn ip_before_port(rest: &str) -> Option<&str> {
    let tokens: Vec<&str> = rest.split_ascii_whitespace().collect();
    let candidate = match tokens.iter().position(|t| *t == "port") {
        Some(p) => p.checked_sub(1).and_then(|i| tokens.get(i)).copied(),
        None => tokens.last().copied(),
    };
    candidate.filter(|ip| looks_like_address(ip))
}

/// Adresse d'une ligne qui décrit une connexion sans authentification réussie (hors essais de mot de passe, comptés ailleurs).
fn preauth_ip(message: &str) -> Option<&str> {
    for prefix in ["Did not receive identification string from ", "Unable to negotiate with "] {
        if let Some(rest) = message.strip_prefix(prefix) {
            return ip_before_port(rest);
        }
    }
    for prefix in ["Connection closed by ", "Connection reset by ", "Disconnected from "] {
        if let Some(rest) = message.strip_prefix(prefix) {
            // `Connection closed by authenticating user root 1.2.3.4 port 5 [preauth]` ou `Connection closed by 1.2.3.4 port 5 [preauth]`.
            return rest.contains("[preauth]").then(|| ip_before_port(rest)).flatten();
        }
    }
    if message.starts_with("Bad protocol version identification") {
        return message.split(" from ").nth(1)?.split_ascii_whitespace().next().filter(|ip| looks_like_address(ip));
    }
    if let Some(rest) = message.strip_prefix("maximum authentication attempts exceeded for ") {
        return rest.rsplit_once(" from ")?.1.split_ascii_whitespace().next().filter(|ip| looks_like_address(ip));
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------------------
// Statistiques

#[derive(Default)]
pub struct IpSsh {
    pub failed: u64,
    pub invalid_users: u64,
    pub accepted: u64,
    pub preauth: u64,
    /// Noms essayés avec leur nombre (au plus 30 par adresse).
    pub users: HashMap<String, u64>,
}

pub struct Login {
    pub when: String,
    pub user: String,
    pub ip: String,
    pub method: String,
    /// Échecs déjà vus pour cette adresse avant la connexion.
    pub failures_before: u64,
}

pub struct SshStats {
    pub sshd_lines: u64,
    pub events: u64,
    pub failed: u64,
    pub accepted: u64,
    pub first: Option<String>,
    pub last: Option<String>,
    pub ips: Table<IpSsh>,
    pub users: Counter,
    pub invalid_names: Counter,
    pub methods: Counter,
    pub logins: Vec<Login>,
    pub logins_dropped: u64,
    pub other_examples: Vec<String>,
    pub other_lines: u64,
}

/// Connexions réussies mémorisées au plus.
pub const MAX_LOGINS: usize = 2000;

impl SshStats {
    pub fn new() -> SshStats {
        SshStats {
            sshd_lines: 0,
            events: 0,
            failed: 0,
            accepted: 0,
            first: None,
            last: None,
            ips: Table::new(),
            users: Counter::new(),
            invalid_names: Counter::new(),
            methods: Counter::new(),
            logins: Vec::new(),
            logins_dropped: 0,
            other_examples: Vec::new(),
            other_lines: 0,
        }
    }

    pub fn add(&mut self, when: &str, event: &Event, raw: &str) {
        self.sshd_lines += 1;
        if self.first.is_none() {
            self.first = Some(when.to_string());
        }
        self.last = Some(when.to_string());
        match event {
            Event::Failed { method, user, invalid, ip } => {
                self.events += 1;
                self.failed += 1;
                self.users.add(user);
                if *invalid {
                    self.invalid_names.add(user);
                }
                self.methods.add(&format!("{method} ({})", multitool_core::i18n::tr("échec", "failed")));
                if let Some(entry) = self.ips.entry(ip) {
                    entry.failed += 1;
                    if entry.users.len() < 30 || entry.users.contains_key(*user) {
                        *entry.users.entry(user.to_string()).or_insert(0) += 1;
                    }
                }
            }
            Event::Accepted { method, user, ip } => {
                self.events += 1;
                self.accepted += 1;
                self.methods.add(&format!("{method} ({})", multitool_core::i18n::tr("réussi", "accepted")));
                let before = self.ips.get(ip).map_or(0, |i| i.failed);
                if let Some(entry) = self.ips.entry(ip) {
                    entry.accepted += 1;
                }
                if self.logins.len() < MAX_LOGINS {
                    self.logins.push(Login { when: when.to_string(), user: user.to_string(), ip: ip.to_string(), method: method.to_string(), failures_before: before });
                } else {
                    self.logins_dropped += 1;
                }
            }
            Event::InvalidUser { user, ip } => {
                self.events += 1;
                self.invalid_names.add(user);
                if let Some(entry) = self.ips.entry(ip) {
                    entry.invalid_users += 1;
                }
            }
            Event::Preauth { ip } => {
                self.events += 1;
                if let Some(entry) = self.ips.entry(ip) {
                    entry.preauth += 1;
                }
            }
            Event::Other => {
                self.other_lines += 1;
                if self.other_examples.len() < 5 {
                    self.other_examples.push(raw.chars().take(160).collect());
                }
            }
        }
    }
}

impl Default for SshStats {
    fn default() -> Self {
        SshStats::new()
    }
}
