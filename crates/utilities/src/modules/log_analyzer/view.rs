//! Mise en forme des résultats : un récapitulatif, puis un seul tableau « Section | Élément | Nombre | Détail ».

use multitool_core::i18n::{tr, LocalDecimal};
use multitool_core::tf;
use multitool_core::{format_size, Grid, Output};

use super::analysis::{Analysis, Common};
use super::ssh::SshStats;
use super::timefmt::{format_local, hour_label};
use super::web::{IpWeb, Probe, WebStats, CLIENT_KINDS};

/// Réglages de l'affichage.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Nombre de lignes par palmarès.
    pub top: usize,
    /// Nombre de refus, d'échecs ou de pages introuvables à partir duquel une adresse est signalée.
    pub threshold: u64,
}

pub fn output(analysis: &Analysis, file_name: &str, limits: Limits) -> Output {
    match analysis {
        Analysis::Web(stats, common) => web_output(stats, common, file_name, limits),
        Analysis::Ssh(stats, common) => ssh_output(stats, common, file_name, limits),
    }
}

fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "0 %".into();
    }
    let value = part as f64 * 100.0 / whole as f64;
    let text = if value >= 10.0 || value == 0.0 { format!("{value:.0}") } else { format!("{value:.1}") };
    format!("{} %", text.local_decimal())
}

fn offset_label(offset: i64) -> String {
    let sign = if offset < 0 { '-' } else { '+' };
    let abs = offset.abs();
    format!("UTC{sign}{:02}:{:02}", abs / 3600, abs % 3600 / 60)
}

/// Lignes communes du récapitulatif (fichier, lecture).
fn reading_rows(file_name: &str, kind: &str, common: &Common) -> Vec<(String, String)> {
    let mut rows = vec![(tr("Fichier", "File").to_string(), file_name.to_string()), (tr("Type de journal", "Log type").to_string(), kind.to_string())];
    let mut read = common.lines.to_string();
    if common.compressed {
        read.push_str(tr(" (fichier compressé en gzip)", " (gzip-compressed file)"));
    }
    rows.push((tr("Lignes lues", "Lines read").to_string(), read));
    rows
}

/// Remarques sur la lecture : lignes illisibles, lignes tronquées, arrêt au maximum.
fn reading_notes(common: &Common) -> Vec<String> {
    let mut notes = Vec::new();
    if common.truncated {
        notes.push(tf!(
            "Lecture arrêtée après {limit} lignes (limite réglée) : la fin du fichier n'est pas analysée.",
            "Reading stopped after {limit} lines (set limit): the end of the file is not analysed.",
            limit = common.limit
        ));
    }
    if common.unparsed > 0 {
        let examples = common.unparsed_examples.iter().map(|l| tf!("« {l} »", "“{l}”")).collect::<Vec<_>>().join(tr(" ; ", "; "));
        notes.push(tf!(
            "{n} ligne(s) n'ont pas pu être lues (format différent ?), par exemple : {examples}",
            "{n} line(s) could not be read (different format?), for example: {examples}",
            n = common.unparsed
        ));
    }
    if common.too_long > 0 {
        notes.push(tf!("{} ligne(s) dépassaient 64 Kio et ont été coupées.", "{} line(s) were longer than 64 KiB and were cut.", common.too_long));
    }
    notes
}

fn status_name(code: u16) -> String {
    let named = match code {
        200 => tr("OK", "OK"),
        201 => tr("Créé", "Created"),
        204 => tr("Sans contenu", "No content"),
        206 => tr("Contenu partiel", "Partial content"),
        301 => tr("Déplacé définitivement", "Moved permanently"),
        302 => tr("Déplacé temporairement", "Found (temporary redirect)"),
        304 => tr("Non modifié", "Not modified"),
        400 => tr("Requête incorrecte", "Bad request"),
        401 => tr("Authentification requise", "Unauthorized"),
        403 => tr("Accès interdit", "Forbidden"),
        404 => tr("Introuvable", "Not found"),
        405 => tr("Méthode refusée", "Method not allowed"),
        408 => tr("Délai dépassé", "Request timeout"),
        413 => tr("Requête trop grande", "Payload too large"),
        429 => tr("Trop de requêtes", "Too many requests"),
        500 => tr("Erreur du serveur", "Internal server error"),
        502 => tr("Mauvaise passerelle", "Bad gateway"),
        503 => tr("Service indisponible", "Service unavailable"),
        504 => tr("Passerelle trop lente", "Gateway timeout"),
        _ => "",
    };
    if !named.is_empty() {
        return named.to_string();
    }
    match code / 100 {
        1 => tr("Information", "Informational"),
        2 => tr("Succès", "Success"),
        3 => tr("Redirection", "Redirection"),
        4 => tr("Erreur du client", "Client error"),
        _ => tr("Erreur du serveur", "Server error"),
    }
    .to_string()
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(max - 1).collect::<String>())
    }
}

/// Adresses à surveiller d'un journal web : pourquoi, et un score pour les classer.
pub struct Watched {
    pub ip: String,
    pub score: u64,
    pub requests: u64,
    pub reasons: Vec<String>,
}

pub fn web_watch_list(stats: &WebStats, threshold: u64) -> Vec<Watched> {
    let mut list = Vec::new();
    for (ip, s) in stats.ips.iter() {
        let reasons = web_reasons(s, threshold);
        if !reasons.is_empty() {
            list.push(Watched { ip: ip.clone(), score: s.probes + s.denied + s.not_found, requests: s.requests, reasons });
        }
    }
    list.sort_by(|a, b| b.score.cmp(&a.score).then(b.requests.cmp(&a.requests)).then(a.ip.cmp(&b.ip)));
    list
}

fn web_reasons(s: &IpWeb, threshold: u64) -> Vec<String> {
    let mut reasons = Vec::new();
    if s.probes > 0 {
        let kinds: Vec<&str> = s.kinds.iter().map(|k| k.label()).collect();
        let example = s.example_probe.as_deref().map(|e| format!(" — {}", shorten(e, 100))).unwrap_or_default();
        reasons.push(tf!("{n} requête(s) de sonde ({kinds}){example}", "{n} probe-like request(s) ({kinds}){example}", n = s.probes, kinds = kinds.join(", ")));
    }
    if s.denied >= threshold {
        reasons.push(tf!("{} réponses « refusé » (401 ou 403)", "{} “denied” responses (401 or 403)", s.denied));
    }
    if s.not_found >= threshold {
        reasons.push(tf!("{} pages introuvables (404)", "{} pages not found (404)", s.not_found));
    }
    reasons
}

fn web_output(stats: &WebStats, common: &Common, file_name: &str, limits: Limits) -> Output {
    let mut rows = reading_rows(file_name, tr("Accès web (Apache, nginx)", "Web access (Apache, nginx)"), common);
    rows.push((tr("Requêtes analysées", "Requests analysed").to_string(), stats.requests.to_string()));
    if let (Some((first, offset)), Some((last, _))) = (stats.first, stats.last) {
        rows.push((tr("Période", "Period").to_string(), format!("{} → {} ({})", format_local(first + offset), format_local(last + offset), offset_label(offset))));
    }
    rows.push((tr("Adresses distinctes", "Distinct addresses").to_string(), distinct(stats.ips.len(), stats.ips.overflow)));
    rows.push((tr("Données envoyées", "Data sent").to_string(), format_size(stats.bytes)));
    let busiest = stats.hours.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)));
    if let Some((hour, n)) = busiest {
        rows.push((tr("Heure la plus chargée", "Busiest hour").to_string(), tf!("{} ({n} requêtes)", "{} ({n} requests)", hour_label(*hour))));
    }
    if stats.malformed > 0 {
        rows.push((tr("Requêtes qui n'en sont pas", "Requests that are not requests").to_string(), tf!("{} (octets illisibles, protocole autre que HTTP…)", "{} (unreadable bytes, protocol other than HTTP…)", stats.malformed)));
    }
    let watch = web_watch_list(stats, limits.threshold);
    rows.push((tr("Adresses à surveiller", "Addresses to watch").to_string(), watch.len().to_string()));

    let mut grid = Grid::new(&[tr("Section", "Section"), tr("Élément", "Item"), tr("Nombre", "Count"), tr("Détail", "Detail")]);
    let top = limits.top;
    section(&mut grid, tr("Adresses à surveiller", "Addresses to watch"), watch.iter().take(top).map(|w| (w.ip.clone(), w.requests, w.reasons.join(tr(" ; ", "; ")))));
    section(
        &mut grid,
        tr("Adresses les plus actives", "Most active addresses"),
        top_ips(stats, top).into_iter().map(|(ip, s)| {
            let detail = tf!("{} des requêtes ; erreurs du client : {} ; erreurs du serveur : {} ; {}", "{} of the requests; client errors: {}; server errors: {}; {}", percent(s.requests, stats.requests), s.client_errors, s.server_errors, format_size(s.bytes));
            (ip.clone(), s.requests, detail)
        }),
    );
    let mut codes: Vec<(u16, u64)> = stats.statuses.iter().enumerate().filter(|(_, n)| **n > 0).map(|(c, n)| (c as u16, *n)).collect();
    codes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    section(&mut grid, tr("Codes de réponse", "Response codes"), codes.into_iter().take(top).map(|(c, n)| (c.to_string(), n, format!("{} — {}", status_name(c), percent(n, stats.requests)))));
    section(&mut grid, tr("Pages les plus demandées", "Most requested pages"), stats.paths.top(top).into_iter().map(|(p, n)| (p.to_string(), n, percent(n, stats.requests))));
    section(&mut grid, tr("Pages en erreur", "Pages in error"), stats.error_paths.top(top).into_iter().map(|(p, n)| (p.to_string(), n, String::new())));
    section(&mut grid, tr("Méthodes", "Methods"), stats.methods.top(top).into_iter().map(|(m, n)| (m.to_string(), n, percent(n, stats.requests))));
    section(
        &mut grid,
        tr("Types de clients", "Kinds of clients"),
        CLIENT_KINDS.iter().enumerate().filter(|(i, _)| stats.clients[*i] > 0).map(|(i, c)| (c.label().to_string(), stats.clients[i], percent(stats.clients[i], stats.requests))),
    );
    section(&mut grid, tr("Identifications les plus fréquentes", "Most frequent identifications"), stats.agents.top(top).into_iter().map(|(a, n)| (shorten(if a.is_empty() || a == "-" { tr("(aucune)", "(none)") } else { a }, 120), n, percent(n, stats.requests))));
    let kinds = [Probe::Secrets, Probe::Admin, Probe::Injection];
    section(&mut grid, tr("Requêtes de sonde", "Probe-like requests"), kinds.iter().filter(|k| stats.probe_kinds[**k as usize] > 0).map(|k| (k.label().to_string(), stats.probe_kinds[*k as usize], String::new())));

    finish(Output::table(rows).with_grid(grid), watch.iter().map(|w| w.ip.as_str()), reading_notes(common), true)
}

/// Les adresses les plus actives, à égalité l'ordre alphabétique.
fn top_ips(stats: &WebStats, n: usize) -> Vec<(&String, &IpWeb)> {
    let mut all: Vec<(&String, &IpWeb)> = stats.ips.iter().collect();
    all.sort_by(|a, b| b.1.requests.cmp(&a.1.requests).then(a.0.cmp(b.0)));
    all.truncate(n);
    all
}

fn distinct(count: usize, overflow: u64) -> String {
    if overflow > 0 {
        tf!("{count} (limite atteinte : {overflow} requêtes d'autres adresses ne sont pas suivies)", "{count} (limit reached: {overflow} requests from other addresses are not tracked)")
    } else {
        count.to_string()
    }
}

fn section(grid: &mut Grid, name: &str, items: impl Iterator<Item = (String, u64, String)>) {
    for (item, count, detail) in items {
        grid.push(vec![name.to_string(), item, count.to_string(), detail]);
    }
}

/// Texte final : copie des adresses signalées, remarques, rappel de prudence.
fn finish<'a>(output: Output, flagged: impl Iterator<Item = &'a str>, notes: Vec<String>, web: bool) -> Output {
    let list: Vec<&str> = flagged.collect();
    let mut text = notes.join("\n");
    if !text.is_empty() {
        text.push_str("\n\n");
    }
    text.push_str(tr(
        "« À surveiller » veut dire « ressemble à une sonde ou à une attaque », jamais « est coupable » : un robot d'indexation ou un oubli de mot de passe produit les mêmes traces. Le fichier est lu sur cette machine ; rien n'est envoyé ni modifié.",
        "“To watch” means “looks like a probe or an attack”, never “is guilty”: a crawler or a forgotten password leaves the same traces. The file is read on this machine; nothing is sent or modified.",
    ));
    if web {
        text.push(' ');
        text.push_str(tr("Les chemins sont comptés sans leurs paramètres (ce qui suit « ? »).", "Paths are counted without their parameters (what follows “?”)."));
    }
    let output = output.with_text(text);
    if list.is_empty() {
        output
    } else {
        output.with_copy(list.join("\n"))
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// SSH

pub struct WatchedSsh {
    pub ip: String,
    /// Tentatives : le plus grand des deux nombres (échecs, connexions abandonnées), car chaque échec s'accompagne souvent d'un abandon.
    pub attempts: u64,
    pub reasons: Vec<String>,
}

pub fn ssh_watch_list(stats: &SshStats, threshold: u64) -> Vec<WatchedSsh> {
    let mut list = Vec::new();
    for (ip, s) in stats.ips.iter() {
        let mut reasons = Vec::new();
        if s.failed >= threshold {
            let mut names: Vec<(&String, &u64)> = s.users.iter().collect();
            names.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            let shown: Vec<&str> = names.iter().take(5).map(|(n, _)| n.as_str()).collect();
            let more = if names.len() > 5 { "…" } else { "" };
            reasons.push(tf!("{} échecs d'authentification, noms essayés : {}{more}", "{} authentication failures, names tried: {}{more}", s.failed, shown.join(", ")));
        }
        if s.preauth >= threshold {
            reasons.push(tf!("{} connexions abandonnées avant l'authentification", "{} connections dropped before authentication", s.preauth));
        }
        if !reasons.is_empty() && s.accepted > 0 {
            reasons.push(tf!("{} connexion(s) réussie(s) depuis cette adresse", "{} successful login(s) from this address", s.accepted));
        }
        if !reasons.is_empty() {
            list.push(WatchedSsh { ip: ip.clone(), attempts: s.failed.max(s.preauth), reasons });
        }
    }
    list.sort_by(|a, b| b.attempts.cmp(&a.attempts).then(a.ip.cmp(&b.ip)));
    list
}

/// Connexions réussies regroupées par (utilisateur, adresse).
struct Grouped<'a> {
    user: &'a str,
    ip: &'a str,
    count: u64,
    first: &'a str,
    methods: Vec<&'a str>,
    failures_before: u64,
}

fn group_logins(stats: &SshStats) -> Vec<Grouped<'_>> {
    let mut groups: Vec<Grouped> = Vec::new();
    for l in &stats.logins {
        match groups.iter_mut().find(|g| g.user == l.user && g.ip == l.ip) {
            Some(g) => {
                g.count += 1;
                if !g.methods.contains(&l.method.as_str()) {
                    g.methods.push(&l.method);
                }
                g.failures_before = g.failures_before.max(l.failures_before);
            }
            None => groups.push(Grouped { user: &l.user, ip: &l.ip, count: 1, first: &l.when, methods: vec![&l.method], failures_before: l.failures_before }),
        }
    }
    groups
}

fn ssh_output(stats: &SshStats, common: &Common, file_name: &str, limits: Limits) -> Output {
    let mut rows = reading_rows(file_name, tr("Authentification SSH (sshd)", "SSH authentication (sshd)"), common);
    rows.push((tr("Lignes de sshd", "sshd lines").to_string(), stats.sshd_lines.to_string()));
    if let (Some(first), Some(last)) = (&stats.first, &stats.last) {
        rows.push((tr("Période", "Period").to_string(), format!("{first} → {last}")));
    }
    rows.push((tr("Échecs d'authentification", "Authentication failures").to_string(), stats.failed.to_string()));
    rows.push((tr("Connexions réussies", "Successful logins").to_string(), stats.accepted.to_string()));
    rows.push((tr("Adresses distinctes", "Distinct addresses").to_string(), distinct(stats.ips.len(), stats.ips.overflow)));
    rows.push((tr("Noms d'utilisateur essayés", "User names tried").to_string(), stats.users.len().to_string()));
    let watch = ssh_watch_list(stats, limits.threshold);
    rows.push((tr("Adresses à surveiller", "Addresses to watch").to_string(), watch.len().to_string()));

    let top = limits.top;
    let mut grid = Grid::new(&[tr("Section", "Section"), tr("Élément", "Item"), tr("Nombre", "Count"), tr("Détail", "Detail")]);
    section(&mut grid, tr("Adresses à surveiller", "Addresses to watch"), watch.iter().take(top).map(|w| (w.ip.clone(), w.attempts, w.reasons.join(tr(" ; ", "; ")))));
    let mut failing: Vec<_> = stats.ips.iter().filter(|(_, s)| s.failed > 0).collect();
    failing.sort_by(|a, b| b.1.failed.cmp(&a.1.failed).then(a.0.cmp(b.0)));
    section(
        &mut grid,
        tr("Adresses aux échecs les plus nombreux", "Addresses with the most failures"),
        failing.into_iter().take(top).map(|(ip, s)| (ip.clone(), s.failed, tf!("{} nom(s) essayé(s) ; {} nom(s) inexistant(s) signalé(s) ; {} connexion(s) abandonnée(s)", "{} name(s) tried; {} non-existent name(s) reported; {} connection(s) dropped", s.users.len(), s.invalid_users, s.preauth))),
    );
    section(
        &mut grid,
        tr("Noms d'utilisateur essayés", "User names tried"),
        stats.users.top(top).into_iter().map(|(u, n)| {
            let detail = if stats.invalid_names.get(u) > 0 { tr("nom inexistant sur la machine", "name that does not exist on the machine").to_string() } else { String::new() };
            (u.to_string(), n, detail)
        }),
    );
    section(&mut grid, tr("Méthodes d'authentification", "Authentication methods"), stats.methods.top(top).into_iter().map(|(m, n)| (m.to_string(), n, String::new())));
    let mut groups = group_logins(stats);
    let threshold = limits.threshold;
    groups.sort_by(|a, b| (b.failures_before >= threshold).cmp(&(a.failures_before >= threshold)).then(b.count.cmp(&a.count)).then(a.user.cmp(b.user)).then(a.ip.cmp(b.ip)));
    let hidden = groups.len().saturating_sub(top);
    section(
        &mut grid,
        tr("Connexions réussies", "Successful logins"),
        groups.iter().take(top).map(|g| {
            let mut detail = tf!("{} (depuis {}), première : {}", "{} (from {}), first: {}", g.methods.join(", "), g.ip, g.first);
            if g.failures_before >= threshold {
                detail.push_str(&tf!(" — après {} échecs de cette adresse", " — after {} failures from this address", g.failures_before));
            }
            (g.user.to_string(), g.count, detail)
        }),
    );
    let mut notes = reading_notes(common);
    if hidden > 0 {
        notes.push(tf!("{hidden} autre(s) couple(s) utilisateur/adresse de connexions réussies ne sont pas affichés : augmentez « Lignes par palmarès ».", "{hidden} other user/address pair(s) of successful logins are not shown: raise “Rows per ranking”."));
    }
    if stats.logins_dropped > 0 {
        notes.push(tf!("{} connexions réussies de plus n'ont pas été mémorisées (limite de {}).", "{} more successful logins were not stored (limit of {}).", stats.logins_dropped, super::ssh::MAX_LOGINS));
    }
    if stats.sshd_lines == 0 && common.lines > 0 {
        notes.push(tr(
            "Aucune ligne de « sshd » dans ce fichier : est-ce bien un journal d'authentification SSH ? (auth.log, secure) Pour un journal d'accès web, choisissez le type « Accès web ».",
            "No “sshd” line in this file: is it really an SSH authentication log? (auth.log, secure) For a web access log, pick the “Web access” type.",
        )
        .to_string());
    } else if common.foreign > 0 {
        notes.push(tf!("{} ligne(s) d'autres programmes (sudo, cron…) ont été ignorées.", "{} line(s) from other programs (sudo, cron…) were ignored.", common.foreign));
    }
    finish(Output::table(rows).with_grid(grid), watch.iter().map(|w| w.ip.as_str()), notes, false)
}
