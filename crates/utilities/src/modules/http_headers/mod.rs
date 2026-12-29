//! « En-têtes HTTP et sécurité » : suit les redirections d'une adresse une par une, liste les en-têtes de la réponse finale
//! et dit en français ce qui manque (HSTS, CSP, cookies sans `Secure`…). Une requête GET, rien n'est envoyé d'autre.

mod preload;

use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(HttpHeaders));
}

pub struct HttpHeaders;

const MAX_HOPS: usize = 10;

impl Utility for HttpHeaders {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "http_headers",
            tr("En-têtes HTTP et sécurité", "HTTP headers and security"),
            tr("Affiche les redirections et les en-têtes d'une adresse web, et signale les protections de sécurité absentes (HSTS, CSP, cookies…).", "Shows the redirects and headers of a web address, and flags the missing security protections (HSTS, CSP, cookies…)."),
            "Internet",
        ).watchable().order(10)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("url", tr("Adresse", "Address"))
                .default_value(json!("https://www.wikipedia.org"))
                .placeholder(tr("https://exemple.com (https:// ajouté si absent)", "https://example.com (https:// added if missing)")),
            Field::checkbox("preload", tr("Vérifier aussi l'inscription à la liste de préchargement HSTS (envoie le nom de domaine à hstspreload.org)", "Also check the registration in the HSTS preload list (sends the domain name to hstspreload.org)")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let url = normalize_url(&input.string("url")).map_err(UtilityError::InvalidInput)?;
        let report = fetch(&url).map_err(UtilityError::Failed)?;
        let registration = input.bool("preload").then(|| check_registration(&report, preload::API));
        Ok(render(&report, registration))
    }
}

/// Ajoute `https://` si aucun schéma n'est donné ; refuse tout schéma autre que http et https.
pub fn normalize_url(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(tr("Saisissez une adresse, par exemple https://exemple.com.", "Enter an address, for example https://example.com.").into());
    }
    let url = if text.contains("://") { text.to_string() } else { format!("https://{text}") };
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(tr("Seules les adresses http:// et https:// sont acceptées.", "Only http:// and https:// addresses are accepted.").into());
    }
    if url.chars().any(char::is_whitespace) {
        return Err(tr("L'adresse ne doit pas contenir d'espace.", "The address must not contain a space.").into());
    }
    Ok(url)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub millis: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub hops: Vec<Hop>,
    /// Vrai si la chaîne s'est arrêtée parce qu'il y avait trop de redirections.
    pub too_many: bool,
}

/// Adresse absolue d'une redirection `Location` (complète, relative au site, au protocole ou au dossier courant).
fn resolve(base: &str, location: &str) -> String {
    if location.contains("://") {
        return location.to_string();
    }
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let host_end = base[scheme_end..].find('/').map(|i| i + scheme_end).unwrap_or(base.len());
    if location.starts_with("//") {
        return format!("{}:{}", &base[..scheme_end - 3], location);
    }
    if location.starts_with('/') {
        return format!("{}{}", &base[..host_end], location);
    }
    let dir_end = base[host_end..].rfind('/').map(|i| i + host_end + 1).unwrap_or(host_end);
    let dir = if dir_end > host_end { &base[..dir_end] } else { &base[..host_end] };
    format!("{}/{}", dir.trim_end_matches('/'), location)
}

/// Suit les redirections à la main (12 s au plus par requête, nombre limité de sauts) et garde les en-têtes de chaque étape.
pub fn fetch(start: &str) -> Result<Report, String> {
    let config = ureq::Agent::config_builder()
        .user_agent(tr("Multitool (analyse d'en-têtes)", "Multitool (header analysis)"))
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(12)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut url = start.to_string();
    let mut hops = Vec::new();
    for _ in 0..MAX_HOPS {
        let began = Instant::now();
        let response = agent.get(&url).call().map_err(network_error)?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        let next = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| resolve(&url, v));
        hops.push(Hop { url: url.clone(), status, headers, millis: began.elapsed().as_millis() });
        match next {
            Some(n) if (300..400).contains(&status) => url = n,
            _ => return Ok(Report { hops, too_many: false }),
        }
    }
    Ok(Report { hops, too_many: true })
}

/// Message d'erreur réseau en français (domaine introuvable, délai dépassé, connexion refusée…).
fn network_error(err: ureq::Error) -> String {
    match err {
        ureq::Error::HostNotFound => tr("Ce nom de domaine est introuvable.", "This domain name cannot be found.").into(),
        ureq::Error::ConnectionFailed => tr("Connexion impossible : le serveur est injoignable ou refuse la connexion.", "Connection impossible: the server is unreachable or refuses the connection.").into(),
        ureq::Error::Timeout(_) => tr("Le serveur ne répond pas (délai dépassé).", "The server does not answer (timed out).").into(),
        ureq::Error::BadUri(_) => tr("Ce lien n'est pas une adresse valide.", "This link is not a valid address.").into(),
        other => tf!("Requête impossible : {other}", "Request impossible: {other}"),
    }
}

/// Valeur d'un en-tête recherché sans tenir compte de la casse.
fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Good,
    Warn,
    Missing,
    Info,
}

impl Level {
    /// Libellé français du niveau de gravité d'un constat.
    fn label(self) -> &'static str {
        match self {
            Level::Good => tr("Correct", "Good"),
            Level::Warn => tr("À améliorer", "To improve"),
            Level::Missing => tr("Absent", "Missing"),
            Level::Info => tr("Information", "Information"),
        }
    }
}

/// Évalue les protections courantes d'une réponse. `https` : la réponse a été reçue en HTTPS.
pub fn audit(headers: &[(String, String)], https: bool) -> Vec<(String, Level, String)> {
    let mut out: Vec<(String, Level, String)> = Vec::new();
    let mut add = |name: &str, level: Level, note: &str| out.push((name.to_string(), level, note.to_string()));

    if https {
        match header(headers, "strict-transport-security") {
            None => add("Strict-Transport-Security", Level::Missing, tr("Le navigateur n'est pas forcé de rester en HTTPS : une première visite en http:// reste exposée.", "The browser is not forced to stay on HTTPS: a first visit over http:// remains exposed.")),
            Some(v) => {
                let age = v
                    .split(';')
                    .filter_map(|p| p.trim().strip_prefix("max-age="))
                    .find_map(|n| n.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                if age >= 15_552_000 {
                    add("Strict-Transport-Security", Level::Good, &tf!("Actif pour {} jours.", "Active for {} days.", age / 86_400));
                } else {
                    add("Strict-Transport-Security", Level::Warn, &tf!("Durée courte ({} jours) : visez au moins 180 jours.", "Short duration ({} days): aim for at least 180 days.", age / 86_400));
                }
                add(tr("HSTS preload (en-tête)", "HSTS preload (header)"), Level::Info, &preload::header_note(&preload::parse_header(v)));
            }
        }
    } else {
        add("Strict-Transport-Security", Level::Warn, tr("Réponse reçue en http:// : aucun chiffrement.", "Response received over http://: no encryption."));
    }
    match header(headers, "content-security-policy") {
        None => add("Content-Security-Policy", Level::Missing, tr("Aucune politique limitant les scripts et ressources chargés : une faille d'injection serait plus grave.", "No policy limiting the scripts and resources loaded: an injection flaw would be more serious.")),
        Some(v) if v.contains("'unsafe-inline'") || v.contains("'unsafe-eval'") => {
            add("Content-Security-Policy", Level::Warn, tr("Présente, mais autorise 'unsafe-inline' ou 'unsafe-eval', ce qui affaiblit sa protection.", "Present, but allows 'unsafe-inline' or 'unsafe-eval', which weakens its protection."))
        }
        Some(v) if csp_weaknesses(v).is_some() => {
            add("Content-Security-Policy", Level::Warn, &tf!("Présente, mais {}.", "Present, but {}.", csp_weaknesses(v).unwrap_or_default()))
        }
        Some(_) => add("Content-Security-Policy", Level::Good, tr("Politique définie.", "Policy defined.")),
    }
    if let Some(origin) = header(headers, "access-control-allow-origin") {
        let credentials = header(headers, "access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if origin.trim() == "*" && credentials {
            add("CORS (Access-Control-Allow-Origin)", Level::Warn, tr("« * » avec identifiants autorisés : configuration dangereuse (les navigateurs la refusent, mais elle trahit une erreur).", "“*” with credentials allowed: dangerous configuration (browsers refuse it, but it reveals a mistake)."));
        } else if origin.trim() == "*" {
            add("CORS (Access-Control-Allow-Origin)", Level::Info, tr("Ouvert à tous les sites : normal pour une API publique, à éviter pour des données privées.", "Open to all sites: normal for a public API, to avoid for private data."));
        } else {
            add("CORS (Access-Control-Allow-Origin)", Level::Good, &tf!("Limité à {origin}.", "Limited to {origin}."));
        }
    }
    match header(headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => add("X-Content-Type-Options", Level::Good, tr("nosniff : le navigateur respecte le type de contenu annoncé.", "nosniff: the browser respects the announced content type.")),
        _ => add("X-Content-Type-Options", Level::Missing, tr("Ajoutez « nosniff » pour empêcher le navigateur de deviner le type des fichiers.", "Add “nosniff” to stop the browser from guessing the type of files.")),
    }
    let framing = header(headers, "x-frame-options").is_some()
        || header(headers, "content-security-policy").is_some_and(|v| v.contains("frame-ancestors"));
    if framing {
        add(tr("Protection contre l'intégration (clickjacking)", "Protection against embedding (clickjacking)"), Level::Good, tr("X-Frame-Options ou frame-ancestors présent.", "X-Frame-Options or frame-ancestors present."));
    } else {
        add(tr("Protection contre l'intégration (clickjacking)", "Protection against embedding (clickjacking)"), Level::Missing, tr("Aucun X-Frame-Options ni frame-ancestors : la page peut être affichée dans un cadre d'un autre site.", "No X-Frame-Options or frame-ancestors: the page can be displayed in a frame of another site."));
    }
    if header(headers, "referrer-policy").is_some() {
        add("Referrer-Policy", Level::Good, tr("Définie.", "Defined."));
    } else {
        add("Referrer-Policy", Level::Missing, tr("Le navigateur décide seul de ce qu'il transmet comme page d'origine.", "The browser decides on its own what it passes as the origin page."));
    }
    if header(headers, "permissions-policy").is_some() {
        add("Permissions-Policy", Level::Good, tr("Définie.", "Defined."));
    } else {
        add("Permissions-Policy", Level::Missing, tr("Caméra, micro, géolocalisation… ne sont pas explicitement restreints.", "Camera, microphone, geolocation… are not explicitly restricted."));
    }
    for (name, why) in [("server", tr("annonce le logiciel serveur", "announces the server software")), ("x-powered-by", tr("annonce la technologie utilisée", "announces the technology used")), ("x-aspnet-version", tr("annonce la version d'ASP.NET", "announces the ASP.NET version"))] {
        if let Some(v) = header(headers, name) {
            let has_digit = v.chars().any(|c| c.is_ascii_digit());
            if name != "server" || has_digit {
                add(&tf!("{name} : {v}", "{name}: {v}"), Level::Warn, &tf!("Cet en-tête {why} : utile à un attaquant pour cibler une faille connue.", "This header {why}: useful to an attacker to target a known flaw."));
            } else {
                add(&tf!("{name} : {v}", "{name}: {v}"), Level::Info, tr("Nom du serveur sans numéro de version.", "Server name without a version number."));
            }
        }
    }
    for (_, cookie) in headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")) {
        let name = cookie.split('=').next().unwrap_or("cookie").trim().to_string();
        let lower = cookie.to_ascii_lowercase();
        let mut missing = Vec::new();
        if https && !lower.contains("secure") {
            missing.push("Secure");
        }
        if !lower.contains("httponly") {
            missing.push("HttpOnly");
        }
        if !lower.contains("samesite") {
            missing.push("SameSite");
        }
        if missing.is_empty() {
            add(&tf!("Cookie {name}", "Cookie {name}"), Level::Good, tr("Secure, HttpOnly et SameSite présents.", "Secure, HttpOnly and SameSite present."));
        } else {
            add(&tf!("Cookie {name}", "Cookie {name}"), Level::Warn, &tf!("Attribut(s) manquant(s) : {}.", "Missing attribute(s): {}.", missing.join(", ")));
        }
    }
    out
}

/// Points faibles d'une politique CSP (jokers, sources de données, absence de `object-src`), ou `None`.
pub fn csp_weaknesses(csp: &str) -> Option<String> {
    let mut issues = Vec::new();
    let directive = |name: &str| csp.split(';').map(str::trim).find(|d| d.split_whitespace().next().is_some_and(|n| n.eq_ignore_ascii_case(name)));
    let script = directive("script-src").or_else(|| directive("default-src"));
    if let Some(d) = script {
        let sources: Vec<&str> = d.split_whitespace().skip(1).collect();
        if sources.contains(&"*") {
            issues.push(tr("les scripts peuvent venir de n'importe où (*)", "scripts can come from anywhere (*)"));
        }
        if sources.iter().any(|s| *s == "data:" || *s == "http:" || *s == "https:") {
            issues.push(tr("les scripts peuvent venir de sources trop larges (data:, http: ou https:)", "scripts can come from sources that are too broad (data:, http: or https:)"));
        }
    } else {
        issues.push(tr("ni script-src ni default-src : les scripts ne sont pas encadrés", "neither script-src nor default-src: scripts are not restricted"));
    }
    if directive("object-src").is_none() && directive("default-src").is_none() {
        issues.push(tr("object-src absent (plugins non restreints)", "object-src missing (plugins not restricted)"));
    }
    (!issues.is_empty()).then(|| issues.join(tr(" ; ", "; ")))
}

/// Contrôles sur la chaîne de redirections : passage à HTTPS, retour en arrière vers http://.
pub fn redirect_findings(hops: &[Hop]) -> Vec<(String, Level, String)> {
    let is_https = |u: &str| u.to_ascii_lowercase().starts_with("https://");
    let mut out = Vec::new();
    if let (Some(first), Some(last)) = (hops.first(), hops.last()) {
        if !is_https(&first.url) {
            if is_https(&last.url) {
                out.push((tr("Redirection http → https", "Redirect http → https").into(), Level::Good, tr("L'adresse en http:// renvoie bien vers la version chiffrée.", "The http:// address does redirect to the encrypted version.").into()));
            } else {
                out.push((tr("Redirection http → https", "Redirect http → https").into(), Level::Missing, tr("Le site répond en http:// sans rediriger vers https:// : les échanges ne sont pas chiffrés.", "The site answers over http:// without redirecting to https://: exchanges are not encrypted.").into()));
            }
        }
    }
    if hops.windows(2).any(|w| is_https(&w[0].url) && !is_https(&w[1].url)) {
        out.push((tr("Redirection https → http", "Redirect https → http").into(), Level::Warn, tr("Une étape repasse de https:// à http:// : le chiffrement est perdu en route.", "A step goes back from https:// to http://: the encryption is lost on the way.").into()));
    }
    out
}

/// Note de A à F : un contrôle correct vaut 1, à améliorer 0,5, absent 0 ; les informations ne comptent pas.
pub fn grade(findings: &[(String, Level, String)]) -> (&'static str, u32) {
    let (mut points, mut count) = (0.0_f64, 0.0_f64);
    for (_, level, _) in findings {
        match level {
            Level::Good => points += 1.0,
            Level::Warn => points += 0.5,
            Level::Missing => {}
            Level::Info => continue,
        }
        count += 1.0;
    }
    let percent = if count == 0.0 { 0 } else { (points * 100.0 / count).round() as u32 };
    let letter = match percent {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    };
    (letter, percent)
}

/// Résultat de la vérification facultative de la liste de préchargement : domaine interrogé et état, ou raison de l'échec.
type Registration = (Option<String>, Result<preload::Status, String>);

/// Interroge `hstspreload.org` (`api`) pour le domaine de la réponse finale ; sans objet pour une réponse en http://, une adresse IP ou un nom local.
fn check_registration(report: &Report, api: &str) -> Registration {
    let last = report.hops.last().expect("au moins une réponse");
    if !last.url.to_ascii_lowercase().starts_with("https://") {
        return (None, Err(tr("Sans objet : la réponse finale n'est pas en https://.", "Not applicable: the final response is not over https://.").into()));
    }
    match preload::host_of(&last.url).as_deref().and_then(preload::domain_for) {
        None => (None, Err(tr("Sans objet : adresse IP ou nom local, jamais inscriptibles.", "Not applicable: IP address or local name, which can never be registered.").into())),
        Some(domain) => {
            let status = preload::fetch_status(api, &domain).map_err(|e| tf!("Vérification impossible : {e}", "Check impossible: {e}"));
            (Some(domain), status)
        }
    }
}

/// Présente le rapport : chemin des redirections, en-têtes de sécurité attendus (HSTS, CSP, X-Frame-Options…), cookies et fuites d'information.
/// `registration` : résultat de la vérification facultative de la liste de préchargement.
fn render(report: &Report, registration: Option<Registration>) -> Output {
    let last = report.hops.last().expect("au moins une réponse");
    let https = last.url.to_ascii_lowercase().starts_with("https://");
    let mut findings = redirect_findings(&report.hops);
    findings.extend(audit(&last.headers, https));
    let mut preload_row = None;
    if let Some((domain, result)) = registration {
        match result {
            Ok(status) => {
                let header = header(&last.headers, "strict-transport-security").map(preload::parse_header);
                let (level, advice) = preload::advice(header.as_ref(), &status);
                let domain = domain.unwrap_or_default();
                preload_row = Some(format!("{} ({domain})", status.label()));
                findings.push((tf!("HSTS preload (liste, {domain})", "HSTS preload (list, {domain})"), level, advice));
            }
            Err(reason) => preload_row = Some(reason),
        }
    }
    let (letter, percent) = grade(&findings);
    let problems = findings.iter().filter(|(_, l, _)| matches!(l, Level::Missing | Level::Warn)).count();

    let mut summary = vec![
        (tr("Adresse finale", "Final address").to_string(), last.url.clone()),
        (tr("Code de réponse", "Response code").to_string(), format!("{} {}", last.status, status_text(last.status))),
        (tr("Redirections", "Redirects").to_string(), (report.hops.len() - 1).to_string()),
        (tr("Temps de la dernière réponse", "Time of the last response").to_string(), format!("{} ms", last.millis)),
        (tr("Points de sécurité à revoir", "Security points to review").to_string(), problems.to_string()),
        (tr("Note de sécurité", "Security grade").to_string(), tf!("{letter} ({percent} % des contrôles réussis)", "{letter} ({percent} % of the checks passed)")),
    ];
    if let Some(row) = preload_row {
        summary.push((tr("Liste de préchargement HSTS", "HSTS preload list").to_string(), row));
    }
    if report.too_many {
        summary.push((tr("Attention", "Warning").to_string(), tf!("Arrêt après {MAX_HOPS} redirections : la chaîne ne se termine peut-être jamais.", "Stopped after {MAX_HOPS} redirects: the chain may never end.")));
    }

    let mut grid = Grid::new(&[tr("Catégorie", "Category"), tr("Nom", "Name"), tr("Valeur ou constat", "Value or finding")]);
    for (i, hop) in report.hops.iter().enumerate() {
        grid.push(vec![tr("Étape", "Step").into(), format!("{}", i + 1), format!("{} → {} {} ({} ms)", hop.url, hop.status, status_text(hop.status), hop.millis)]);
    }
    for (name, level, note) in &findings {
        grid.push(vec![tf!("Sécurité : {}", "Security: {}", level.label()), name.clone(), note.clone()]);
    }
    for (k, v) in &last.headers {
        grid.push(vec![tr("En-tête", "Header").into(), k.clone(), v.clone()]);
    }
    let text = if problems == 0 {
        tr("Les protections courantes sont en place.", "The usual protections are in place.").to_string()
    } else {
        tf!("{problems} point(s) de sécurité à revoir : voir les lignes « Absent » et « À améliorer ».", "{problems} security point(s) to review: see the “Missing” and “To improve” lines.")
    };
    Output::table(summary).with_grid(grid).with_text(text)
}

/// Texte usuel d'un code de statut HTTP (200 OK, 404 Introuvable…).
fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => tr("Créé", "Created"),
        204 => tr("Sans contenu", "No content"),
        301 => tr("Déplacé définitivement", "Moved permanently"),
        302 => tr("Trouvé (redirection temporaire)", "Found (temporary redirect)"),
        303 => tr("Voir ailleurs", "See other"),
        307 => tr("Redirection temporaire", "Temporary redirect"),
        308 => tr("Redirection permanente", "Permanent redirect"),
        400 => tr("Requête incorrecte", "Bad request"),
        401 => tr("Authentification requise", "Authentication required"),
        403 => tr("Accès interdit", "Forbidden"),
        404 => tr("Introuvable", "Not found"),
        405 => tr("Méthode non autorisée", "Method not allowed"),
        429 => tr("Trop de requêtes", "Too many requests"),
        500 => tr("Erreur du serveur", "Server error"),
        502 => tr("Mauvaise passerelle", "Bad gateway"),
        503 => tr("Service indisponible", "Service unavailable"),
        504 => tr("Délai de la passerelle dépassé", "Gateway timeout"),
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    fn level_of(findings: &[(String, Level, String)], prefix: &str) -> Level {
        findings.iter().find(|(n, _, _)| n.starts_with(prefix)).unwrap_or_else(|| panic!("{prefix} absent")).1
    }

    #[test]
    fn urls_are_normalized_and_checked() {
        assert_eq!(normalize_url(" exemple.com ").unwrap(), "https://exemple.com");
        assert_eq!(normalize_url("http://a.fr/x").unwrap(), "http://a.fr/x");
        assert!(normalize_url("").is_err());
        assert!(normalize_url("ftp://a.fr").is_err());
        assert!(normalize_url("a b.fr").is_err());
    }

    #[test]
    fn relative_locations_are_resolved() {
        assert_eq!(resolve("https://a.fr/x/y", "/z"), "https://a.fr/z");
        assert_eq!(resolve("https://a.fr/x/y", "z"), "https://a.fr/x/z");
        assert_eq!(resolve("https://a.fr", "z"), "https://a.fr/z");
        assert_eq!(resolve("https://a.fr/x", "https://b.fr/"), "https://b.fr/");
        assert_eq!(resolve("https://a.fr/x", "//b.fr/q"), "https://b.fr/q");
    }

    #[test]
    fn a_bare_response_is_flagged_everywhere() {
        let f = audit(&h(&[("content-type", "text/html")]), true);
        for name in ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "Protection contre", "Referrer-Policy", "Permissions-Policy"] {
            assert_eq!(level_of(&f, name), Level::Missing, "{name}");
        }
    }

    #[test]
    fn a_hardened_response_is_good() {
        let f = audit(
            &h(&[
                ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
                ("Server", "nginx"),
            ]),
            true,
        );
        assert!(f.iter().all(|(_, l, _)| matches!(l, Level::Good | Level::Info)), "{f:?}");
    }

    #[test]
    fn weak_hsts_unsafe_csp_and_version_leaks_are_warned() {
        let f = audit(&h(&[("strict-transport-security", "max-age=3600"), ("content-security-policy", "script-src 'unsafe-inline'"), ("server", "Apache/2.4.41"), ("x-powered-by", "PHP/7.4")]), true);
        assert_eq!(level_of(&f, "Strict-Transport-Security"), Level::Warn);
        assert_eq!(level_of(&f, "Content-Security-Policy"), Level::Warn);
        assert_eq!(level_of(&f, "server"), Level::Warn);
        assert_eq!(level_of(&f, "x-powered-by"), Level::Warn);
    }

    #[test]
    fn cookie_attributes_are_checked_and_plain_http_is_noted() {
        let f = audit(&h(&[("set-cookie", "sid=abc; Path=/"), ("set-cookie", "ok=1; Secure; HttpOnly; SameSite=Lax")]), true);
        let bad = f.iter().find(|(n, _, _)| n == "Cookie sid").unwrap();
        assert_eq!(bad.1, Level::Warn);
        assert!(bad.2.contains("Secure") && bad.2.contains("HttpOnly") && bad.2.contains("SameSite"));
        assert_eq!(level_of(&f, "Cookie ok"), Level::Good);
        let http = audit(&h(&[]), false);
        assert_eq!(level_of(&http, "Strict-Transport-Security"), Level::Warn);
    }

    fn serve(responses: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for response in responses {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                s.write_all(response.as_bytes()).unwrap();
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn redirects_are_followed_step_by_step_against_a_real_server() {
        // Le serveur de test ne connaît pas son port à l'avance : on réserve deux écouteurs.
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let p2 = second.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut s, _) = second.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Content-Type-Options: nosniff\r\nServer: Test/1.0\r\nSet-Cookie: a=b\r\nConnection: close\r\n\r\nok").unwrap();
        });
        let first = serve(vec![format!("HTTP/1.1 301 Moved Permanently\r\nLocation: http://127.0.0.1:{p2}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")]);
        let report = fetch(&first).unwrap();
        assert_eq!(report.hops.len(), 2);
        assert_eq!(report.hops[0].status, 301);
        assert_eq!(report.hops[1].status, 200);
        assert!(report.hops[1].url.ends_with("/final"));
        assert!(!report.too_many);
        let out = render(&report, None);
        assert!(out.table.iter().any(|e| e.label == "Redirections" && e.value == "1"));
        let grid = out.grid.unwrap();
        assert!(grid.rows.iter().any(|r| r[0] == "En-tête" && r[1].eq_ignore_ascii_case("server") && r[2] == "Test/1.0"));
        assert!(grid.rows.iter().any(|r| r[1] == "Cookie a" && r[0].contains("À améliorer")));
    }

    /// Faux service d'inscription : répond une fois avec le JSON donné.
    fn fake_registry(json: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len());
            s.write_all(reply.as_bytes()).unwrap();
        });
        format!("http://127.0.0.1:{port}/api/v2/status")
    }

    /// Rapport d'une seule réponse finale en https:// avec les en-têtes donnés.
    fn https_report(host: &str, headers: &[(&str, &str)]) -> Report {
        Report { hops: vec![Hop { url: format!("https://{host}/"), status: 200, headers: h(headers), millis: 5 }], too_many: false }
    }

    #[test]
    fn the_hsts_header_is_checked_for_preloading_without_any_request() {
        let ready = audit(&h(&[("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")]), true);
        let line = ready.iter().find(|(n, _, _)| n.starts_with("HSTS preload")).unwrap();
        assert_eq!(line.1, Level::Info);
        assert!(line.2.contains("remplit les conditions"), "{}", line.2);
        let plain = audit(&h(&[("Strict-Transport-Security", "max-age=63072000")]), true);
        assert!(plain.iter().any(|(n, l, t)| n.starts_with("HSTS preload") && *l == Level::Info && t.contains("il manque includeSubDomains, preload")));
        assert!(!audit(&h(&[]), true).iter().any(|(n, _, _)| n.starts_with("HSTS preload")), "pas d'en-tête : rien à évaluer");
        // Information seulement : la note ne change pas.
        assert_eq!(grade(&ready).1, grade(&audit(&h(&[("Strict-Transport-Security", "max-age=63072000")]), true)).1);
    }

    #[test]
    fn the_registration_is_looked_up_only_when_asked_and_when_it_makes_sense() {
        let report = https_report("www.exemple.com", &[("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")]);
        let plain = render(&report, None);
        assert!(!plain.table.iter().any(|e| e.label == "Liste de préchargement HSTS"));

        let api = fake_registry(r#"{"name":"exemple.com","status":"preloaded"}"#);
        let (domain, status) = check_registration(&report, &api);
        assert_eq!(domain.as_deref(), Some("exemple.com"), "www. retiré");
        let out = render(&report, Some((domain, status)));
        let row = out.table.iter().find(|e| e.label == "Liste de préchargement HSTS").unwrap();
        assert_eq!(row.value, "Inscrit (précharge dans les navigateurs) (exemple.com)");
        let grid = out.grid.unwrap();
        assert!(grid.rows.iter().any(|r| r[0].contains("Correct") && r[1] == "HSTS preload (liste, exemple.com)"), "{:?}", grid.rows);

        // Inscrit mais en-tête retombé : point à revoir compté.
        let weak = https_report("exemple.com", &[("Strict-Transport-Security", "max-age=300")]);
        let api = fake_registry(r#"{"status":"preloaded"}"#);
        let out = render(&weak, Some(check_registration(&weak, &api)));
        assert!(out.grid.unwrap().rows.iter().any(|r| r[0].contains("À améliorer") && r[2].contains("retiré de la liste")));

        // Cas sans objet : aucune requête n'est faite (l'adresse de l'API est inutilisable exprès).
        let dead = "http://127.0.0.1:9/x";
        let (domain, result) = check_registration(&https_report("127.0.0.1", &[]), dead);
        assert!(domain.is_none() && result.unwrap_err().starts_with("Sans objet"));
        let http = Report { hops: vec![Hop { url: "http://exemple.com/".into(), status: 200, headers: vec![], millis: 1 }], too_many: false };
        assert!(check_registration(&http, dead).1.unwrap_err().contains("pas en https://"));
        // Service injoignable : l'outil continue et le dit.
        let (domain, result) = check_registration(&https_report("exemple.com", &[]), "http://127.0.0.1:1/x");
        let out = render(&https_report("exemple.com", &[]), Some((domain, result)));
        let row = out.table.iter().find(|e| e.label == "Liste de préchargement HSTS").unwrap();
        assert!(row.value.starts_with("Vérification impossible"), "{}", row.value);
    }

    #[test]
    fn a_redirect_loop_stops() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
            }
        });
        let report = fetch(&format!("http://127.0.0.1:{port}/")).unwrap();
        assert!(report.too_many);
        assert_eq!(report.hops.len(), MAX_HOPS);
    }

    #[test]
    fn an_unreachable_server_gives_a_readable_error() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let err = fetch(&format!("http://127.0.0.1:{port}/")).unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn csp_cors_redirects_and_grade_are_evaluated() {
        assert!(csp_weaknesses("default-src 'self'").is_none());
        assert!(csp_weaknesses("script-src *; object-src 'none'").unwrap().contains("n'importe où"));
        assert!(csp_weaknesses("img-src 'self'").unwrap().contains("ni script-src"));
        assert!(csp_weaknesses("script-src 'self' data:; object-src 'none'").unwrap().contains("trop larges"));
        let cors = audit(&h(&[("access-control-allow-origin", "*"), ("access-control-allow-credentials", "true")]), true);
        assert_eq!(level_of(&cors, "CORS"), Level::Warn);
        let open = audit(&h(&[("access-control-allow-origin", "*")]), true);
        assert_eq!(level_of(&open, "CORS"), Level::Info);
        let hop = |u: &str| Hop { url: u.into(), status: 200, headers: vec![], millis: 1 };
        assert_eq!(level_of(&redirect_findings(&[hop("http://a.fr"), hop("https://a.fr")]), "Redirection http"), Level::Good);
        assert_eq!(level_of(&redirect_findings(&[hop("http://a.fr")]), "Redirection http"), Level::Missing);
        assert_eq!(level_of(&redirect_findings(&[hop("https://a.fr"), hop("http://b.fr")]), "Redirection https"), Level::Warn);
        assert!(redirect_findings(&[hop("https://a.fr")]).is_empty());
        let good = vec![("a".to_string(), Level::Good, String::new()); 10];
        assert_eq!(grade(&good), ("A", 100));
        let mixed = vec![("a".to_string(), Level::Good, String::new()), ("b".to_string(), Level::Missing, String::new())];
        assert_eq!(grade(&mixed), ("D", 50));
        assert_eq!(grade(&[]).0, "F");
    }


    #[test]
    fn english_findings_levels_and_notes() {
        use multitool_core::i18n::{with_lang, Lang};
        let headers = vec![("Server".to_string(), "nginx/1.18".to_string()), ("Set-Cookie".to_string(), "sid=1".to_string())];
        let found = with_lang(Lang::En, || audit(&headers, true));
        assert!(found.iter().any(|(name, level, note)| name == "Strict-Transport-Security" && *level == Level::Missing && note.starts_with("The browser is not forced")), "{found:?}");
        assert!(found.iter().any(|(name, _, note)| name == "server: nginx/1.18" && note.starts_with("This header announces the server software")), "{found:?}");
        assert!(found.iter().any(|(name, _, note)| name == "Cookie sid" && note.starts_with("Missing attribute(s)")), "{found:?}");
        assert_eq!(with_lang(Lang::En, || Level::Warn.label()), "To improve");
        assert_eq!(with_lang(Lang::Fr, || Level::Warn.label()), "À améliorer");
    }
}
