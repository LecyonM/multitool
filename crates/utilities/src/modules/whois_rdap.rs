//! « Whois / RDAP » : qui possède un nom de domaine, une adresse IP ou un numéro d'AS, chez quel bureau d'enregistrement,
//! jusqu'à quand. Utilise RDAP, le successeur officiel de Whois (réponses structurées en JSON, service public et gratuit,
//! `rdap.org` renvoie vers le registre compétent). Les données personnelles sont le plus souvent masquées par les registres.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::{json, Value};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(WhoisRdap));
}

pub struct WhoisRdap;

const BOOTSTRAP: &str = "https://rdap.org";

impl Utility for WhoisRdap {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "whois_rdap",
            tr("Whois / RDAP", "Whois / RDAP"),
            tr("Propriétaire, bureau d'enregistrement, dates d'expiration et serveurs de noms d'un domaine ; réseau et organisme d'une adresse IP ou d'un numéro d'AS.", "Owner, registrar, expiry dates and name servers of a domain; network and organisation of an IP address or an AS number."),
            "Internet",
        ).watchable().order(20)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::text("query", tr("Domaine, adresse IP ou numéro d'AS", "Domain, IP address or AS number"))
            .default_value(json!("wikipedia.org"))
            .placeholder(tr("exemple.com, 8.8.8.8, 2001:4860::8888 ou AS15169", "example.com, 8.8.8.8, 2001:4860::8888 or AS15169")),
        Field::textarea("more", tr("Surveiller plusieurs domaines (un par ligne, ajoutés au champ ci-dessus)", "Watch several domains (one per line, added to the field above)"))
            .placeholder(tr("exemple.fr\nmonsite.com", "example.fr\nmysite.com"))
            .optional().advanced()]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let query = classify(&input.string("query")).map_err(UtilityError::InvalidInput)?;
        let more = input.string("more");
        if !more.trim().is_empty() {
            let mut queries = vec![query];
            for line in more.lines().map(str::trim).filter(|l| !l.is_empty()) {
                queries.push(classify(line).map_err(|e| UtilityError::InvalidInput(tf!("« {line} » : {e}", "“{line}”: {e}")))?);
            }
            if queries.len() > 30 {
                return Err(UtilityError::InvalidInput(tr("30 domaines au plus à la fois.", "30 domains at most at a time.").into()));
            }
            let results: Vec<Result<Value, String>> = std::thread::scope(|s| {
                let handles: Vec<_> = queries.iter().map(|q| s.spawn(move || fetch(BOOTSTRAP, q))).collect();
                handles.into_iter().map(|h| h.join().unwrap_or(Err(tr("erreur interne", "internal error").into()))).collect()
            });
            return Ok(watch_table(&queries, &results, now_secs()));
        }
        let json = fetch(BOOTSTRAP, &query).map_err(UtilityError::Failed)?;
        Ok(summarize(&query, &json, now_secs()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    Domain(String),
    Ip(IpAddr),
    Asn(u32),
}

/// Reconnaît ce qui est saisi : nom de domaine, adresse IP ou numéro d'AS (AS15169) ; accepte une adresse web complète et nettoie la saisie.
pub fn classify(text: &str) -> Result<Query, String> {
    let mut t = text.trim();
    if t.is_empty() {
        return Err(tr("Saisissez un domaine, une adresse IP ou un numéro d'AS (AS15169).", "Enter a domain, an IP address or an AS number (AS15169).").into());
    }
    if let Some((_, rest)) = t.split_once("://") {
        t = rest;
    }
    t = t.split(['/', '?', '#']).next().unwrap_or(t).trim_end_matches('.');
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(Query::Ip(ip));
    }
    let upper = t.to_ascii_uppercase();
    if let Some(n) = upper.strip_prefix("AS") {
        if let Ok(n) = n.parse::<u32>() {
            return Ok(Query::Asn(n));
        }
    }
    if !t.is_ascii() {
        return Err(tr("Utilisez la forme ASCII (punycode, xn--…) pour un nom de domaine international.", "Use the ASCII form (punycode, xn--…) for an internationalised domain name.").into());
    }
    let domain = t.to_ascii_lowercase();
    let valid = domain.contains('.')
        && domain.len() <= 253
        && domain.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    if !valid {
        return Err(tr("Ce n'est ni un nom de domaine, ni une adresse IP, ni un numéro d'AS valide.", "This is neither a domain name, nor an IP address, nor a valid AS number.").into());
    }
    Ok(Query::Domain(domain))
}

/// Adresse de la requête RDAP pour un domaine, une IP ou un AS, à partir de l'URL du service.
fn url_for(base: &str, q: &Query) -> String {
    match q {
        Query::Domain(d) => format!("{base}/domain/{d}"),
        Query::Ip(ip) => format!("{base}/ip/{ip}"),
        Query::Asn(n) => format!("{base}/autnum/{n}"),
    }
}

/// Interroge le service RDAP (délai de 15 s) et renvoie le JSON ; les erreurs courantes (hors ligne, délai, 404, 429) sont expliquées en français.
pub fn fetch(base: &str, q: &Query) -> Result<Value, String> {
    let config = ureq::Agent::config_builder()
        .user_agent(tr("Multitool (RDAP)", "Multitool (RDAP)"))
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(&url_for(base, q))
        .header("Accept", "application/rdap+json, application/json")
        .call()
        .map_err(|e| match e {
            ureq::Error::HostNotFound => tr("Service RDAP introuvable (pas de connexion internet ?).", "RDAP service not found (no internet connection?).").to_string(),
            ureq::Error::Timeout(_) => tr("Le service RDAP ne répond pas (délai dépassé).", "The RDAP service does not answer (timed out).").to_string(),
            other => tf!("Requête RDAP impossible : {other}", "RDAP request impossible: {other}"),
        })?;
    match response.status().as_u16() {
        200 => {
            let text = response.body_mut().read_to_string().map_err(|e| tf!("Réponse illisible : {e}", "Unreadable answer: {e}"))?;
            serde_json::from_str(&text).map_err(|e| tf!("Réponse RDAP illisible : {e}", "Unreadable RDAP answer: {e}"))
        }
        404 => Err(match q {
            Query::Domain(d) => tf!("Aucun enregistrement RDAP pour « {d} » : domaine non enregistré, ou extension sans service RDAP.", "No RDAP record for “{d}”: domain not registered, or extension without an RDAP service."),
            _ => tr("Aucun enregistrement RDAP pour cette ressource.", "No RDAP record for this resource.").to_string(),
        }),
        429 => Err(tr("Trop de requêtes : le service RDAP demande d'attendre un peu.", "Too many requests: the RDAP service asks you to wait a little.").into()),
        code => Err(tf!("Le service RDAP a répondu {code}.", "The RDAP service answered {code}.")),
    }
}

/// Heure actuelle en secondes depuis 1970.
fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Numéro de jour (depuis 1970) d'une date du calendrier grégorien.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `AAAA-MM-JJ…` -> jours depuis 1970.
fn day_number(date: &str) -> Option<i64> {
    let d = date.get(..10)?;
    let mut p = d.split('-');
    Some(days_from_civil(p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?))
}

/// Texte non vide d'une clé du JSON, s'il existe.
fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
}

/// Traduit un statut RDAP (`client transfer prohibited`…) en une expression française compréhensible.
fn translate_status(s: &str) -> String {
    match s {
        "active" | "ok" => tr("actif", "active"),
        "client transfer prohibited" => tr("transfert verrouillé par le titulaire", "transfer locked by the holder"),
        "server transfer prohibited" => tr("transfert verrouillé par le registre", "transfer locked by the registry"),
        "client update prohibited" => tr("modification verrouillée par le titulaire", "change locked by the holder"),
        "server update prohibited" => tr("modification verrouillée par le registre", "change locked by the registry"),
        "client delete prohibited" => tr("suppression verrouillée par le titulaire", "deletion locked by the holder"),
        "server delete prohibited" => tr("suppression verrouillée par le registre", "deletion locked by the registry"),
        "client hold" | "server hold" => tr("suspendu (ne répond plus)", "suspended (does not answer)"),
        "pending delete" => tr("suppression en cours", "deletion in progress"),
        "redemption period" => tr("période de rédemption (domaine expiré, récupérable)", "redemption period (expired domain, recoverable)"),
        "pending transfer" => tr("transfert en cours", "transfer in progress"),
        "inactive" => tr("inactif", "inactive"),
        "associated" => tr("associé", "associated"),
        other => return other.to_string(),
    }
    .to_string()
}

/// Date de l'événement RDAP demandé (`registration`, `expiration`…), s'il est présent.
fn event_date(v: &Value, action: &str) -> Option<String> {
    v.get("events")?.as_array()?.iter().find(|e| e.get("eventAction").and_then(Value::as_str) == Some(action)).and_then(|e| text(e, "eventDate"))
}

/// Valeur d'une propriété vCard (nom, organisation, courriel…) d'une entité RDAP.
fn vcard_field(entity: &Value, name: &str) -> Option<String> {
    let props = entity.get("vcardArray")?.as_array()?.get(1)?.as_array()?;
    props.iter().find_map(|p| {
        let p = p.as_array()?;
        if p.first()?.as_str()? == name {
            p.get(3).and_then(|v| v.as_str().map(str::to_string))
        } else {
            None
        }
    })
}

/// Entités RDAP qui ont le rôle indiqué (registrar, titulaire, contact technique…).
fn entities_with_role<'a>(v: &'a Value, role: &str) -> Vec<&'a Value> {
    v.get("entities")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|e| e.get("roles").and_then(Value::as_array).is_some_and(|r| r.iter().any(|x| x.as_str() == Some(role)))).collect())
        .unwrap_or_default()
}

/// Date au format AAAA-MM-JJ ; pour une expiration, ajoute le temps restant (ou écoulé) en jours.
fn date_line(date: &str, now: i64, expiry: bool) -> String {
    let shown = date.get(..10).unwrap_or(date).to_string();
    if !expiry {
        return shown;
    }
    match day_number(date) {
        Some(n) => {
            let left = n - now.div_euclid(86_400);
            if left < 0 {
                tf!("{shown} (expiré depuis {} jour(s))", "{shown} (expired {} day(s) ago)", -left)
            } else if left <= 30 {
                tf!("{shown} (expire dans {left} jour(s))", "{shown} (expires in {left} day(s))")
            } else {
                tf!("{shown} (dans {left} jours)", "{shown} (in {left} days)")
            }
        }
        None => shown,
    }
}

/// Tableau de surveillance des échéances : les domaines qui expirent le plus tôt d'abord.
pub fn watch_table(queries: &[Query], results: &[Result<Value, String>], now: i64) -> Output {
    let label = |q: &Query| match q {
        Query::Domain(d) => d.clone(),
        Query::Ip(ip) => ip.to_string(),
        Query::Asn(n) => format!("AS{n}"),
    };
    let mut lines: Vec<(i64, Vec<String>)> = Vec::new();
    let (mut soon, mut failed) = (0, 0);
    for (q, result) in queries.iter().zip(results) {
        match result {
            Err(e) => {
                failed += 1;
                lines.push((i64::MIN, vec![label(q), "—".into(), "—".into(), "—".into(), e.clone()]));
            }
            Ok(v) => {
                let expiry = event_date(v, "expiration");
                let left = expiry.as_deref().and_then(day_number).map(|n| n - now.div_euclid(86_400));
                if left.is_some_and(|l| l <= 30) {
                    soon += 1;
                }
                let registrar = entities_with_role(v, "registrar").first().and_then(|e| vcard_field(e, "fn").or_else(|| text(e, "handle")));
                let signed = v.get("secureDNS").and_then(|s| s.get("delegationSigned")).and_then(Value::as_bool);
                lines.push((
                    left.unwrap_or(i64::MAX),
                    vec![
                        label(q),
                        expiry.as_deref().map_or("—".into(), |d| d.get(..10).unwrap_or(d).to_string()),
                        left.map_or("—".into(), |l| l.to_string()),
                        registrar.unwrap_or_else(|| "—".into()),
                        signed.map_or("—".into(), |s| if s { tr("DNSSEC activé", "DNSSEC enabled").into() } else { tr("DNSSEC non activé", "DNSSEC not enabled").into() }),
                    ],
                ));
            }
        }
    }
    lines.sort_by_key(|(k, _)| *k);
    let mut grid = Grid::new(&[tr("Domaine", "Domain"), tr("Expire le", "Expires on"), tr("Jours restants", "Days left"), tr("Bureau d'enregistrement", "Registrar"), tr("Remarque", "Note")]);
    for (_, cells) in lines {
        grid.push(cells);
    }
    let text = if soon > 0 {
        tf!("{soon} domaine(s) expirent dans 30 jours ou moins (ou sont expirés) : renouvelez-les chez leur bureau d'enregistrement.", "{soon} domain(s) expire within 30 days or less (or have expired): renew them with their registrar.")
    } else if failed == 0 {
        tr("Aucune échéance dans les 30 prochains jours.", "No expiry in the next 30 days.").into()
    } else {
        String::new()
    };
    Output::table(vec![
        (tr("Éléments vérifiés", "Items checked").to_string(), queries.len().to_string()),
        (tr("À renouveler (30 jours ou moins)", "To renew (30 days or less)").into(), soon.to_string()),
        (tr("Sans réponse du registre", "No answer from the registry").into(), failed.to_string()),
    ])
    .with_grid(grid)
    .with_text(text)
}

/// Résume la réponse RDAP en tableau lisible : dates, statuts, registraire, serveurs de noms ou réseau, selon le type de ressource.
pub fn summarize(q: &Query, v: &Value, now: i64) -> Output {
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut push = |k: &str, val: Option<String>| {
        if let Some(val) = val {
            rows.push((k.to_string(), val));
        }
    };
    match q {
        Query::Domain(_) => {
            push(tr("Domaine", "Domain"), text(v, "ldhName").or_else(|| text(v, "unicodeName")));
            let status: Vec<String> = v.get("status").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(translate_status).collect()).unwrap_or_default();
            if !status.is_empty() {
                push(tr("Statut", "Status"), Some(status.join(tr(" ; ", "; "))));
            }
            push(tr("Enregistré le", "Registered on"), event_date(v, "registration").map(|d| date_line(&d, now, false)));
            push(tr("Expire le", "Expires on"), event_date(v, "expiration").map(|d| date_line(&d, now, true)));
            push(tr("Dernière modification", "Last modified"), event_date(v, "last changed").map(|d| date_line(&d, now, false)));
            let registrar = entities_with_role(v, "registrar").first().and_then(|e| vcard_field(e, "fn").or_else(|| text(e, "handle")));
            push(tr("Bureau d'enregistrement", "Registrar"), registrar);
            let registrant = entities_with_role(v, "registrant").first().and_then(|e| vcard_field(e, "fn").or_else(|| vcard_field(e, "org")));
            push(tr("Titulaire", "Holder"), registrant.or(Some(tr("masqué par le registre (protection des données personnelles)", "hidden by the registry (personal data protection)").into())));
            let ns: Vec<String> = v.get("nameservers").and_then(Value::as_array).map(|a| a.iter().filter_map(|n| text(n, "ldhName")).map(|s| s.to_ascii_lowercase()).collect()).unwrap_or_default();
            if !ns.is_empty() {
                push(tr("Serveurs de noms", "Name servers"), Some(ns.join(", ")));
            }
            if let Some(signed) = v.get("secureDNS").and_then(|s| s.get("delegationSigned")).and_then(Value::as_bool) {
                push("DNSSEC", Some(if signed { tr("activé", "enabled").into() } else { tr("non activé", "not enabled").into() }));
            }
        }
        Query::Ip(_) | Query::Asn(_) => {
            push(tr("Nom du réseau", "Network name"), text(v, "name"));
            push(tr("Identifiant", "Identifier"), text(v, "handle"));
            if let (Some(a), Some(b)) = (text(v, "startAddress"), text(v, "endAddress")) {
                push(tr("Plage d'adresses", "Address range"), Some(format!("{a} – {b}")));
            } else if let (Some(a), Some(b)) = (v.get("startAutnum").and_then(Value::as_u64), v.get("endAutnum").and_then(Value::as_u64)) {
                push(tr("Plage d'AS", "AS range"), Some(if a == b { format!("AS{a}") } else { format!("AS{a} – AS{b}") }));
            }
            let cidrs: Vec<String> = v
                .get("cidr0_cidrs")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|c| {
                            let p = c.get("v4prefix").or_else(|| c.get("v6prefix")).and_then(Value::as_str)?;
                            Some(format!("{p}/{}", c.get("length").and_then(Value::as_u64)?))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !cidrs.is_empty() {
                push(tr("Réseau (CIDR)", "Network (CIDR)"), Some(cidrs.join(", ")));
            }
            push(tr("Type", "Type"), text(v, "type"));
            push(tr("Pays", "Country"), text(v, "country"));
            push(tr("Enregistré le", "Registered on"), event_date(v, "registration").map(|d| date_line(&d, now, false)));
            push(tr("Dernière modification", "Last modified"), event_date(v, "last changed").map(|d| date_line(&d, now, false)));
            let org = v
                .get("entities")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().find_map(|e| vcard_field(e, "fn").or_else(|| vcard_field(e, "org"))));
            push(tr("Organisme", "Organisation"), org);
        }
    }
    let notes: Vec<String> = v.get("notices").and_then(Value::as_array).map(|a| a.iter().filter_map(|n| n.get("description").and_then(Value::as_array)).filter_map(|d| d.first().and_then(Value::as_str)).take(2).map(str::to_string).collect()).unwrap_or_default();
    let empty = rows.is_empty();
    let mut out = Output::table(rows);
    if empty {
        out = out.with_text(tr("La réponse du registre ne contient aucune information exploitable.", "The registry's answer contains no usable information."));
    } else if !notes.is_empty() {
        out = out.with_text(notes.join("\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn queries_are_classified() {
        assert_eq!(classify("Exemple.COM.").unwrap(), Query::Domain("exemple.com".into()));
        assert_eq!(classify("https://www.exemple.com/page?x").unwrap(), Query::Domain("www.exemple.com".into()));
        assert_eq!(classify("8.8.8.8").unwrap(), Query::Ip("8.8.8.8".parse().unwrap()));
        assert_eq!(classify("2001:4860::8888").unwrap(), Query::Ip("2001:4860::8888".parse().unwrap()));
        assert_eq!(classify("as15169").unwrap(), Query::Asn(15169));
        assert!(classify("").is_err());
        assert!(classify("pasdepoint").is_err());
        assert!(classify("a b.fr").is_err());
        assert!(classify("-a.fr").is_err());
        assert!(classify("café.fr").unwrap_err().contains("punycode"));
    }

    #[test]
    fn day_numbers_match_known_dates() {
        assert_eq!(day_number("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(day_number("2000-03-01"), Some(11_017));
        assert_eq!(day_number("n'importe quoi"), None);
    }

    fn domain_json() -> Value {
        json!({
            "objectClassName": "domain", "ldhName": "EXEMPLE.COM",
            "status": ["client transfer prohibited", "active"],
            "events": [
                {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:38Z"}],
            "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
            "secureDNS": {"delegationSigned": true},
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Registrar Test SA"]]]}],
            "notices": [{"title": "Terms", "description": ["Conditions d'utilisation du service."]}]
        })
    }

    fn value<'a>(out: &'a Output, label: &str) -> &'a str {
        &out.table.iter().find(|e| e.label == label).unwrap_or_else(|| panic!("{label} absent")).value
    }

    #[test]
    fn a_domain_answer_is_summarized_in_french() {
        let now = day_number("2026-12-09").unwrap() * 86_400;
        let out = summarize(&Query::Domain("exemple.com".into()), &domain_json(), now);
        assert_eq!(value(&out, "Domaine"), "EXEMPLE.COM");
        assert_eq!(value(&out, "Statut"), "transfert verrouillé par le titulaire ; actif");
        assert_eq!(value(&out, "Enregistré le"), "1995-08-14");
        assert!(value(&out, "Expire le").starts_with("2030-08-13 (dans "), "{}", value(&out, "Expire le"));
        assert_eq!(value(&out, "Bureau d'enregistrement"), "Registrar Test SA");
        assert!(value(&out, "Titulaire").starts_with("masqué"));
        assert_eq!(value(&out, "Serveurs de noms"), "a.iana-servers.net, b.iana-servers.net");
        assert_eq!(value(&out, "DNSSEC"), "activé");
        assert!(out.text.contains("Conditions"));
    }

    #[test]
    fn expiry_wording_depends_on_the_remaining_time() {
        let day = |s: &str| day_number(s).unwrap() * 86_400;
        assert_eq!(date_line("2026-12-20T00:00:00Z", day("2026-12-09"), true), "2026-12-20 (expire dans 11 jour(s))");
        assert_eq!(date_line("2026-12-01T00:00:00Z", day("2026-12-09"), true), "2026-12-01 (expiré depuis 8 jour(s))");
        assert_eq!(date_line("2027-12-09T00:00:00Z", day("2026-12-09"), true), "2027-12-09 (dans 365 jours)");
    }

    #[test]
    fn an_ip_answer_is_summarized() {
        let v = json!({
            "objectClassName": "ip network", "handle": "NET-8-8-8-0-2", "name": "GOGL", "type": "DIRECT ALLOCATION",
            "startAddress": "8.8.8.0", "endAddress": "8.8.8.255", "country": "US",
            "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
            "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]]}],
            "events": [{"eventAction": "registration", "eventDate": "2023-12-28T17:24:56Z"}]
        });
        let out = summarize(&Query::Ip("8.8.8.8".parse().unwrap()), &v, 0);
        assert_eq!(value(&out, "Nom du réseau"), "GOGL");
        assert_eq!(value(&out, "Plage d'adresses"), "8.8.8.0 – 8.8.8.255");
        assert_eq!(value(&out, "Réseau (CIDR)"), "8.8.8.0/24");
        assert_eq!(value(&out, "Organisme"), "Google LLC");
        assert_eq!(value(&out, "Pays"), "US");
        let asn = summarize(&Query::Asn(15169), &json!({"handle": "AS15169", "name": "GOOGLE", "startAutnum": 15169, "endAutnum": 15169}), 0);
        assert_eq!(value(&asn, "Plage d'AS"), "AS15169");
        let empty = summarize(&Query::Asn(1), &json!({}), 0);
        assert!(empty.text.contains("aucune information"));
    }

    fn serve_once(status_line: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let response = format!("HTTP/1.1 {status_line}\r\nContent-Type: application/rdap+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(request.starts_with("GET /domain/exemple.com "), "{request}");
            assert!(request.to_ascii_lowercase().contains("application/rdap+json"));
            s.write_all(response.as_bytes()).unwrap();
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn the_service_is_queried_and_errors_are_explained() {
        let q = Query::Domain("exemple.com".into());
        let base = serve_once("200 OK", &domain_json().to_string());
        let v = fetch(&base, &q).unwrap();
        assert_eq!(v["ldhName"], "EXEMPLE.COM");
        let base = serve_once("404 Not Found", "{}");
        assert!(fetch(&base, &q).unwrap_err().contains("Aucun enregistrement"));
        let base = serve_once("429 Too Many Requests", "{}");
        assert!(fetch(&base, &q).unwrap_err().contains("Trop de requêtes"));
        let base = serve_once("200 OK", "pas du json");
        assert!(fetch(&base, &q).unwrap_err().contains("illisible"));
    }

    #[test]
    fn the_watch_table_sorts_by_expiry() {
        let domain = |d: &str| Query::Domain(d.into());
        let rdap = |date: &str| json!({"events":[{"eventAction":"expiration","eventDate":date}],"secureDNS":{"delegationSigned":true}});
        let now = day_number("2026-12-20T00:00:00Z").unwrap() * 86_400;
        let out = watch_table(
            &[domain("loin.fr"), domain("proche.fr"), domain("muet.fr")],
            &[Ok(rdap("2027-12-20T00:00:00Z")), Ok(rdap("2026-12-30T00:00:00Z")), Err("registre injoignable".into())],
            now,
        );
        let grid = out.grid.unwrap();
        assert_eq!(grid.rows[0][0], "muet.fr");
        assert_eq!(grid.rows[1][0], "proche.fr");
        assert_eq!(grid.rows[1][2], "10");
        assert_eq!(grid.rows[2][0], "loin.fr");
        assert_eq!(out.table[1].value, "1");
        assert!(out.text.contains("30 jours"));
    }

    #[test]
    fn the_english_summary_has_english_labels_and_wording() {
        use multitool_core::i18n::{with_lang, Lang};
        let now = day_number("2026-12-09").unwrap() * 86_400;
        let out = with_lang(Lang::En, || summarize(&Query::Domain("exemple.com".into()), &domain_json(), now));
        assert_eq!(value(&out, "Domain"), "EXEMPLE.COM");
        assert_eq!(value(&out, "Status"), "transfer locked by the holder; active");
        assert_eq!(value(&out, "Registered on"), "1995-08-14");
        assert!(value(&out, "Expires on").starts_with("2030-08-13 (in "), "{}", value(&out, "Expires on"));
        assert!(value(&out, "Holder").starts_with("hidden by the registry"));
        assert_eq!(value(&out, "Name servers"), "a.iana-servers.net, b.iana-servers.net");
        assert_eq!(value(&out, "DNSSEC"), "enabled");
        let day = |s: &str| day_number(s).unwrap() * 86_400;
        with_lang(Lang::En, || {
            assert_eq!(date_line("2026-12-20T00:00:00Z", day("2026-12-09"), true), "2026-12-20 (expires in 11 day(s))");
            assert_eq!(date_line("2026-12-01T00:00:00Z", day("2026-12-09"), true), "2026-12-01 (expired 8 day(s) ago)");
        });
    }
}
