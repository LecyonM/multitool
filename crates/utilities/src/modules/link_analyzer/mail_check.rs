//! Analyse des en-têtes d'un courriel (« Afficher l'original » dans la messagerie) : qui l'a vraiment envoyé, par où il est passé,
//! et si l'expéditeur a été authentifié (SPF, DKIM, DMARC). Rien n'est envoyé : tout se lit dans le texte collé.

use super::brands::BRANDS;
use super::{url_check, Finding, Severity};
use crate::modules::encoding_toolbox::{b64_decode, days_from_civil};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Résultat de l'analyse : lignes de synthèse, constats, et chemin parcouru par le message.
#[derive(Debug)]
pub struct Report {
    pub rows: Vec<(String, String)>,
    pub findings: Vec<Finding>,
    pub hops: Vec<Vec<String>>,
}

/// Construit un constat de gravité donnée.
fn finding(severity: Severity, text: impl Into<String>) -> Finding {
    Finding { severity, text: text.into() }
}

/// En-têtes « dépliés » (une ligne par en-tête), arrêtés à la première ligne vide, avec leur nom en minuscules.
fn parse_headers(text: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            if headers.is_empty() {
                continue;
            }
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            if !name.is_empty() && !name.contains(char::is_whitespace) {
                headers.push((name.to_lowercase(), value.trim().to_string()));
            }
        }
    }
    headers
}

/// Valeurs de tous les en-têtes de ce nom (en minuscules), dans l'ordre du message.
fn all<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
}

/// Valeur du premier en-tête de ce nom, s'il existe.
fn first<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    all(headers, name).into_iter().next()
}

/// Décode les « mots encodés » (`=?UTF-8?B?…?=`, `=?ISO-8859-1?Q?…?=`) d'un en-tête.
pub fn decode_words(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    let mut last_was_encoded = false;
    while let Some(start) = rest.find("=?") {
        let before = &rest[..start];
        let Some(decoded) = decode_one(&rest[start..]) else {
            out.push_str(&rest[..start + 2]);
            rest = &rest[start + 2..];
            last_was_encoded = false;
            continue;
        };
        // Les espaces entre deux mots encodés qui se suivent ne s'affichent pas.
        if !(last_was_encoded && before.trim().is_empty()) {
            out.push_str(before);
        }
        out.push_str(&decoded.0);
        rest = &rest[start + decoded.1..];
        last_was_encoded = true;
    }
    out.push_str(rest);
    out
}

/// Décode un mot encodé au début de `text` ; renvoie le texte et la longueur consommée.
fn decode_one(text: &str) -> Option<(String, usize)> {
    let body = text.strip_prefix("=?")?;
    let end = body.find("?=")?;
    let mut parts = body[..end].splitn(3, '?');
    let (charset, encoding, data) = (parts.next()?, parts.next()?, parts.next()?);
    let bytes = match encoding.to_ascii_uppercase().as_str() {
        "B" => b64_decode(data).ok()?,
        "Q" => {
            let raw = data.replace('_', " ");
            let raw = raw.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < raw.len() {
                if raw[i] == b'=' && i + 3 <= raw.len() {
                    out.push(u8::from_str_radix(std::str::from_utf8(&raw[i + 1..i + 3]).ok()?, 16).ok()?);
                    i += 3;
                } else {
                    out.push(raw[i]);
                    i += 1;
                }
            }
            out
        }
        _ => return None,
    };
    let text = match charset.to_ascii_lowercase().as_str() {
        "iso-8859-1" | "latin1" | "windows-1252" => bytes.iter().map(|&b| b as char).collect(),
        _ => String::from_utf8_lossy(&bytes).into_owned(),
    };
    Some((text, 2 + end + 2))
}

/// Sépare « Nom affiché <adresse> » en (nom, adresse en minuscules).
fn address(value: &str) -> (String, String) {
    let decoded = decode_words(value);
    if let (Some(open), Some(close)) = (decoded.rfind('<'), decoded.rfind('>')) {
        if open < close {
            let name = decoded[..open].trim().trim_matches('"').trim().to_string();
            return (name, decoded[open + 1..close].trim().to_lowercase());
        }
    }
    (String::new(), decoded.trim().to_lowercase())
}

/// Domaine d'une adresse (« nom@exemple.fr » ou « Nom <nom@exemple.fr> » donne « exemple.fr »).
fn domain_of(addr: &str) -> String {
    addr.rsplit_once('@').map(|(_, d)| d.trim().trim_end_matches('>').to_string()).unwrap_or_default()
}

/// Domaine principal (« exemple.co.uk » pour « mail.exemple.co.uk ») : mêmes règles que l'analyse de liens.
fn base_domain(domain: &str) -> String {
    let labels: Vec<&str> = domain.split('.').collect();
    let n = labels.len();
    if n >= 3 && matches!(labels[n - 2..].join(".").as_str(), "co.uk" | "org.uk" | "gov.uk" | "ac.uk" | "com.au" | "co.jp" | "com.br" | "gouv.fr" | "asso.fr" | "com.fr") {
        return labels[n - 3..].join(".");
    }
    labels[n.saturating_sub(2)..].join(".")
}

/// Date d'en-tête (`Tue, 24 Dec 2026 10:15:30 +0100`) en secondes Unix.
fn parse_date(text: &str) -> Option<i64> {
    let text = text.split(';').next_back()?.trim();
    let text = text.split_once(',').map_or(text, |(_, rest)| rest).trim();
    let parts: Vec<&str> = text.split_whitespace().collect();
    let day: i64 = parts.first()?.parse().ok()?;
    let month = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"].iter().position(|m| parts.get(1).is_some_and(|p| p.to_lowercase().starts_with(m)))? as i64 + 1;
    let year: i64 = parts.get(2)?.parse().ok()?;
    let clock: Vec<i64> = parts.get(3)?.split(':').map(|n| n.parse().ok()).collect::<Option<_>>()?;
    let zone = parts.get(4).copied().unwrap_or("+0000");
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let digits = zone.trim_start_matches(['+', '-']);
    let offset = if digits.len() == 4 { sign * (digits[..2].parse::<i64>().ok()? * 3600 + digits[2..].parse::<i64>().ok()? * 60) } else { 0 };
    let days = days_from_civil(year, month as u32, day as u32);
    Some(days * 86_400 + clock.first()? * 3600 + clock.get(1).copied().unwrap_or(0) * 60 + clock.get(2).copied().unwrap_or(0) - offset)
}

/// Résultat d'une vérification (`spf=pass`, `dkim=fail`, `dmarc=pass`…) lu dans les en-têtes d'authentification.
fn auth_result(headers: &[(String, String)], method: &str) -> Option<String> {
    let needle = format!("{method}=");
    for value in all(headers, "authentication-results") {
        let lower = value.to_lowercase();
        for (at, _) in lower.match_indices(&needle) {
            let boundary = at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric();
            if boundary {
                let result: String = lower[at + needle.len()..].chars().take_while(|c| c.is_ascii_alphabetic()).collect();
                if !result.is_empty() {
                    return Some(result);
                }
            }
        }
    }
    if method == "spf" {
        return first(headers, "received-spf").and_then(|v| v.split_whitespace().next()).map(|w| w.to_lowercase());
    }
    None
}

/// Adresses IPv4 entre crochets ou parenthèses dans une ligne « Received ».
fn ip_in(text: &str) -> Option<String> {
    let mut best = None;
    for part in text.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == ':' || c.is_ascii_hexdigit())) {
        if part.parse::<std::net::IpAddr>().is_ok() {
            best = Some(part.to_string());
            break;
        }
    }
    best
}

/// Vrai pour une adresse routable sur Internet (ni privée, ni locale, ni de liaison) ; faux si le texte n'est pas une adresse.
fn is_public_ip(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()),
        Ok(std::net::IpAddr::V6(v6)) => !(v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00),
        Err(_) => false,
    }
}

/// Relais traversés, du premier (expéditeur) au dernier (boîte du destinataire) : `[numéro, de, adresse IP, vers, date]`.
fn hops(headers: &[(String, String)]) -> Vec<Vec<String>> {
    let mut received: Vec<&str> = all(headers, "received");
    received.reverse();
    received
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let lower = line.to_lowercase();
            let word_after = |key: &str| -> String {
                lower.find(key).map(|at| line[at + key.len()..].split_whitespace().next().unwrap_or("").trim_matches(|c| matches!(c, '(' | ')' | ';')).to_string()).unwrap_or_default()
            };
            let from_part = lower.find("from ").map(|at| &line[at..]).unwrap_or("");
            let from_part = from_part.split(" by ").next().unwrap_or(from_part);
            let date = line.rsplit_once(';').map(|(_, d)| d.trim().to_string()).unwrap_or_default();
            vec![(i + 1).to_string(), word_after("from "), ip_in(from_part).unwrap_or_default(), word_after(" by "), date]
        })
        .collect()
}

/// Constats sur l'authentification de l'expéditeur.
fn check_authentication(headers: &[(String, String)], findings: &mut Vec<Finding>, rows: &mut Vec<(String, String)>) {
    let (spf, dkim, dmarc) = (auth_result(headers, "spf"), auth_result(headers, "dkim"), auth_result(headers, "dmarc"));
    for (name, result, meaning) in [
        ("SPF", &spf, tr("le serveur qui a envoyé le message est-il autorisé par le domaine de l'expéditeur ?", "is the server that sent the message authorised by the sender's domain?")),
        ("DKIM", &dkim, tr("la signature numérique du message est-elle valide ?", "is the message's digital signature valid?")),
        ("DMARC", &dmarc, tr("le domaine de l'expéditeur confirme-t-il que le message est bien de lui ?", "does the sender's domain confirm that the message really is from it?")),
    ] {
        match result.as_deref() {
            Some(r @ ("pass" | "bestguesspass")) => rows.push((name.into(), tf!("réussi ({r})", "passed ({r})"))),
            Some(r @ ("fail" | "hardfail" | "permerror")) => {
                rows.push((name.into(), tf!("ÉCHEC ({r})", "FAILED ({r})")));
                findings.push(finding(Severity::Danger, tf!("{name} en échec : {meaning} La réponse est non : le message n'est probablement pas authentique.", "{name} failed: {meaning} The answer is no: the message is probably not authentic.")));
            }
            Some(r @ ("softfail" | "neutral" | "none" | "temperror" | "policy")) => {
                rows.push((name.into(), tf!("non concluant ({r})", "inconclusive ({r})")));
                findings.push(finding(Severity::Attention, tf!("{name} non concluant ({r}) : {meaning}", "{name} inconclusive ({r}): {meaning}")));
            }
            Some(other) => rows.push((name.into(), other.to_string())),
            None => rows.push((name.into(), tr("absent des en-têtes", "absent from the headers").into())),
        }
    }
    if spf.is_none() && dkim.is_none() && dmarc.is_none() {
        findings.push(finding(
            Severity::Attention,
            tr("Aucun résultat d'authentification dans ces en-têtes : copiez les en-têtes complets (« Afficher l'original » ou « Afficher les en-têtes ») depuis la boîte du destinataire, pas depuis le message envoyé.", "No authentication result in these headers: copy the full headers (“Show original” or “Show headers”) from the recipient's mailbox, not from the sent message."),
        ));
    }
}

/// Constats sur l'identité affichée (nom, adresse, adresse de réponse, chemin retour).
fn check_identity(headers: &[(String, String)], findings: &mut Vec<Finding>, rows: &mut Vec<(String, String)>) -> Option<String> {
    let from = first(headers, "from")?;
    let (name, addr) = address(from);
    let domain = domain_of(&addr);
    rows.push((tr("De", "From").into(), if name.is_empty() { addr.clone() } else { format!("{name} <{addr}>") }));
    let base = base_domain(&domain);
    for (label, header) in [(tr("Répondre à", "Reply-To"), "reply-to"), (tr("Chemin retour (Return-Path)", "Return path (Return-Path)"), "return-path"), (tr("Expéditeur technique (Sender)", "Technical sender (Sender)"), "sender")] {
        let Some(value) = first(headers, header) else { continue };
        let (_, other) = address(value);
        let other_domain = domain_of(&other);
        rows.push((label.into(), other.clone()));
        if header != "sender" && !other_domain.is_empty() && base_domain(&other_domain) != base {
            if let Ok(report) = url_check::analyze(&format!("https://{other_domain}")) {
                for f in report.findings.into_iter().filter(|f| f.severity != Severity::Info) {
                    findings.push(finding(f.severity, tf!("Domaine de « {label} » ({other_domain}) : {}", "Domain of “{label}” ({other_domain}): {}", f.text)));
                }
            }
        }
        if !other_domain.is_empty() && base_domain(&other_domain) != base {
            let severity = if header == "reply-to" { Severity::Attention } else { Severity::Info };
            findings.push(finding(
                severity,
                tf!("« {label} » pointe vers {other_domain}, pas vers {domain} : une réponse ou un rejet partirait ailleurs. C'est normal pour une lettre d'information envoyée par un prestataire, suspect pour un message « personnel ».", "“{label}” points to {other_domain}, not to {domain}: a reply or a bounce would go elsewhere. This is normal for a newsletter sent by a provider, suspicious for a “personal” message."),
            ));
        }
    }
    let lower_name = name.to_lowercase();
    if lower_name.contains('@') {
        let shown_domain = lower_name.split('@').nth(1).unwrap_or("").split(|c: char| !(c.is_alphanumeric() || c == '.' || c == '-')).next().unwrap_or("");
        if !shown_domain.is_empty() && base_domain(shown_domain) != base {
            findings.push(finding(Severity::Danger, tf!("Le nom affiché contient l'adresse « {shown_domain} » alors que le message vient de {domain} : le nom affiché est trompeur.", "The display name contains the address “{shown_domain}” while the message comes from {domain}: the display name is misleading.")));
        }
    }
    for (brand, official) in BRANDS {
        let mentions = lower_name.replace([' ', '-'], "").contains(brand);
        if mentions && !official.contains(&base.as_str()) {
            findings.push(finding(Severity::Danger, tf!("Le nom affiché évoque « {brand} » mais l'adresse est en {domain}, qui n'appartient pas à cette marque : usurpation probable.", "The display name suggests “{brand}” but the address is on {domain}, which does not belong to this brand: probable impersonation.")));
            break;
        }
    }
    if !domain.is_empty() {
        if let Ok(report) = url_check::analyze(&format!("https://{domain}")) {
            for f in report.findings.into_iter().filter(|f| f.severity != Severity::Info) {
                findings.push(finding(f.severity, tf!("Domaine de l'expéditeur ({domain}) : {}", "Sender's domain ({domain}): {}", f.text)));
            }
        }
    }
    Some(base)
}

/// Constats sur la signature DKIM, la date et l'identifiant du message.
fn check_traces(headers: &[(String, String)], base: &str, findings: &mut Vec<Finding>, rows: &mut Vec<(String, String)>) {
    let signers: Vec<String> = all(headers, "dkim-signature")
        .iter()
        .filter_map(|v| v.split(';').map(str::trim).find_map(|t| t.strip_prefix("d=")).map(|d| d.to_lowercase()))
        .collect();
    if !signers.is_empty() {
        rows.push((tr("Signé par (DKIM)", "Signed by (DKIM)").into(), signers.join(", ")));
        if !base.is_empty() && !signers.iter().any(|d| base_domain(d) == base) {
            findings.push(finding(Severity::Attention, tf!("Aucune signature DKIM ne vient du domaine de l'expéditeur ({base}) : le message est signé par {} seulement (normal avec un prestataire d'envoi, à surveiller sinon).", "No DKIM signature comes from the sender's domain ({base}): the message is signed by {} only (normal with a sending provider, to watch otherwise).", signers.join(", "))));
        }
    }
    if let Some(subject) = first(headers, "subject") {
        rows.push((tr("Objet", "Subject").into(), decode_words(subject)));
    }
    match first(headers, "date") {
        Some(d) => {
            rows.push((tr("Date", "Date").into(), d.to_string()));
            let oldest = all(headers, "received").last().and_then(|r| parse_date(r));
            if let (Some(sent), Some(first_hop)) = (parse_date(d), oldest) {
                if (sent - first_hop).abs() > 2 * 86_400 {
                    findings.push(finding(Severity::Attention, tr("La date écrite dans le message diffère de plus de deux jours de celle de son premier passage par un serveur : date falsifiée ou horloge déréglée.", "The date written in the message differs by more than two days from that of its first passage through a server: forged date or misadjusted clock.")));
                }
            }
        }
        None => findings.push(finding(Severity::Attention, tr("Pas d'en-tête « Date » : les messages normaux en ont toujours un.", "No “Date” header: normal messages always have one."))),
    }
    match first(headers, "message-id") {
        Some(id) => rows.push((tr("Identifiant du message", "Message identifier").into(), id.to_string())),
        None => findings.push(finding(Severity::Attention, tr("Pas d'identifiant de message (« Message-ID ») : inhabituel pour un message envoyé par un vrai serveur de messagerie.", "No message identifier (“Message-ID”): unusual for a message sent by a real mail server."))),
    }
    if let Some(agent) = first(headers, "x-mailer").or_else(|| first(headers, "user-agent")) {
        rows.push((tr("Logiciel d'envoi", "Sending software").into(), agent.to_string()));
    }
}

/// Analyse les en-têtes collés.
pub fn analyze(text: &str) -> Result<Report, String> {
    let headers = parse_headers(text);
    if headers.len() < 3 || first(&headers, "from").is_none() {
        return Err(tr("Collez les en-têtes complets du message (au moins « From », « Date », « Received »…). Dans la messagerie : « Afficher l'original », « Afficher les en-têtes » ou « Voir le source ».", "Paste the full headers of the message (at least “From”, “Date”, “Received”…). In the mail client: “Show original”, “Show headers” or “View source”.").into());
    }
    let mut rows = Vec::new();
    let mut findings = Vec::new();
    let base = check_identity(&headers, &mut findings, &mut rows).unwrap_or_default();
    check_authentication(&headers, &mut findings, &mut rows);
    check_traces(&headers, &base, &mut findings, &mut rows);
    let hops = hops(&headers);
    rows.push((tr("Relais traversés", "Relays crossed").into(), hops.len().to_string()));
    if let Some(origin) = hops.iter().find(|h| is_public_ip(&h[2])) {
        rows.push((tr("Adresse d'origine probable", "Probable origin address").into(), tf!("{} (relais {})", "{} (relay {})", origin[2], origin[0])));
    }
    Ok(Report { rows, findings, hops })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "Return-Path: <bounce@mailer.exemple.fr>\r\n\
Received: from mx.google.com (mx.google.com [209.85.220.41])\r\n\tby mail.destinataire.fr with ESMTPS; Thu, 24 Dec 2026 10:15:40 +0100\r\n\
Received: from mailer.exemple.fr (mailer.exemple.fr [203.0.113.25]) by mx.google.com with ESMTP; Thu, 24 Dec 2026 10:15:38 +0100\r\n\
Authentication-Results: mx.google.com; dkim=pass header.d=exemple.fr; spf=pass smtp.mailfrom=bounce@mailer.exemple.fr; dmarc=pass (p=REJECT) header.from=exemple.fr\r\n\
DKIM-Signature: v=1; a=rsa-sha256; d=exemple.fr; s=sel; h=from:to\r\n\
From: =?UTF-8?B?w4lsaW90?= <contact@exemple.fr>\r\n\
Subject: =?UTF-8?Q?Votre_facture_de_d=C3=A9cembre?=\r\n\
Date: Thu, 24 Dec 2026 10:15:30 +0100\r\n\
Message-ID: <abc123@exemple.fr>\r\n\
\r\nCorps du message";

    const PHISHING: &str = "Received: from unknown (HELO localhost) ([185.220.101.7])\r\n by mx.free.fr with SMTP; Mon, 21 Dec 2026 02:00:00 +0000\r\n\
Authentication-Results: mx.free.fr; spf=fail smtp.mailfrom=gmail.com; dkim=none; dmarc=fail header.from=gmail.com\r\n\
From: \"PayPal Service Client\" <support.paypal.verif@gmail.com>\r\n\
Reply-To: <remboursement@paypa1-secure.top>\r\n\
Return-Path: <x@bulk.example.ru>\r\n\
Subject: Action requise\r\n\
Date: Thu, 24 Dec 2026 10:00:00 +0000\r\n\
\r\n";

    fn has(r: &Report, severity: Severity, needle: &str) -> bool {
        r.findings.iter().any(|f| f.severity == severity && f.text.contains(needle))
    }

    fn row(r: &Report, label: &str) -> String {
        r.rows.iter().find(|(l, _)| l == label).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    #[test]
    fn a_well_authenticated_message_raises_no_alarm() {
        let r = analyze(GOOD).unwrap();
        assert!(r.findings.iter().all(|f| f.severity == Severity::Info), "{:?}", r.findings.iter().map(|f| &f.text).collect::<Vec<_>>());
        assert_eq!(row(&r, "SPF"), "réussi (pass)");
        assert_eq!(row(&r, "DKIM"), "réussi (pass)");
        assert_eq!(row(&r, "DMARC"), "réussi (pass)");
        assert_eq!(row(&r, "De"), "Éliot <contact@exemple.fr>");
        assert_eq!(row(&r, "Objet"), "Votre facture de décembre");
        assert_eq!(row(&r, "Signé par (DKIM)"), "exemple.fr");
        assert_eq!(row(&r, "Adresse d'origine probable"), "203.0.113.25 (relais 1)");
        assert_eq!(r.hops.len(), 2);
        assert_eq!(r.hops[0][1], "mailer.exemple.fr");
        assert_eq!(r.hops[1][3], "mail.destinataire.fr");
    }

    #[test]
    fn a_spoofed_message_is_flagged_everywhere() {
        let r = analyze(PHISHING).unwrap();
        assert!(has(&r, Severity::Danger, "SPF en échec"));
        assert!(has(&r, Severity::Danger, "DMARC en échec"));
        assert!(has(&r, Severity::Attention, "DKIM non concluant"));
        assert!(has(&r, Severity::Danger, "évoque « paypal »"));
        assert!(has(&r, Severity::Attention, "paypa1-secure.top"));
        assert!(has(&r, Severity::Danger, "marque"), "domaine de réponse ou d'expéditeur imitant une marque");
        assert!(has(&r, Severity::Attention, "Pas d'identifiant de message"));
        assert!(has(&r, Severity::Attention, "plus de deux jours"));
        assert_eq!(row(&r, "Adresse d'origine probable"), "185.220.101.7 (relais 1)");
    }

    #[test]
    fn display_name_that_hides_another_address_is_unmasked() {
        let headers = "From: \"service@banque.fr\" <phish@exemple-mail.com>\nTo: moi@x.fr\nDate: Thu, 24 Dec 2026 10:00:00 +0000\nMessage-ID: <1@x>\n";
        let r = analyze(headers).unwrap();
        assert!(has(&r, Severity::Danger, "banque.fr") && has(&r, Severity::Danger, "trompeur"));
        assert!(has(&r, Severity::Attention, "Aucun résultat d'authentification"));
    }

    #[test]
    fn encoded_words_and_dates_are_decoded() {
        assert_eq!(decode_words("=?UTF-8?B?w4lsaW90?= et =?ISO-8859-1?Q?caf=E9?="), "Éliot et café");
        assert_eq!(decode_words("=?utf-8?q?a?= =?utf-8?q?b?="), "ab", "l'espace entre deux mots encodés disparaît");
        assert_eq!(decode_words("texte =? simple"), "texte =? simple");
        assert_eq!(parse_date("Thu, 24 Dec 2026 10:15:30 +0100"), Some(1_798_103_730));
        assert_eq!(parse_date("from a by b; 24 Dec 2026 10:15:30 -0500"), Some(1_798_125_330));
        assert_eq!(parse_date("n'importe quoi"), None);
    }

    #[test]
    fn folded_headers_and_too_short_input_are_handled() {
        let headers = parse_headers("Subject: un objet\r\n très long\r\n\ttrès très long\r\nFrom: a@b.fr\r\n\r\nSubject: dans le corps\r\n");
        assert_eq!(first(&headers, "subject"), Some("un objet très long très très long"));
        assert_eq!(all(&headers, "subject").len(), 1, "le corps n'est pas lu");
        assert!(analyze("bonjour").is_err());
        assert!(analyze("Subject: x\nDate: y\n").is_err(), "sans From");
        assert_eq!(base_domain("mail.exemple.co.uk"), "exemple.co.uk");
        assert_eq!(base_domain("a.b.exemple.com"), "exemple.com");
    }

    #[test]
    fn english_report_has_english_rows_and_findings() {
        use multitool_core::i18n::{with_lang, Lang};
        let good = with_lang(Lang::En, || analyze(GOOD).unwrap());
        assert_eq!(row(&good, "SPF"), "passed (pass)");
        assert_eq!(row(&good, "From"), "Éliot <contact@exemple.fr>");
        assert_eq!(row(&good, "Subject"), "Votre facture de décembre");
        assert_eq!(row(&good, "Signed by (DKIM)"), "exemple.fr");
        assert_eq!(row(&good, "Probable origin address"), "203.0.113.25 (relay 1)");
        let bad = with_lang(Lang::En, || analyze(PHISHING).unwrap());
        assert!(has(&bad, Severity::Danger, "SPF failed"), "{:?}", bad.findings);
        assert!(has(&bad, Severity::Danger, "DMARC failed"));
        assert!(has(&bad, Severity::Attention, "DKIM inconclusive"));
        assert!(has(&bad, Severity::Danger, "suggests “paypal”"));
        assert!(has(&bad, Severity::Attention, "No message identifier"));
        assert!(has(&bad, Severity::Attention, "more than two days"));
        assert!(with_lang(Lang::En, || analyze("From: a@b.fr")).unwrap_err().starts_with("Paste the full headers"));
    }
}
