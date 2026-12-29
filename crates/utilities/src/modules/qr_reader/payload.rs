//! Interprétation du contenu d'un QR code : adresse web, Wi-Fi, e-mail, téléphone, SMS, position GPS, carte de contact,
//! événement de calendrier, code d'authentification en deux étapes (otpauth), virement SEPA (code EPC) ou texte libre.
//! Tout se déduit du texte lu : rien n'est ouvert, rien n'est envoyé.

use crate::modules::link_analyzer::{Finding, Severity};
use crate::util::percent_decode;
use multitool_core::i18n::{tr, LocalDecimal};
use multitool_core::tf;

/// Ce qu'un code contient, expliqué.
pub struct Described {
    /// Nature du contenu (« Adresse web », « Connexion Wi-Fi »…).
    pub kind: String,
    /// Lignes libellé / valeur propres à cette nature.
    pub rows: Vec<(String, String)>,
    /// Remarques de prudence.
    pub findings: Vec<Finding>,
    /// Adresse à faire examiner par l'analyseur de liens, quand le contenu en est une.
    pub link: Option<String>,
    /// Vrai quand le contenu brut renferme un secret qui est masqué : il ne doit alors être ni affiché ni copié tel quel.
    pub hides_secret: bool,
}

impl Described {
    fn new(kind: impl Into<String>) -> Self {
        Self { kind: kind.into(), rows: Vec::new(), findings: Vec::new(), link: None, hides_secret: false }
    }

    /// Ajoute une ligne secrète (masquée sauf demande) et retient que le contenu brut en renferme un.
    fn secret_row(&mut self, label: &str, value: &str, reveal: bool) {
        self.row(label, secret(value, reveal));
        self.hides_secret |= !reveal;
    }

    /// Ajoute une ligne, sauf si la valeur est vide.
    fn row(&mut self, label: &str, value: impl Into<String>) {
        let value = value.into();
        if !value.trim().is_empty() {
            self.rows.push((label.to_string(), value));
        }
    }

    fn note(&mut self, severity: Severity, text: impl Into<String>) {
        self.findings.push(Finding { severity, text: text.into() });
    }
}

/// Explique le contenu d'un code. `reveal` montre les secrets (mot de passe Wi-Fi, clé d'authentification) au lieu de les masquer.
pub fn describe(text: &str, reveal: bool) -> Described {
    let text = text.trim();
    let lower = text.to_ascii_lowercase();
    // `to_ascii_lowercase` garde les longueurs : un préfixe reconnu en minuscules se coupe au même endroit dans le texte d'origine.
    let after = |prefix: &str| lower.starts_with(prefix).then(|| &text[prefix.len()..]);
    if let Some(rest) = after("wifi:") {
        return wifi(rest, reveal);
    }
    if let Some(rest) = after("mailto:") {
        return mailto(rest);
    }
    if let Some(rest) = after("matmsg:") {
        return matmsg(rest);
    }
    if let Some(rest) = after("tel:") {
        return tel(rest);
    }
    for prefix in ["smsto:", "mmsto:", "sms:", "mms:"] {
        if let Some(rest) = after(prefix) {
            return sms(rest, prefix.ends_with("to:"));
        }
    }
    if let Some(rest) = after("geo:") {
        return geo(rest);
    }
    if let Some(rest) = after("otpauth://") {
        return otpauth(rest, reveal);
    }
    if after("otpauth-migration://").is_some() {
        return migration(reveal);
    }
    if let Some(rest) = after("mecard:") {
        return mecard(rest);
    }
    if lower.starts_with("begin:vcard") {
        return vcard(text);
    }
    if lower.starts_with("begin:vevent") || lower.starts_with("begin:vcalendar") {
        return event(text);
    }
    if is_epc(text) {
        return epc(text);
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return web(text);
    }
    if let Some(scheme) = other_scheme(text, &lower) {
        return other_link(&scheme);
    }
    if lower.starts_with("www.") && !text.contains(char::is_whitespace) && text.contains('.') {
        let mut d = Described::new(tr("Adresse web (sans « https:// »)", "Web address (without “https://”)"));
        d.link = Some(text.to_string());
        return d;
    }
    Described::new(tr("Texte", "Text"))
}

// ---------------------------------------------------------------------------------------------------------------------------
// Découpage des formats à champs « CLÉ:valeur; »

/// Coupe un texte sur `sep`, sauf quand le séparateur est protégé par `\`. Les `\` sont conservés.
fn split_unescaped(text: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut escaped) = (0, false);
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == sep {
            parts.push(&text[start..i]);
            start = i + c.len_utf8();
        }
    }
    parts.push(&text[start..]);
    parts
}

/// Retire les `\` de protection : `a\;b` → `a;b`.
fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// `CLÉ:valeur;CLÉ:valeur;;` → paires (clé en majuscules, valeur sans protection).
fn fields(text: &str) -> Vec<(String, String)> {
    split_unescaped(text, ';')
        .into_iter()
        .filter_map(|raw| raw.split_once(':').map(|(key, value)| (key.trim().to_ascii_uppercase(), unescape(value))))
        .collect()
}

fn first<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn all(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs.iter().filter(|(k, _)| k == key).map(|(_, v)| v.clone()).collect()
}

/// Paramètres `a=1&b=2` d'une adresse, décodés, avec le nom en minuscules.
fn query(text: &str) -> Vec<(String, String)> {
    text.split(['&', ';'])
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), percent_decode(v)))
        .collect()
}

fn query_value(pairs: &[(String, String)], key: &str) -> String {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// Valeur secrète : masquée sauf demande.
fn secret(value: &str, reveal: bool) -> String {
    if reveal {
        value.to_string()
    } else {
        let n = value.chars().count();
        tf!("•••••••• (masqué, {n} caractères)", "•••••••• (hidden, {n} characters)")
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        tr("oui", "yes")
    } else {
        tr("non", "no")
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Les natures de contenu

fn web(text: &str) -> Described {
    let mut d = Described::new(tr("Adresse web", "Web address"));
    d.link = Some(text.to_string());
    d
}

/// Adresse d'un autre type (`scheme://…`, `javascript:…`, `bitcoin:…`).
fn other_scheme(text: &str, lower: &str) -> Option<String> {
    let end = lower.find(':')?;
    let scheme = &lower[..end];
    let valid = !scheme.is_empty()
        && scheme.starts_with(|c: char| c.is_ascii_lowercase())
        && scheme.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'));
    const KNOWN: &[&str] = &["javascript", "vbscript", "data", "file", "bitcoin", "litecoin", "ethereum", "skype", "facetime", "callto", "sip", "xmpp", "magnet", "market", "intent"];
    let slashes = text[end..].starts_with("://");
    (valid && (slashes || KNOWN.contains(&scheme))).then(|| scheme.to_string())
}

fn other_link(scheme: &str) -> Described {
    let mut d = Described::new(tf!("Lien « {scheme} »", "“{scheme}” link"));
    if matches!(scheme, "javascript" | "vbscript" | "data" | "file" | "intent") {
        d.note(
            Severity::Danger,
            tf!(
                "Un lien « {scheme}: » n'ouvre pas un site : il exécute du code, affiche un contenu intégré, lit un fichier de l'appareil ou lance une application. Ne l'ouvrez pas.",
                "A “{scheme}:” link does not open a website: it runs code, shows embedded content, reads a file on the device or launches an app. Do not open it."
            ),
        );
    } else {
        d.note(Severity::Info, tr("Ce lien n'est pas une adresse web : il lance l'application associée à ce protocole.", "This link is not a web address: it launches the application tied to that protocol."));
    }
    d
}

fn wifi(rest: &str, reveal: bool) -> Described {
    let pairs = fields(rest);
    let mut d = Described::new(tr("Connexion Wi-Fi", "Wi-Fi connection"));
    d.row(tr("Nom du réseau", "Network name"), first(&pairs, "S").unwrap_or(""));
    let security = first(&pairs, "T").unwrap_or("").trim().to_string();
    let security_text = if security.is_empty() { "WPA".to_string() } else { security.clone() };
    d.row(tr("Sécurité", "Security"), security_text.clone());
    if let Some(password) = first(&pairs, "P").filter(|p| !p.is_empty()) {
        d.secret_row(tr("Mot de passe", "Password"), password, reveal);
    }
    d.row(tr("Réseau masqué", "Hidden network"), yes_no(first(&pairs, "H").is_some_and(|h| h.eq_ignore_ascii_case("true"))));
    match security_text.to_ascii_uppercase().as_str() {
        "NOPASS" | "NONE" => d.note(Severity::Attention, tr("Réseau ouvert : le Wi-Fi n'y chiffre pas les échanges. Évitez d'y saisir des mots de passe.", "Open network: Wi-Fi does not encrypt traffic on it. Avoid typing passwords there.")),
        "WEP" => d.note(Severity::Attention, tr("WEP est un ancien chiffrement qui se casse facilement : ce réseau protège mal vos échanges.", "WEP is an old encryption that is easily broken: this network protects your traffic poorly.")),
        _ => {}
    }
    d.note(Severity::Info, tr("Un téléphone qui lit ce code propose de rejoindre ce réseau : ne le faites que si vous savez d'où vient le code.", "A phone that reads this code offers to join that network: only do so if you know where the code comes from."));
    d
}

fn mailto(rest: &str) -> Described {
    let (address, params) = rest.split_once('?').unwrap_or((rest, ""));
    let params = query(params);
    let mut d = Described::new(tr("Adresse e-mail", "E-mail address"));
    d.row(tr("Destinataire", "Recipient"), percent_decode(address));
    d.row(tr("Copie", "Cc"), query_value(&params, "cc"));
    d.row(tr("Objet", "Subject"), query_value(&params, "subject"));
    d.row(tr("Message", "Message"), query_value(&params, "body"));
    d
}

/// Format `MATMSG:TO:adresse;SUB:objet;BODY:message;;` (NTT DoCoMo).
fn matmsg(rest: &str) -> Described {
    let pairs = fields(rest);
    let mut d = Described::new(tr("Adresse e-mail", "E-mail address"));
    d.row(tr("Destinataire", "Recipient"), first(&pairs, "TO").unwrap_or(""));
    d.row(tr("Objet", "Subject"), first(&pairs, "SUB").unwrap_or(""));
    d.row(tr("Message", "Message"), first(&pairs, "BODY").unwrap_or(""));
    d
}

fn tel(rest: &str) -> Described {
    let mut d = Described::new(tr("Numéro de téléphone", "Phone number"));
    d.row(tr("Numéro", "Number"), percent_decode(rest));
    d
}

/// `smsto:numéro:message` (avec `colon`) ou `sms:numéro?body=message`.
fn sms(rest: &str, colon: bool) -> Described {
    let (number, message) = if colon {
        rest.split_once(':').map(|(n, m)| (n.to_string(), m.to_string())).unwrap_or((rest.to_string(), String::new()))
    } else {
        let (number, params) = rest.split_once('?').unwrap_or((rest, ""));
        (percent_decode(number.split(';').next().unwrap_or("")), query_value(&query(params), "body"))
    };
    let mut d = Described::new(tr("SMS", "Text message"));
    d.row(tr("Numéro", "Number"), number);
    d.row(tr("Message", "Message"), message);
    d.note(Severity::Info, tr("Ce code prépare un SMS : vérifiez le destinataire et le texte avant d'envoyer.", "This code prepares a text message: check the recipient and the text before sending."));
    d
}

/// `geo:latitude,longitude[,altitude][;u=incertitude][?q=recherche]`.
fn geo(rest: &str) -> Described {
    let (coords, params) = rest.split_once('?').unwrap_or((rest, ""));
    let numbers: Vec<&str> = coords.split(';').next().unwrap_or("").split(',').map(str::trim).collect();
    let mut d = Described::new(tr("Position GPS", "GPS position"));
    let valid = |v: Option<&&str>, limit: f64| v.and_then(|s| s.parse::<f64>().ok()).is_some_and(|x| x.abs() <= limit);
    if valid(numbers.first(), 90.0) && valid(numbers.get(1), 180.0) {
        d.row(tr("Latitude", "Latitude"), numbers[0]);
        d.row(tr("Longitude", "Longitude"), numbers[1]);
    } else {
        d.row(tr("Coordonnées", "Coordinates"), coords);
        d.note(Severity::Attention, tr("Ces coordonnées ne sont pas valides (latitude de -90 à 90, longitude de -180 à 180).", "These coordinates are not valid (latitude from -90 to 90, longitude from -180 to 180)."));
    }
    d.row(tr("Recherche", "Search"), query_value(&query(params), "q"));
    d
}

/// `otpauth://totp/Émetteur:compte?secret=…&issuer=…` (format de clé de Google Authenticator).
fn otpauth(rest: &str, reveal: bool) -> Described {
    let (head, params) = rest.split_once('?').unwrap_or((rest, ""));
    let (kind, label) = head.split_once('/').unwrap_or((head, ""));
    let params = query(params);
    let label = percent_decode(label);
    let (label_issuer, account) = match label.split_once(':') {
        Some((issuer, account)) => (issuer.trim().to_string(), account.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };
    let issuer = Some(query_value(&params, "issuer")).filter(|i| !i.is_empty()).unwrap_or(label_issuer);
    let totp = !kind.eq_ignore_ascii_case("hotp");
    let mut d = Described::new(tr("Code d'authentification en deux étapes", "Two-step authentication code"));
    d.row(
        tr("Mode", "Mode"),
        if totp { tr("TOTP (codes qui changent avec l'heure)", "TOTP (codes that change with the time)") } else { tr("HOTP (codes qui changent à chaque usage)", "HOTP (codes that change at each use)") },
    );
    d.row(tr("Compte", "Account"), account);
    d.row(tr("Émetteur", "Issuer"), issuer);
    let or = |key: &str, default: &str| Some(query_value(&params, key)).filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string());
    d.row(tr("Algorithme", "Algorithm"), or("algorithm", "SHA1"));
    d.row(tr("Chiffres", "Digits"), or("digits", "6"));
    if totp {
        d.row(tr("Période", "Period"), tf!("{n} s", "{n} s", n = or("period", "30")));
    } else {
        d.row(tr("Compteur", "Counter"), or("counter", "0"));
    }
    let key = query_value(&params, "secret");
    if !key.is_empty() {
        d.secret_row(tr("Clé secrète", "Secret key"), &key, reveal);
    }
    d.note(
        Severity::Attention,
        tr(
            "Ce code contient la clé secrète d'un compte : quiconque la voit peut générer vos codes de connexion. Ne le partagez pas et n'en gardez pas de capture d'écran.",
            "This code holds the secret key of an account: anyone who sees it can generate your login codes. Do not share it or keep a screenshot of it.",
        ),
    );
    d
}

/// Export de Google Authenticator : plusieurs comptes dans un contenu codé.
fn migration(reveal: bool) -> Described {
    let mut d = Described::new(tr("Export de comptes d'authentification", "Authentication accounts export"));
    d.hides_secret = !reveal;
    d.row(tr("Contenu", "Content"), tr("Plusieurs comptes dans un contenu codé (non décodé ici).", "Several accounts in an encoded content (not decoded here)."));
    d.note(
        Severity::Attention,
        tr(
            "Ce code contient les clés secrètes de plusieurs comptes : quiconque le voit peut générer vos codes de connexion. Ne le partagez pas et n'en gardez pas de capture d'écran.",
            "This code holds the secret keys of several accounts: anyone who sees it can generate your login codes. Do not share it or keep a screenshot of it.",
        ),
    );
    d
}

/// Date de calendrier `20261226T180000Z` → `2026-12-26 18:00 (UTC)`.
fn calendar_date(value: &str) -> String {
    let v = value.trim();
    let digits = |range: std::ops::Range<usize>| v.get(range).filter(|s| s.chars().all(|c| c.is_ascii_digit()));
    let (Some(y), Some(m), Some(day)) = (digits(0..4), digits(4..6), digits(6..8)) else {
        return v.to_string();
    };
    let date = format!("{y}-{m}-{day}");
    match (v.get(8..9), digits(9..11), digits(11..13)) {
        (Some("T"), Some(h), Some(min)) => format!("{date} {h}:{min}{}", if v.ends_with('Z') { " (UTC)" } else { "" }),
        _ => date,
    }
}

/// Ligne d'une carte ou d'un événement : `NOM;paramètres:valeur` → (NOM, valeur).
fn card_lines(text: &str) -> Vec<(String, String)> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        // Une ligne qui commence par une espace ou une tabulation continue la précédente.
        match (raw.strip_prefix([' ', '\t']), lines.last_mut()) {
            (Some(more), Some(last)) => last.push_str(more),
            _ => lines.push(raw.trim_end().to_string()),
        }
    }
    lines
        .iter()
        .filter_map(|line| {
            let (head, value) = line.split_once(':')?;
            let name = head.split(';').next()?.rsplit('.').next()?.trim().to_ascii_uppercase();
            Some((name, card_unescape(value)))
        })
        .collect()
}

fn card_unescape(value: &str) -> String {
    value.replace("\\n", "\n").replace("\\N", "\n").replace("\\,", ",").replace("\\;", ";").replace("\\\\", "\\")
}

fn vcard(text: &str) -> Described {
    let lines = card_lines(text);
    let mut d = Described::new(tr("Carte de contact", "Contact card"));
    let name = first(&lines, "FN").map(str::to_string).filter(|n| !n.trim().is_empty()).or_else(|| first(&lines, "N").map(vcard_name)).unwrap_or_default();
    d.row(tr("Nom", "Name"), name);
    d.row(tr("Organisation", "Organization"), first(&lines, "ORG").unwrap_or("").replace(';', ", "));
    d.row(tr("Fonction", "Job title"), first(&lines, "TITLE").unwrap_or(""));
    d.row(tr("Téléphone", "Phone"), all(&lines, "TEL").join(tr(" ; ", "; ")));
    d.row(tr("E-mail", "E-mail"), all(&lines, "EMAIL").join(tr(" ; ", "; ")));
    d.row(tr("Site web", "Website"), all(&lines, "URL").join(tr(" ; ", "; ")));
    d.row(tr("Adresse", "Address"), all(&lines, "ADR").iter().map(|a| join_parts(a, ';')).collect::<Vec<_>>().join(tr(" ; ", "; ")));
    d.row(tr("Anniversaire", "Birthday"), first(&lines, "BDAY").map(calendar_date).unwrap_or_default());
    d.row(tr("Note", "Note"), first(&lines, "NOTE").unwrap_or(""));
    d
}

/// `N:Nom;Prénom;Autres;Titre;Suffixe` → « Titre Prénom Autres Nom Suffixe ».
fn vcard_name(n: &str) -> String {
    let p: Vec<&str> = n.split(';').map(str::trim).collect();
    let get = |i: usize| p.get(i).copied().unwrap_or("");
    [get(3), get(1), get(2), get(0), get(4)].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ")
}

/// Assemble les morceaux non vides d'une adresse.
fn join_parts(text: &str, sep: char) -> String {
    text.split(sep).map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ")
}

/// Carte de contact au format `MECARD:N:Nom,Prénom;TEL:…;EMAIL:…;;` (NTT DoCoMo).
fn mecard(rest: &str) -> Described {
    let pairs = fields(rest);
    let mut d = Described::new(tr("Carte de contact", "Contact card"));
    let name = first(&pairs, "N").map(|n| match n.split_once(',') {
        Some((last, given)) => format!("{} {}", given.trim(), last.trim()),
        None => n.trim().to_string(),
    });
    d.row(tr("Nom", "Name"), name.unwrap_or_default());
    d.row(tr("Organisation", "Organization"), first(&pairs, "ORG").unwrap_or(""));
    d.row(tr("Téléphone", "Phone"), all(&pairs, "TEL").join(tr(" ; ", "; ")));
    d.row(tr("E-mail", "E-mail"), all(&pairs, "EMAIL").join(tr(" ; ", "; ")));
    d.row(tr("Site web", "Website"), all(&pairs, "URL").join(tr(" ; ", "; ")));
    d.row(tr("Adresse", "Address"), first(&pairs, "ADR").map(|a| join_parts(a, ',')).unwrap_or_default());
    d.row(tr("Anniversaire", "Birthday"), first(&pairs, "BDAY").map(calendar_date).unwrap_or_default());
    d.row(tr("Note", "Note"), first(&pairs, "NOTE").unwrap_or(""));
    d
}

fn event(text: &str) -> Described {
    let lines = card_lines(text);
    let mut d = Described::new(tr("Événement de calendrier", "Calendar event"));
    d.row(tr("Titre", "Title"), first(&lines, "SUMMARY").unwrap_or(""));
    d.row(tr("Début", "Start"), first(&lines, "DTSTART").map(calendar_date).unwrap_or_default());
    d.row(tr("Fin", "End"), first(&lines, "DTEND").map(calendar_date).unwrap_or_default());
    d.row(tr("Lieu", "Place"), first(&lines, "LOCATION").unwrap_or(""));
    d.row(tr("Description", "Description"), first(&lines, "DESCRIPTION").unwrap_or(""));
    d
}

// ---------------------------------------------------------------------------------------------------------------------------
// Virement SEPA (EPC069-12 : « BCD », version, jeu de caractères, « SCT », BIC, nom, IBAN, montant, motif, référence, texte, information)

fn is_epc(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    lines.first() == Some(&"BCD") && lines.get(3) == Some(&"SCT") && lines.len() >= 7
}

fn epc(text: &str) -> Described {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let line = |i: usize| lines.get(i).copied().unwrap_or("");
    let mut d = Described::new(tr("Virement bancaire SEPA (code EPC)", "SEPA bank transfer (EPC code)"));
    d.row(tr("Bénéficiaire", "Beneficiary"), line(5));
    let iban = line(6).split_whitespace().collect::<String>().to_ascii_uppercase();
    d.row("IBAN", spaced_iban(&iban));
    d.row("BIC", line(4));
    d.row(tr("Montant", "Amount"), amount(line(7)));
    d.row(tr("Motif", "Purpose"), line(8));
    d.row(tr("Référence", "Reference"), line(9));
    d.row(tr("Texte libre", "Free text"), line(10));
    d.row(tr("Information", "Information"), line(11));
    if iban_valid(&iban) {
        d.row(tr("Contrôle de l'IBAN", "IBAN check"), tr("valide (la somme de contrôle est correcte)", "valid (the checksum is correct)"));
    } else {
        d.row(tr("Contrôle de l'IBAN", "IBAN check"), tr("INVALIDE (la somme de contrôle est fausse)", "INVALID (the checksum is wrong)"));
        d.note(Severity::Attention, tr("L'IBAN ne passe pas le contrôle : la banque refusera le virement, ou le code a été modifié.", "The IBAN fails its check: the bank will refuse the transfer, or the code was altered."));
    }
    d.note(
        Severity::Attention,
        tr(
            "Ce code prépare un virement : avant de valider dans votre application bancaire, vérifiez le nom du bénéficiaire et l'IBAN auprès de la personne ou du document d'origine.",
            "This code prepares a bank transfer: before confirming in your banking app, check the beneficiary name and the IBAN with the person or document it came from.",
        ),
    );
    d
}

/// `EUR12.34` → « 12,34 EUR » (ou « 12.34 EUR » en anglais).
fn amount(text: &str) -> String {
    match (text.get(..3), text.get(3..)) {
        (Some(currency), Some(number)) if !number.is_empty() && number.parse::<f64>().is_ok() => format!("{} {currency}", number.local_decimal()),
        _ => text.to_string(),
    }
}

fn spaced_iban(iban: &str) -> String {
    iban.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

/// Contrôle d'un IBAN (ISO 13616) : on met les quatre premiers caractères à la fin, les lettres deviennent des nombres
/// (A = 10 … Z = 35) et le reste de la division par 97 doit valoir 1.
pub fn iban_valid(iban: &str) -> bool {
    let iban: String = iban.split_whitespace().collect::<String>().to_ascii_uppercase();
    if !(15..=34).contains(&iban.len()) || !iban.is_ascii() {
        return false;
    }
    let (head, tail) = iban.split_at(4);
    let country_ok = head[..2].chars().all(|c| c.is_ascii_uppercase()) && head[2..].chars().all(|c| c.is_ascii_digit());
    if !country_ok || !tail.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let mut rest = 0u32;
    for c in tail.chars().chain(head.chars()) {
        let value = c.to_digit(36).unwrap_or(0);
        rest = if value >= 10 { (rest * 100 + value) % 97 } else { (rest * 10 + value) % 97 };
    }
    rest == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use multitool_core::{with_lang, Lang};

    fn row<'a>(d: &'a Described, label: &str) -> &'a str {
        d.rows.iter().find(|(l, _)| l == label).map(|(_, v)| v.as_str()).unwrap_or_else(|| panic!("ligne « {label} » absente de {:?}", d.rows))
    }

    fn has_note(d: &Described, severity: Severity, part: &str) -> bool {
        d.findings.iter().any(|f| f.severity == severity && f.text.contains(part))
    }

    #[test]
    fn ibans_from_official_examples_pass_and_altered_ones_fail() {
        // Exemples publiés : Croix-Rouge de Belgique, exemple finlandais de l'EPC, exemple de Wikimedia Allemagne.
        for iban in ["BE72000000001616", "FI7944052020036082", "DE33100205000001194700", "BE72 0000 0000 1616", "fr76 3000 6000 0112 3456 7890 189"] {
            assert!(iban_valid(iban), "{iban}");
        }
        for iban in ["BE72000000001617", "FI7944052020036083", "DE33100205000001194701", "BE7", "", "1234567890123456", "FR76 3000 6000 0112 3456 7890 180", "é72000000001616"] {
            assert!(!iban_valid(iban), "{iban}");
        }
    }

    #[test]
    fn a_wifi_code_hides_its_password_unless_asked() {
        let text = r"WIFI:T:WPA;S:Maison\;5G;P:p\:ss\\word;H:true;;";
        let hidden = describe(text, false);
        assert_eq!(hidden.kind, "Connexion Wi-Fi");
        assert_eq!(row(&hidden, "Nom du réseau"), "Maison;5G");
        assert_eq!(row(&hidden, "Sécurité"), "WPA");
        assert_eq!(row(&hidden, "Réseau masqué"), "oui");
        assert!(row(&hidden, "Mot de passe").contains("masqué") && !row(&hidden, "Mot de passe").contains("ss"));
        assert_eq!(row(&describe(text, true), "Mot de passe"), r"p:ss\word");
        let open = describe("WIFI:T:nopass;S:Café;;", false);
        assert!(has_note(&open, Severity::Attention, "Réseau ouvert"));
        assert!(open.rows.iter().all(|(l, _)| l != "Mot de passe"));
        assert!(has_note(&describe("WIFI:T:WEP;S:vieux;P:12345;;", false), Severity::Attention, "WEP"));
    }

    #[test]
    fn mail_phone_sms_and_geo_codes_are_split_into_their_parts() {
        let mail = describe("MAILTO:a@b.fr,c@d.fr?subject=Bonjour%20%C3%A9t%C3%A9&body=Salut+toi%0Aet+merci&cc=e@f.fr", false);
        assert_eq!(mail.kind, "Adresse e-mail");
        assert_eq!(row(&mail, "Destinataire"), "a@b.fr,c@d.fr");
        assert_eq!(row(&mail, "Objet"), "Bonjour été");
        assert_eq!(row(&mail, "Message"), "Salut+toi\net+merci");
        assert_eq!(row(&mail, "Copie"), "e@f.fr");
        let matmsg = describe("MATMSG:TO:x@y.fr;SUB:Sujet\\; test;BODY:Texte;;", false);
        assert_eq!((row(&matmsg, "Destinataire"), row(&matmsg, "Objet"), row(&matmsg, "Message")), ("x@y.fr", "Sujet; test", "Texte"));
        assert_eq!(row(&describe("tel:+33612345678", false), "Numéro"), "+33612345678");
        let sms = describe("SMSTO:+33612345678:Rendez-vous: 18h", false);
        assert_eq!((row(&sms, "Numéro"), row(&sms, "Message")), ("+33612345678", "Rendez-vous: 18h"));
        let sms = describe("sms:+33600000000?body=Salut%20%21", false);
        assert_eq!((row(&sms, "Numéro"), row(&sms, "Message")), ("+33600000000", "Salut !"));
        let geo = describe("geo:48.8566,2.3522?q=Tour%20Eiffel", false);
        assert_eq!((row(&geo, "Latitude"), row(&geo, "Longitude"), row(&geo, "Recherche")), ("48.8566", "2.3522", "Tour Eiffel"));
        assert!(has_note(&describe("geo:95,200", false), Severity::Attention, "pas valides"));
    }

    #[test]
    fn contact_cards_and_events_are_read_in_vcard_and_mecard_forms() {
        let vcard = "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Dupont;Marie;;Dr;\r\nORG:Atelier;Paris\r\nTEL;TYPE=CELL:+33 6 12 34 56 78\r\nTEL;TYPE=WORK:01 02 03 04 05\r\nEMAIL:marie@exemple.fr\r\nitem1.URL:https://exemple.fr\r\nADR;TYPE=HOME:;;12 rue des Lilas;Lyon;;69003;France\r\nBDAY:19900314\r\nNOTE:Rencontrée au salon\\, stand 4\r\n suite\r\nEND:VCARD";
        let d = describe(vcard, false);
        assert_eq!(d.kind, "Carte de contact");
        assert_eq!(row(&d, "Nom"), "Dr Marie Dupont");
        assert_eq!(row(&d, "Organisation"), "Atelier, Paris");
        assert_eq!(row(&d, "Téléphone"), "+33 6 12 34 56 78 ; 01 02 03 04 05");
        assert_eq!(row(&d, "Site web"), "https://exemple.fr");
        assert_eq!(row(&d, "Adresse"), "12 rue des Lilas, Lyon, 69003, France");
        assert_eq!(row(&d, "Anniversaire"), "1990-03-14");
        assert_eq!(row(&d, "Note"), "Rencontrée au salon, stand 4suite");
        assert!(d.link.is_none(), "l'adresse d'une carte n'est pas analysée comme un lien à ouvrir");
        let me = describe("MECARD:N:Doe,John;TEL:13035551212;EMAIL:john.doe@example.com;ADR:,,123 Main St.,Springfield,IL,12345,USA;;", false);
        assert_eq!(row(&me, "Nom"), "John Doe");
        assert_eq!(row(&me, "Adresse"), "123 Main St., Springfield, IL, 12345, USA");
        let event = describe("BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Réunion\nDTSTART:20261226T180000Z\nDTEND:20261226\nLOCATION:Salle 4\nEND:VEVENT\nEND:VCALENDAR", false);
        assert_eq!((row(&event, "Titre"), row(&event, "Début"), row(&event, "Fin")), ("Réunion", "2026-12-26 18:00 (UTC)", "2026-12-26"));
    }

    #[test]
    fn authentication_codes_hide_their_secret_and_use_the_documented_defaults() {
        let text = "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let d = describe(text, false);
        assert_eq!(d.kind, "Code d'authentification en deux étapes");
        assert_eq!((row(&d, "Compte"), row(&d, "Émetteur"), row(&d, "Algorithme"), row(&d, "Chiffres"), row(&d, "Période")), ("alice@google.com", "Example", "SHA1", "6", "30 s"));
        assert!(!row(&d, "Clé secrète").contains("JBSW") && row(&d, "Clé secrète").contains("16 caractères"));
        assert_eq!(row(&describe(text, true), "Clé secrète"), "JBSWY3DPEHPK3PXP");
        assert!(has_note(&d, Severity::Attention, "clé secrète"));
        let hotp = describe("otpauth://hotp/Banque%3Amoi?secret=ABC&counter=7&digits=8&algorithm=SHA256", true);
        assert_eq!((row(&hotp, "Émetteur"), row(&hotp, "Compte"), row(&hotp, "Compteur"), row(&hotp, "Chiffres"), row(&hotp, "Algorithme")), ("Banque", "moi", "7", "8", "SHA256"));
        assert!(describe("otpauth-migration://offline?data=CjEK", false).kind.contains("Export"));
    }

    #[test]
    fn an_epc_code_shows_the_transfer_and_checks_the_iban() {
        let text = "BCD\n001\n1\nSCT\nBPOTBEB1\nCroix-Rouge de Belgique\nBE72000000001616\nEUR12.5\nCHAR\n\nFonds d'urgence\nCode d'essai";
        let d = describe(text, false);
        assert_eq!(d.kind, "Virement bancaire SEPA (code EPC)");
        assert_eq!((row(&d, "Bénéficiaire"), row(&d, "IBAN"), row(&d, "BIC"), row(&d, "Montant")), ("Croix-Rouge de Belgique", "BE72 0000 0000 1616", "BPOTBEB1", "12,5 EUR"));
        assert_eq!((row(&d, "Motif"), row(&d, "Texte libre"), row(&d, "Information")), ("CHAR", "Fonds d'urgence", "Code d'essai"));
        assert!(row(&d, "Contrôle de l'IBAN").starts_with("valide"));
        assert!(has_note(&d, Severity::Attention, "prépare un virement"));
        let bad = describe(&text.replace("BE72000000001616", "BE72000000001617"), false);
        assert!(row(&bad, "Contrôle de l'IBAN").starts_with("INVALIDE") && has_note(&bad, Severity::Attention, "ne passe pas le contrôle"));
        assert_eq!(describe("BCD\nce n'est pas un virement", false).kind, "Texte");
    }

    #[test]
    fn links_and_texts_are_told_apart() {
        let web = describe("  HTTPS://Exemple.fr/page?x=1 ", false);
        assert_eq!(web.kind, "Adresse web");
        assert_eq!(web.link.as_deref(), Some("HTTPS://Exemple.fr/page?x=1"));
        assert!(describe("www.exemple.fr/promo", false).link.is_some());
        for text in ["Bonjour tout le monde", "Rendez-vous: 18h", "www. n'est pas un lien", "ref: 12345", ""] {
            let d = describe(text, false);
            assert_eq!(d.kind, "Texte", "{text}");
            assert!(d.link.is_none() && d.findings.is_empty());
        }
        let script = describe("javascript:alert(1)", false);
        assert_eq!(script.kind, "Lien « javascript »");
        assert!(has_note(&script, Severity::Danger, "exécute du code"));
        let app = describe("upi://pay?pa=x@bank", false);
        assert_eq!(app.kind, "Lien « upi »");
        assert!(has_note(&app, Severity::Info, "application associée"));
    }

    #[test]
    fn every_english_label_and_note_is_free_of_french_letters() {
        let samples = [
            "WIFI:T:WEP;S:net;P:secret;;",
            "WIFI:T:nopass;S:net;;",
            "mailto:a@b.fr?subject=x&body=y&cc=c@d.fr",
            "MATMSG:TO:x@y.fr;SUB:s;BODY:b;;",
            "tel:+33612345678",
            "smsto:+33612345678:salut",
            "geo:48.85,2.35",
            "geo:95,200",
            "otpauth://totp/A:b?secret=ABC&issuer=A",
            "otpauth://hotp/b?secret=ABC",
            "otpauth-migration://offline?data=x",
            "BEGIN:VCARD\nFN:Jean\nORG:X\nTITLE:Y\nTEL:1\nEMAIL:a@b.c\nURL:https://x.fr\nADR:;;rue;ville;;;pays\nBDAY:19900101\nNOTE:n\nEND:VCARD",
            "MECARD:N:Doe,John;TEL:1;;",
            "BEGIN:VEVENT\nSUMMARY:s\nDTSTART:20261226T180000Z\nDTEND:20261226T190000Z\nLOCATION:l\nDESCRIPTION:d\nEND:VEVENT",
            "BCD\n001\n1\nSCT\nBPOTBEB1\nName\nBE72000000001617\nEUR1\nCHAR\nref\ntext\ninfo",
            "https://exemple.fr",
            "www.exemple.fr",
            "javascript:alert(1)",
            "bitcoin:abc",
            "plain text",
        ];
        let accents = |s: &str| s.chars().any(|c| "àâäçéèêëîïôöùûüÿœÀÂÇÉÈÊÎÔÙÛ«»".contains(c));
        with_lang(Lang::En, || {
            for sample in samples {
                let d = describe(sample, false);
                let mut texts = vec![d.kind.clone()];
                texts.extend(d.rows.iter().map(|(label, _)| label.clone()));
                texts.extend(d.findings.iter().map(|f| f.text.clone()));
                for text in texts {
                    assert!(!accents(&text), "français restant dans « {text} » ({sample})");
                }
            }
            assert_eq!(row(&describe("BCD\n001\n1\nSCT\n\nN\nBE72000000001616\nEUR12.5", false), "Amount"), "12.5 EUR");
            assert_eq!(row(&describe("WIFI:T:WPA;S:a;P:abcd;;", false), "Password"), "•••••••• (hidden, 4 characters)");
        });
    }
}
