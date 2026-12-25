//! Analyse d'un lien sans le visiter : tout se déduit de son écriture (adresse déguisée, nom qui imite une marque, alphabets mélangés…).

use super::brands::BRANDS;
use super::{Finding, Severity};
use std::net::Ipv4Addr;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Terminaisons très utilisées par les sites frauduleux (gratuites ou très bon marché) : un indice, jamais une preuve.
const RISKY_TLDS: &[&str] = &[
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "work", "support", "zip", "mov", "country", "kim", "loan", "men", "party", "review", "stream", "download", "racing",
    "cyou", "icu", "rest", "bond", "sbs", "cfd", "quest", "monster", "buzz",
];

/// Services de raccourcissement : la vraie destination est cachée tant qu'on n'a pas cliqué.
const SHORTENERS: &[&str] = &[
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "s.id", "tiny.cc", "lnkd.in", "rebrand.ly", "bl.ink", "v.gd",
    "qr.ae", "adf.ly", "shorte.st", "urlz.fr", "clck.ru",
];

/// Hébergements où n'importe qui crée un site à son nom : le domaine appartient à l'hébergeur, pas au site.
const FREE_HOSTS: &[&str] = &[
    "github.io", "blogspot.com", "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "herokuapp.com", "weebly.com", "wixsite.com",
    "000webhostapp.com", "glitch.me", "ngrok.io", "ngrok-free.app", "duckdns.org", "no-ip.org", "ddns.net", "azurewebsites.net", "r2.dev", "myshopify.com", "sites.google.com",
];

/// Suffixes à deux niveaux les plus courants (« co.uk », « gouv.fr »…) : on ne garde pas la liste complète des suffixes publics.
const MULTI_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz", "com.br", "com.mx", "com.ar", "co.za", "com.tr", "co.in", "com.cn", "com.hk", "com.sg",
    "co.kr", "com.ua", "com.pl", "gouv.fr", "asso.fr", "com.fr",
];

/// Extensions de fichiers qui lancent un programme ou un script.
const EXECUTABLE: &[&str] = &["exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "msi", "jar", "apk", "iso", "lnk", "ps1", "dll", "hta", "pif", "com"];

/// Paramètres qui servent souvent de « redirection ouverte » (le site renvoie le visiteur ailleurs).
const REDIRECT_PARAMS: &[&str] = &["url", "uri", "redirect", "redirect_uri", "redirect_url", "next", "continue", "return", "returnurl", "dest", "destination", "target", "goto", "link", "r", "u"];

/// Résultat de l'analyse : lignes de synthèse et constats classés par gravité.
#[derive(Debug)]
pub struct Report {
    pub rows: Vec<(String, String)>,
    pub findings: Vec<Finding>,
}

struct Parts {
    scheme: String,
    userinfo: Option<String>,
    host: String,
    port: Option<u16>,
    path: String,
    query: String,
}

/// Construit un constat de gravité donnée.
fn finding(severity: Severity, text: impl Into<String>) -> Finding {
    Finding { severity, text: text.into() }
}

/// Retire les caractères invisibles (largeur nulle, sens d'écriture) et les caractères de contrôle ; renvoie le texte et leur nombre.
fn strip_invisible(text: &str) -> (String, usize) {
    let hidden = |c: char| c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}');
    let clean: String = text.chars().filter(|&c| !hidden(c)).collect();
    let removed = text.chars().count() - clean.chars().count();
    (clean, removed)
}

/// Découpe un lien en morceaux. Les liens écrits sans protocole sont lus comme du HTTPS (remarque ajoutée).
fn split(raw: &str, findings: &mut Vec<Finding>) -> Result<Parts, String> {
    let mut text = raw.trim().trim_matches(|c| matches!(c, '<' | '>' | '"' | '\'' | '«' | '»')).to_string();
    // Liens « neutralisés » dans les rapports de sécurité : hxxp://exemple[.]com
    if text.to_lowercase().starts_with("hxxp") || text.contains("[.]") || text.contains("(.)") {
        text = text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":");
        if text.to_lowercase().starts_with("hxxp") {
            text = format!("http{}", &text[4..]);
        }
        findings.push(finding(Severity::Info, tr("Lien « neutralisé » (hxxp, [.]) : il a été remis en forme normale pour l'analyse. Ne le rouvrez pas sans raison.", "“Defanged” link (hxxp, [.]): it was put back in normal form for the analysis. Do not reopen it without reason.")));
    }
    let lower = text.to_lowercase();
    for dangerous in ["javascript:", "data:", "vbscript:", "file:"] {
        if lower.starts_with(dangerous) {
            return Err(tf!("« {dangerous} » n'est pas un lien vers un site : c'est du code ou un fichier local. Ne le lancez pas s'il vient d'un message.", "“{dangerous}” is not a link to a website: it is code or a local file. Do not run it if it came from a message."));
        }
    }
    let (scheme, rest) = match text.find("://") {
        Some(at) if text[..at].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')) => (text[..at].to_lowercase(), text[at + 3..].to_string()),
        _ => {
            findings.push(finding(Severity::Info, tr("Le lien n'indique pas de protocole : il est lu comme un lien HTTPS.", "The link gives no protocol: it is read as an HTTPS link.")));
            ("https".to_string(), text.trim_start_matches("//").to_string())
        }
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(at) => (Some(authority[..at].to_string()), &authority[at + 1..]),
        None => (None, authority),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let close = stripped.find(']').ok_or(tr("Adresse IPv6 incomplète (il manque « ] »).", "Incomplete IPv6 address (the “]” is missing)."))?;
        (format!("[{}]", &stripped[..close]), stripped[close + 1..].strip_prefix(':').and_then(|p| p.parse().ok()))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse().ok()),
            _ => (hostport.to_string(), None),
        }
    };
    let host = host.trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return Err(tr("Aucun nom de site dans ce lien : écrivez par exemple « https://exemple.fr/page ».", "No website name in this link: write for example “https://example.com/page”.").into());
    }
    let (before_fragment, _) = tail.split_once('#').unwrap_or((tail, ""));
    let (path, query) = before_fragment.split_once('?').unwrap_or((before_fragment, ""));
    Ok(Parts { scheme, userinfo, host, port, path: path.to_string(), query: query.to_string() })
}

/// Lit une adresse IPv4 écrite de façon courante ou déguisée (entier décimal, hexadécimal, octal). Le booléen indique un déguisement.
fn loose_ipv4(host: &str) -> Option<(Ipv4Addr, bool)> {
    let parse = |part: &str| -> Option<(u32, bool)> {
        if let Some(hex) = part.strip_prefix("0x") {
            return u32::from_str_radix(hex, 16).ok().map(|n| (n, true));
        }
        if part.len() > 1 && part.starts_with('0') && part.chars().all(|c| ('0'..='7').contains(&c)) {
            return u32::from_str_radix(part, 8).ok().map(|n| (n, true));
        }
        part.parse().ok().map(|n| (n, false))
    };
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let values: Vec<(u32, bool)> = parts.iter().map(|p| parse(p)).collect::<Option<_>>()?;
    let disguised = values.iter().any(|(_, d)| *d) || parts.len() < 4;
    let last = values.last()?.0 as u64;
    let head: Vec<u64> = values[..values.len() - 1].iter().map(|(n, _)| *n as u64).collect();
    if head.iter().any(|&n| n > 255) {
        return None;
    }
    // La dernière partie occupe tous les octets restants (« 3232235777 » = 4 octets, « 192.168.1 » = 2 octets).
    let room = 4 - head.len() as u32;
    if last >= 1u64 << (8 * room) {
        return None;
    }
    let mut value = last;
    for (i, n) in head.iter().enumerate() {
        value |= n << (8 * (3 - i as u32));
    }
    Some((Ipv4Addr::from(value as u32), disguised))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
    Other,
}

/// Alphabet d'un caractère (latin, cyrillique, grec, autre) ; `None` si ce n'est pas une lettre.
fn script_of(c: char) -> Option<Script> {
    match c {
        'a'..='z' | 'A'..='Z' | '\u{00C0}'..='\u{024F}' => Some(Script::Latin),
        '\u{0400}'..='\u{04FF}' => Some(Script::Cyrillic),
        '\u{0370}'..='\u{03FF}' => Some(Script::Greek),
        c if c.is_alphabetic() => Some(Script::Other),
        _ => None,
    }
}

/// Lettre ASCII d'aspect identique (alphabets cyrilliques et grecs, lettres accentuées) : sert à lire « раураl » comme « paypal ».
fn look_alike(c: char) -> char {
    match c {
        'а' | 'α' | 'ɑ' | 'à' | 'á' | 'â' | 'ä' | 'ã' | 'å' => 'a',
        'е' | 'è' | 'é' | 'ê' | 'ë' | 'ε' => 'e',
        'о' | 'օ' | 'ο' | 'ò' | 'ó' | 'ô' | 'ö' | 'õ' => 'o',
        'р' | 'ρ' => 'p',
        'с' | 'ϲ' | 'ç' => 'c',
        'х' | 'χ' => 'x',
        'у' | 'ү' => 'y',
        'і' | 'ι' | 'ı' | 'ì' | 'í' | 'î' | 'ï' => 'i',
        'ј' => 'j',
        'ӏ' | 'ǀ' => 'l',
        'ѕ' => 's',
        'ԁ' => 'd',
        'ɡ' => 'g',
        'ո' => 'n',
        'ν' => 'v',
        'τ' => 't',
        'κ' => 'k',
        'ù' | 'ú' | 'û' | 'ü' | 'υ' => 'u',
        other => other.to_ascii_lowercase(),
    }
}

/// Lettres et chiffres confondus à l'œil (0/o, 1/l, 3/e…) et paires qui se ressemblent (rn/m, vv/w) ; sans tirets.
fn normalize(label: &str) -> String {
    let mapped: String = label
        .chars()
        .map(look_alike)
        .filter(|c| *c != '-')
        .map(|c| match c {
            '0' => 'o',
            '1' | '!' | '|' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            other => other,
        })
        .collect();
    mapped.replace("rn", "m").replace("vv", "w")
}

/// Distance d'édition entre deux textes : nombre minimal d'insertions, de suppressions ou de remplacements pour passer de l'un à l'autre (détecte les noms de domaine presque identiques à une marque).
fn levenshtein(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut previous = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let next = (row[j + 1] + 1).min(row[j] + 1).min(previous + cost);
            previous = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}

/// Domaine « enregistrable » (ce que le propriétaire a réellement acheté) et nombre de sous-domaines devant.
fn registrable(host: &str) -> (String, usize) {
    let labels: Vec<&str> = host.split('.').collect();
    let take = |n: usize| -> (String, usize) {
        let n = n.min(labels.len());
        (labels[labels.len() - n..].join("."), labels.len() - n)
    };
    if labels.len() >= 3 {
        let last_two = labels[labels.len() - 2..].join(".");
        if MULTI_SUFFIXES.contains(&last_two.as_str()) || FREE_HOSTS.contains(&last_two.as_str()) {
            return take(3);
        }
    }
    take(2)
}

/// Noms de marque qui sont aussi des mots courants : on ne les cherche qu'en mot entier (« orange-login.fr », pas « orangerie.fr »).
const COMMON_WORDS: &[&str] = &["orange", "apple", "steam", "booking", "adobe", "ameli", "impots"];

/// Le nom de la marque apparaît-il dans ce libellé ? En mot entier (séparé par des tirets) ou, pour les noms peu ambigus, n'importe où.
fn mentions(label: &str, brand: &str) -> bool {
    let words: Vec<String> = label.split('-').map(normalize).collect();
    if words.iter().any(|w| w == brand) {
        return true;
    }
    !COMMON_WORDS.contains(&brand) && brand.len() >= 6 && normalize(label).contains(brand)
}

/// Marque imitée par ce domaine : (marque, domaine officiel conseillé, nature de l'imitation, constat grave ?).
fn brand_imitated(unicode_host: &str, reg: &str) -> Option<(&'static str, &'static str, &'static str, bool)> {
    let label = reg.split('.').next().unwrap_or("");
    let norm = normalize(label);
    for (brand, official) in BRANDS {
        if official.contains(&reg) {
            continue;
        }
        let found = if norm == *brand {
            Some((tr("porte le même nom qu'une marque connue, mais sous un autre domaine", "has the same name as a known brand, but under another domain"), true))
        } else if brand.len() >= 6 && levenshtein(&norm, brand) == 1 {
            Some((tr("ressemble au nom d'une marque connue à une lettre près (faute de frappe volontaire)", "looks like the name of a known brand to within one letter (deliberate typo)"), true))
        } else if mentions(label, brand) || unicode_host.split('.').any(|l| mentions(l, brand)) {
            Some((tr("contient le nom d'une marque connue, mais le site appartient à quelqu'un d'autre", "contains the name of a known brand, but the site belongs to someone else"), !COMMON_WORDS.contains(brand)))
        } else {
            None
        };
        if let Some((kind, grave)) = found {
            return Some((brand, official[0], kind, grave));
        }
    }
    None
}

/// Constats sur le nom de domaine (alphabets, marques, terminaison, raccourcisseur…).
fn check_domain(parts: &Parts, findings: &mut Vec<Finding>, rows: &mut Vec<(String, String)>) {
    let (unicode, result) = idna::domain_to_unicode(&parts.host);
    if result.is_err() {
        findings.push(finding(Severity::Attention, tr("Le nom du site contient des caractères que les règles des noms de domaine n'autorisent pas.", "The website name contains characters that domain name rules do not allow.")));
    }
    if !parts.host.is_ascii() {
        findings.push(finding(Severity::Attention, tr("Le nom du site contient des lettres non ASCII (accents ou autres alphabets) : il peut se faire passer pour un autre ; un navigateur l'écrit alors en « punycode » (xn--…).", "The website name contains non-ASCII letters (accents or other alphabets): it may impersonate another one; a browser then writes it as “punycode” (xn--…).")));
    } else if unicode != parts.host {
        rows.push((tr("Nom en Unicode", "Unicode name").into(), unicode.clone()));
        findings.push(finding(Severity::Attention, tf!("Le nom du site est écrit en « punycode » (xn--) ; il s'affiche « {unicode} » dans un navigateur : vérifiez qu'il ne se fait pas passer pour un autre.", "The website name is written in “punycode” (xn--); it appears as “{unicode}” in a browser: check that it does not impersonate another.")));
    }
    for label in unicode.split('.') {
        let scripts: Vec<Script> = label.chars().filter_map(script_of).collect();
        let distinct: Vec<Script> = scripts.iter().fold(Vec::new(), |mut acc, s| {
            if !acc.contains(s) {
                acc.push(*s);
            }
            acc
        });
        if distinct.len() > 1 {
            findings.push(finding(Severity::Danger, tf!("La partie « {label} » mélange plusieurs alphabets (latin, cyrillique, grec…) : technique classique pour imiter un autre site (homographe).", "The “{label}” part mixes several alphabets (Latin, Cyrillic, Greek…): a classic technique to imitate another site (homograph).")));
        } else if distinct.first().is_some_and(|s| matches!(s, Script::Cyrillic | Script::Greek)) {
            let skeleton: String = label.chars().map(look_alike).collect();
            if skeleton.is_ascii() {
                findings.push(finding(Severity::Danger, tf!("La partie « {label} » est écrite en lettres cyrilliques ou grecques qui se lisent « {skeleton} » en lettres latines : imitation probable.", "The “{label}” part is written in Cyrillic or Greek letters that read as “{skeleton}” in Latin letters: probable imitation.")));
            }
        }
    }
    let (reg, subdomains) = registrable(&unicode);
    rows.push((tr("Domaine principal", "Main domain").into(), reg.clone()));
    let tld = reg.rsplit('.').next().unwrap_or("").to_string();
    rows.push((tr("Extension", "Extension").into(), format!(".{tld}")));
    rows.push((tr("Sous-domaines", "Subdomains").into(), subdomains.to_string()));
    if subdomains >= 4 {
        findings.push(finding(Severity::Attention, tf!("{subdomains} sous-domaines devant le domaine principal : une longue chaîne sert souvent à noyer le vrai nom ({reg}).", "{subdomains} subdomains in front of the main domain: a long chain is often used to drown the real name ({reg}).")));
    }
    if parts.host.matches('-').count() >= 3 {
        findings.push(finding(Severity::Attention, tr("Le nom du site contient beaucoup de tirets, ce qui est typique des noms inventés pour tromper (« compte-securise-banque-login… »).", "The website name contains many hyphens, which is typical of made-up names meant to deceive (“secure-account-bank-login…”).")));
    }
    if RISKY_TLDS.contains(&tld.as_str()) {
        findings.push(finding(Severity::Attention, tf!("L'extension « .{tld} » est très utilisée par les sites frauduleux (peu chère ou gratuite). Ce n'est pas une preuve, mais un motif de prudence.", "The “.{tld}” extension is widely used by fraudulent sites (cheap or free). It is not proof, but a reason for caution.")));
    }
    if SHORTENERS.contains(&reg.as_str()) {
        findings.push(finding(Severity::Attention, tf!("« {reg} » est un raccourcisseur de liens : la destination réelle est cachée. Faites-la afficher (outil « En-têtes HTTP » : il suit les redirections) avant de cliquer.", "“{reg}” is a link shortener: the real destination is hidden. Have it displayed (“HTTP headers and security” tool: it follows redirects) before clicking.")));
    }
    if FREE_HOSTS.iter().any(|h| reg.ends_with(&format!(".{h}")) || reg == *h) && !FREE_HOSTS.contains(&reg.as_str()) {
        findings.push(finding(Severity::Info, tr("Ce site est hébergé sur un service gratuit où n'importe qui peut créer une page : le domaine appartient à l'hébergeur, pas à l'auteur du site.", "This site is hosted on a free service where anyone can create a page: the domain belongs to the host, not to the site's author.")));
    }
    if let Some((brand, official, kind, grave)) = brand_imitated(&unicode, &reg) {
        findings.push(finding(if grave { Severity::Danger } else { Severity::Attention }, tf!("Ce domaine ({reg}) {kind}. La marque concernée est « {brand} » ; son vrai site est par exemple {official}.", "This domain ({reg}) {kind}. The brand concerned is “{brand}”; its real site is for example {official}.")));
    }
}

/// Constats sur le chemin et les paramètres (fichier exécutable, redirection ouverte).
fn check_path(parts: &Parts, findings: &mut Vec<Finding>) {
    if let Some(file) = parts.path.rsplit('/').next().filter(|f| f.contains('.')) {
        let extensions: Vec<String> = file.to_lowercase().split('.').skip(1).map(str::to_string).collect();
        if extensions.last().is_some_and(|e| EXECUTABLE.contains(&e.as_str())) {
            let double = extensions.len() >= 2 && matches!(extensions[extensions.len() - 2].as_str(), "pdf" | "doc" | "docx" | "xls" | "xlsx" | "jpg" | "png" | "txt" | "zip" | "mp4");
            if double {
                findings.push(finding(Severity::Danger, tf!("Le fichier « {file} » a une double extension : il se présente comme un document mais lance un programme.", "The file “{file}” has a double extension: it looks like a document but runs a program.")));
            } else {
                findings.push(finding(Severity::Attention, tf!("Le lien télécharge « {file} », un fichier qui lance un programme ou un script.", "The link downloads “{file}”, a file that runs a program or a script.")));
            }
        }
    }
    for pair in parts.query.split('&') {
        let Some((name, value)) = pair.split_once('=') else { continue };
        if !REDIRECT_PARAMS.contains(&name.to_lowercase().as_str()) {
            continue;
        }
        let decoded = crate::modules::encoding_toolbox::url_decode(value).unwrap_or_else(|_| value.to_string());
        if decoded.starts_with("http://") || decoded.starts_with("https://") || decoded.starts_with("//") {
            findings.push(finding(Severity::Attention, tf!("Le paramètre « {name} » contient une autre adresse ({decoded}) : ce site peut renvoyer le visiteur vers un autre site (« redirection ouverte »).", "The “{name}” parameter contains another address ({decoded}): this site may send the visitor to another site (“open redirect”).")));
        }
    }
}

/// Constats sur le protocole, l'identifiant avant « @ » et le port.
fn check_authority(parts: &Parts, findings: &mut Vec<Finding>) {
    match parts.scheme.as_str() {
        "https" => {}
        "http" => findings.push(finding(Severity::Attention, tr("Le lien n'est pas chiffré (HTTP) : ce qui est saisi sur la page peut être lu en route.", "The link is not encrypted (HTTP): what is typed on the page can be read on the way."))),
        "ftp" => findings.push(finding(Severity::Attention, tr("Protocole FTP : non chiffré et inhabituel pour un lien reçu.", "FTP protocol: unencrypted and unusual for a received link."))),
        other => findings.push(finding(Severity::Attention, tf!("Protocole inhabituel : « {other} ».", "Unusual protocol: “{other}”."))),
    }
    if let Some(user) = &parts.userinfo {
        findings.push(finding(
            Severity::Danger,
            tf!("Le lien contient « {user}@ » : ce qui précède le « @ » n'est qu'un identifiant. Le vrai site est « {} », pas ce qui est écrit avant.", "The link contains “{user}@”: what comes before the “@” is only a user name. The real site is “{}”, not what is written before.", parts.host),
        ));
    }
    if let Some(port) = parts.port.filter(|p| !matches!(p, 80 | 443)) {
        findings.push(finding(Severity::Info, tf!("Port inhabituel : {port}.", "Unusual port: {port}.")));
    }
}

/// Analyse un lien et renvoie lignes de synthèse et constats.
pub fn analyze(raw: &str) -> Result<Report, String> {
    let (clean, hidden) = strip_invisible(raw);
    let mut findings = Vec::new();
    if hidden > 0 {
        findings.push(finding(Severity::Danger, tf!("Le lien contient {hidden} caractère(s) invisible(s) : ils servent à tromper l'œil ou les filtres. Ils ont été retirés pour l'analyse.", "The link contains {hidden} invisible character(s): they are used to fool the eye or filters. They were removed for the analysis.")));
    }
    if clean.trim().is_empty() {
        return Err(tr("Collez le lien à analyser.", "Paste the link to analyse.").into());
    }
    let parts = split(&clean, &mut findings)?;
    let mut rows = vec![(tr("Protocole", "Protocol").to_string(), parts.scheme.to_uppercase()), (tr("Nom du site", "Website name").to_string(), parts.host.clone())];
    check_authority(&parts, &mut findings);
    if parts.host.contains('%') {
        findings.push(finding(Severity::Danger, tr("Le nom du site contient des caractères codés (%) : il est écrit pour ne pas être reconnu.", "The website name contains encoded characters (%): it is written so as not to be recognised.")));
    }
    if parts.host.starts_with('[') {
        findings.push(finding(Severity::Attention, tr("Le lien pointe vers une adresse IPv6 et non vers un nom de site.", "The link points to an IPv6 address and not to a website name.")));
    } else if let Some((ip, disguised)) = loose_ipv4(&parts.host) {
        rows.push((tr("Adresse IP", "IP address").into(), ip.to_string()));
        if disguised {
            findings.push(finding(Severity::Danger, tf!("L'adresse est écrite de façon déguisée (nombre, hexadécimal ou octal) : elle désigne en réalité {ip}.", "The address is written in a disguised way (number, hexadecimal or octal): it actually designates {ip}.")));
        } else {
            findings.push(finding(Severity::Attention, tr("Le lien pointe vers une adresse IP et non vers un nom de site : les sites sérieux ont un nom.", "The link points to an IP address and not to a website name: serious sites have a name.")));
        }
        if ip.is_private() || ip.is_loopback() || ip.is_link_local() {
            findings.push(finding(Severity::Info, tr("C'est une adresse du réseau local : le lien vise un appareil de votre réseau (box, imprimante, serveur) ou votre propre machine.", "This is a local network address: the link targets a device on your network (router, printer, server) or your own machine.")));
        }
    } else {
        check_domain(&parts, &mut findings, &mut rows);
    }
    if let Some(port) = parts.port {
        rows.push((tr("Port", "Port").into(), port.to_string()));
    }
    let path: String = parts.path.chars().take(80).collect();
    if !path.is_empty() && path != "/" {
        rows.push((tr("Chemin", "Path").into(), path));
    }
    let params = parts.query.split('&').filter(|p| !p.is_empty()).count();
    if params > 0 {
        rows.push((tr("Paramètres", "Parameters").into(), params.to_string()));
    }
    check_path(&parts, &mut findings);
    if clean.chars().count() > 200 {
        findings.push(finding(Severity::Info, tf!("Lien très long ({} caractères) : la partie visible peut masquer le reste.", "Very long link ({} characters): the visible part may hide the rest.", clean.chars().count())));
    }
    Ok(Report { rows, findings })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(r: &Report, severity: Severity) -> Vec<String> {
        r.findings.iter().filter(|f| f.severity == severity).map(|f| f.text.clone()).collect()
    }

    fn has(r: &Report, severity: Severity, needle: &str) -> bool {
        texts(r, severity).iter().any(|t| t.contains(needle))
    }

    fn row(r: &Report, label: &str) -> String {
        r.rows.iter().find(|(l, _)| l == label).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    #[test]
    fn a_normal_https_link_raises_nothing() {
        for link in ["https://www.wikipedia.org/wiki/Rust", "https://github.com/LecyonM/multitool", "https://www.amazon.fr/dp/B000", "https://impots.gouv.fr/accueil", "https://login.microsoftonline.com/common"] {
            let r = analyze(link).unwrap();
            assert!(r.findings.iter().all(|f| f.severity == Severity::Info), "{link} : {:?}", r.findings.iter().map(|f| &f.text).collect::<Vec<_>>());
        }
    }

    #[test]
    fn brand_imitations_are_caught() {
        for link in ["https://paypa1.com/login", "https://paypal-secure-login.com/", "https://www.paypal.com.verif-compte.tk/signin", "https://arnazon.fr", "https://microsoft.com.evil.xyz", "https://paypal.xyz", "https://faceb00k.com", "https://amaz0n-livraison.fr"] {
            let r = analyze(link).unwrap();
            assert!(has(&r, Severity::Danger, "marque"), "{link} : {:?}", r.findings.iter().map(|f| &f.text).collect::<Vec<_>>());
        }
        // Le vrai domaine, et un nom sans rapport, ne sont pas accusés.
        assert!(!has(&analyze("https://www.paypal.com/fr").unwrap(), Severity::Danger, "marque"));
        assert!(!has(&analyze("https://ameliorer-son-site.fr").unwrap(), Severity::Danger, "marque"));
    }

    #[test]
    fn user_info_before_at_sign_is_unmasked() {
        let r = analyze("https://www.paypal.com@evil-site.ru/login").unwrap();
        assert!(has(&r, Severity::Danger, "evil-site.ru"));
        assert_eq!(row(&r, "Nom du site"), "evil-site.ru");
    }

    #[test]
    fn disguised_ip_addresses_are_decoded() {
        for (link, ip) in [("http://3232235777/", "192.168.1.1"), ("http://0xC0A80101/x", "192.168.1.1"), ("http://0300.0250.0.1", "192.168.0.1"), ("http://192.168.1/", "192.168.0.1")] {
            let r = analyze(link).unwrap();
            assert_eq!(row(&r, "Adresse IP"), ip, "{link}");
            assert!(has(&r, Severity::Danger, "déguisée"), "{link}");
        }
        let plain = analyze("http://203.0.113.9:8080/admin").unwrap();
        assert!(has(&plain, Severity::Attention, "adresse IP") && has(&plain, Severity::Info, "8080"));
        assert!(has(&analyze("http://192.168.1.1/").unwrap(), Severity::Info, "réseau local"));
        assert!(analyze("http://999.1.1.1/").is_ok(), "pas une IP : lu comme un nom de domaine");
        assert!(has(&analyze("http://[2001:db8::1]/").unwrap(), Severity::Attention, "IPv6"));
    }

    #[test]
    fn homograph_domains_are_flagged() {
        // « раураl.com » : « р », « а » et « у » cyrilliques mêlés à des lettres latines.
        let mixed = analyze("https://раураl.com").unwrap();
        assert!(has(&mixed, Severity::Danger, "mélange plusieurs alphabets"), "{:?}", mixed.findings.iter().map(|f| &f.text).collect::<Vec<_>>());
        assert!(has(&mixed, Severity::Attention, "punycode"));
        // Tout en cyrillique : « аррӏе.com » se lit « apple ».
        let all = analyze("https://аррӏе.com").unwrap();
        assert!(has(&all, Severity::Danger, "se lisent « apple »"));
        assert!(has(&all, Severity::Danger, "marque"));
        // Le punycode saisi tel quel est décodé.
        let punycode = analyze("https://xn--80ak6aa92e.com/").unwrap();
        assert!(!row(&punycode, "Nom en Unicode").is_empty());
        // Une lettre accentuée seule se lit comme sa lettre de base.
        assert!(has(&analyze("https://pàypal.com").unwrap(), Severity::Danger, "marque"));
    }

    #[test]
    fn shorteners_tlds_and_subdomain_chains_are_noted() {
        assert!(has(&analyze("https://bit.ly/3xYz").unwrap(), Severity::Attention, "raccourcisseur"));
        assert!(has(&analyze("https://offre-gratuite.top/x").unwrap(), Severity::Attention, ".top"));
        assert!(has(&analyze("https://a.b.c.d.e.exemple.fr").unwrap(), Severity::Attention, "sous-domaines"));
        assert!(has(&analyze("https://mon-compte-securise-banque-login.fr").unwrap(), Severity::Attention, "tirets"));
        assert!(has(&analyze("https://monprojet.github.io").unwrap(), Severity::Info, "hébergé sur un service gratuit"));
        // Suffixe à deux niveaux : le domaine principal garde le nom devant « co.uk ».
        assert_eq!(row(&analyze("https://www.exemple.co.uk/x").unwrap(), "Domaine principal"), "exemple.co.uk");
        assert_eq!(row(&analyze("https://boutique.exemple.com").unwrap(), "Sous-domaines"), "1");
    }

    #[test]
    fn insecure_protocols_files_and_redirects_are_noted() {
        assert!(has(&analyze("http://exemple.fr/").unwrap(), Severity::Attention, "pas chiffré"));
        assert!(has(&analyze("https://exemple.fr/facture.pdf.exe").unwrap(), Severity::Danger, "double extension"));
        assert!(has(&analyze("https://exemple.fr/setup.msi").unwrap(), Severity::Attention, "lance un programme"));
        assert!(!has(&analyze("https://exemple.fr/facture.pdf").unwrap(), Severity::Attention, "programme"));
        let redirect = analyze("https://exemple.fr/out?next=https%3A%2F%2Fautre.example%2Fx&id=3").unwrap();
        assert!(has(&redirect, Severity::Attention, "https://autre.example/x") && row(&redirect, "Paramètres") == "2");
    }

    #[test]
    fn invisible_characters_defanged_links_and_missing_scheme() {
        let hidden = analyze("https://exem\u{200B}ple.fr/\u{202E}x").unwrap();
        assert!(has(&hidden, Severity::Danger, "2 caractère(s) invisible(s)") && row(&hidden, "Nom du site") == "exemple.fr");
        let defanged = analyze("hxxps://exemple[.]com/x").unwrap();
        assert!(has(&defanged, Severity::Info, "neutralisé") && row(&defanged, "Nom du site") == "exemple.com" && row(&defanged, "Protocole") == "HTTPS");
        let bare = analyze("www.exemple.fr/page").unwrap();
        assert!(has(&bare, Severity::Info, "pas de protocole") && row(&bare, "Protocole") == "HTTPS");
        assert!(has(&analyze("https://%65xemple.fr").unwrap(), Severity::Danger, "codés"));
    }

    #[test]
    fn code_links_and_empty_input_are_refused() {
        assert!(analyze("javascript:alert(1)").unwrap_err().contains("code"));
        assert!(analyze("data:text/html;base64,AAAA").is_err());
        assert!(analyze("  ").is_err());
        assert!(analyze("https:///chemin").is_err());
    }

    #[test]
    fn levenshtein_and_normalisation_are_sound() {
        assert_eq!(levenshtein("paypal", "paypa1"), 1);
        assert_eq!(levenshtein("", "abc"), 3);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
        assert_eq!(normalize("Pay-Pa1"), "paypal");
        assert_eq!(normalize("arnazon"), "amazon");
        assert_eq!(registrable("a.b.exemple.com"), ("exemple.com".to_string(), 2));
    }

    #[test]
    fn english_findings_and_rows() {
        use multitool_core::i18n::{with_lang, Lang};
        let en = |link: &str| with_lang(Lang::En, || analyze(link).unwrap());
        let r = en("https://www.paypal.com@evil-site.ru/login");
        assert!(has(&r, Severity::Danger, "The real site is “evil-site.ru”"), "{:?}", r.findings);
        assert_eq!(row(&r, "Website name"), "evil-site.ru");
        let r = en("https://paypa1.com/login");
        assert!(has(&r, Severity::Danger, "known brand"), "{:?}", r.findings);
        let r = en("hxxp://exemple[.]com/a");
        assert!(has(&r, Severity::Info, "Defanged"), "{:?}", r.findings);
        assert_eq!(row(&r, "Protocol"), "HTTP");
        let r = en("https://exemple.fr/a?x=1&y=2");
        assert_eq!(row(&r, "Parameters"), "2");
        assert_eq!(row(&r, "Main domain"), "exemple.fr");
        let r = en("https://xn--80ak6aa92e.com/");
        assert!(has(&r, Severity::Attention, "punycode"));
        assert!(!row(&r, "Unicode name").is_empty());
        assert!(with_lang(Lang::En, || analyze("javascript:alert(1)")).unwrap_err().contains("is not a link to a website"));
        assert!(with_lang(Lang::En, || analyze("https:///")).unwrap_err().starts_with("No website name"));
    }
}
