//! « Mot de passe compromis » : dit si un mot de passe figure dans des fuites de données connues (base « Have I Been Pwned »).
//!
//! Confidentialité (méthode « k-anonymat ») : le mot de passe ne quitte JAMAIS la machine. On en calcule l'empreinte SHA-1, on envoie au
//! service seulement les 5 premiers caractères de cette empreinte, il renvoie toutes les empreintes qui commencent ainsi (environ 800) et la
//! comparaison se fait ici. Le champ de saisie est masqué et n'est ni mémorisé, ni recopié dans l'historique ou les rapports.

use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, Utility, UtilityError, UtilityInfo};
use sha1::{Digest, Sha1};

use crate::util::hex;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(PwnedPassword));
}

pub struct PwnedPassword;

const SERVICE: &str = "https://api.pwnedpasswords.com";

impl Utility for PwnedPassword {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "pwned_password",
            tr("Mot de passe compromis", "Compromised password"),
            tr("Vérifie si un mot de passe est apparu dans des fuites de données, sans jamais l'envoyer : seul un fragment de son empreinte est transmis.", "Checks whether a password has appeared in data breaches, without ever sending it: only a fragment of its fingerprint is transmitted."),
            "Sécurité",
        )
        .order(60)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::secret("password", tr("Mot de passe à vérifier", "Password to check")).placeholder(tr("Saisie masquée, jamais enregistrée", "Hidden input, never saved"))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let password = input.string("password");
        if password.is_empty() {
            return Err(UtilityError::InvalidInput(tr("Saisissez le mot de passe à vérifier.", "Enter the password to check.").into()));
        }
        let base = std::env::var("MULTITOOL_PWNED_URL").unwrap_or_else(|_| SERVICE.to_string());
        let (prefix, suffix) = split_hash(&password);
        let body = fetch_range(&base, &prefix).map_err(UtilityError::Failed)?;
        Ok(report(&password, find_count(&body, &suffix)))
    }
}

/// Empreinte SHA-1 en majuscules, coupée en (5 premiers caractères, reste).
pub fn split_hash(password: &str) -> (String, String) {
    let digest = hex(&Sha1::digest(password.as_bytes())).to_uppercase();
    (digest[..5].to_string(), digest[5..].to_string())
}

/// Liste des fragments d'empreintes commençant par `prefix` (lignes « SUFFIXE:NOMBRE »).
pub fn fetch_range(base: &str, prefix: &str) -> Result<String, String> {
    let config = ureq::Agent::config_builder()
        .user_agent("Multitool (mot de passe compromis)")
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let url = format!("{}/range/{prefix}", base.trim_end_matches('/'));
    // « Add-Padding » : le service ajoute des lignes factices pour que la taille de la réponse ne trahisse rien.
    let mut response = agent.get(&url).header("Add-Padding", "true").call().map_err(|e| match e {
        ureq::Error::HostNotFound => tr("Service de vérification introuvable (pas de connexion internet ?).", "Verification service not found (no internet connection?).").to_string(),
        ureq::Error::Timeout(_) => tr("Le service de vérification ne répond pas (délai dépassé).", "The verification service does not answer (timed out).").to_string(),
        other => tf!("Requête impossible : {other}", "Request impossible: {other}"),
    })?;
    let status = response.status().as_u16();
    if status == 429 {
        return Err(tr("Trop de demandes au service : réessayez dans une minute.", "Too many requests to the service: try again in a minute.").into());
    }
    if status != 200 {
        return Err(tf!("Le service a répondu par une erreur (code {status}).", "The service answered with an error (code {status})."));
    }
    response.body_mut().read_to_string().map_err(|e| tf!("Lecture de la réponse impossible : {e}", "Cannot read the answer: {e}"))
}

/// Nombre de fois où l'empreinte (`suffix`) figure dans une fuite ; 0 si absente (les lignes de bourrage ont aussi un compte de 0).
pub fn find_count(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|line| line.trim().split_once(':'))
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(suffix))
        .and_then(|(_, count)| count.trim().parse().ok())
        .unwrap_or(0)
}

/// Estimation de la force par la taille de l'alphabet utilisé : `(bits, alphabet)`. C'est un MAXIMUM : un mot courant ou une suite
/// logique vaut bien moins que ce que dit la formule.
pub fn entropy_bits(password: &str) -> (f64, u32) {
    let mut pool = 0u32;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if password.chars().any(|c| c.is_ascii_punctuation() || c == ' ') {
        pool += 33;
    }
    if !password.is_ascii() {
        pool += 64;
    }
    (password.chars().count() as f64 * f64::from(pool.max(1)).log2(), pool)
}

/// Présente le résultat : verdict (nombre de fuites où le mot de passe apparaît), longueur, force théorique (entropie) et conseils.
fn report(password: &str, count: u64) -> Output {
    let (bits, _) = entropy_bits(password);
    let length = password.chars().count();
    let strength = if bits < 40.0 {
        tr("faible", "weak")
    } else if bits < 60.0 {
        tr("moyenne", "average")
    } else if bits < 80.0 {
        tr("bonne", "good")
    } else {
        tr("très bonne", "very good")
    };
    let (verdict, advice) = if count > 0 {
        (
            tf!("COMPROMIS : ce mot de passe figure {} fois dans des fuites de données", "COMPROMISED: this password appears {} times in data breaches", group(count)),
            tr("Ne l'utilisez plus nulle part, même s'il vous semble solide : des pirates le testent en premier. Changez-le sur chaque site où vous l'avez employé et utilisez un mot de passe différent par site (un gestionnaire de mots de passe aide).", "Do not use it anywhere any more, even if it seems strong to you: attackers try it first. Change it on every site where you used it and use a different password for each site (a password manager helps)."),
        )
    } else {
        (
            tr("absent des fuites connues", "absent from the known breaches").to_string(),
            tr("Absent ne veut pas dire sûr : cela signifie seulement qu'il n'a pas été vu dans les fuites publiques. Un mot de passe long, unique pour chaque site, reste la meilleure protection.", "Absent does not mean safe: it only means it has not been seen in public breaches. A long password, unique for each site, remains the best protection."),
        )
    };
    Output::table(vec![
        (tr("Verdict", "Verdict").to_string(), verdict),
        (tr("Longueur", "Length").into(), tf!("{length} caractères", "{length} characters")),
        (tr("Force théorique", "Theoretical strength").into(), tf!("{strength} (environ {bits:.0} bits, estimation maximale)", "{strength} (about {bits:.0} bits, maximum estimate)")),
    ])
    .with_text(tf!("{advice}\nLe mot de passe n'a pas quitté cet ordinateur : seul un fragment de 5 caractères de son empreinte SHA-1 a été envoyé au service (méthode k-anonymat de Have I Been Pwned).", "{advice}\nThe password did not leave this computer: only a 5-character fragment of its SHA-1 fingerprint was sent to the service (k-anonymity method of Have I Been Pwned)."))
}

/// « 1 234 567 », ou « 1,234,567 » en anglais.
fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push_str(tr("\u{202f}", ","));
        }
        out.push(c);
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
    fn the_hash_is_split_for_k_anonymity() {
        // SHA-1 de « password » : 5BAA6… (valeur connue).
        let (prefix, suffix) = split_hash("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn the_suffix_is_found_ignoring_padding_and_case() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";
        assert_eq!(find_count(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 9_545_824);
        assert_eq!(find_count(body.to_lowercase().as_str(), "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 9_545_824);
        assert_eq!(find_count(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), 0);
        assert_eq!(find_count(body, "0000000000000000000000000000000000A"), 0);
        assert_eq!(find_count("", "ABC"), 0);
    }

    #[test]
    fn entropy_grows_with_length_and_alphabet() {
        assert_eq!(entropy_bits("abcd").1, 26);
        assert!(entropy_bits("abcdefgh").0 > entropy_bits("abcd").0);
        assert_eq!(entropy_bits("Ab1!").1, 26 + 26 + 10 + 33);
        assert_eq!(entropy_bits("é").1, 64);
        assert_eq!(entropy_bits("").0, 0.0);
    }

    #[test]
    fn numbers_are_grouped_in_french_style() {
        assert_eq!(group(9_545_824), "9\u{202f}545\u{202f}824");
        assert_eq!(group(12), "12");
    }

    /// Faux service : renvoie `body` pour la première requête et mémorise la ligne de requête et les en-têtes.
    fn fake_service(status: &'static str, body: String) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 2048];
            let n = stream.read(&mut buffer).unwrap();
            let request = String::from_utf8_lossy(&buffer[..n]).into_owned();
            let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            stream.write_all(reply.as_bytes()).unwrap();
            request
        });
        (base, handle)
    }

    #[test]
    fn only_the_prefix_is_sent_and_the_verdict_follows_the_answer() {
        let (prefix, suffix) = split_hash("correct horse");
        let (base, handle) = fake_service("200 OK", format!("{suffix}:42\r\n"));
        let body = fetch_range(&base, &prefix).unwrap();
        let request = handle.join().unwrap();
        assert!(request.starts_with(&format!("GET /range/{prefix} ")), "{request}");
        assert!(!request.contains(&suffix), "le reste de l'empreinte ne doit jamais être envoyé");
        assert!(request.to_lowercase().contains("add-padding: true"));
        assert_eq!(find_count(&body, &suffix), 42);
        let found = report("correct horse", 42);
        assert!(found.table[0].value.starts_with("COMPROMIS") && found.table[0].value.contains("42"));
        assert!(!found.text.contains("correct horse") && !found.table.iter().any(|e| e.value.contains("correct horse")));
        assert!(report("correct horse", 0).table[0].value.contains("absent"));
    }

    #[test]
    fn service_errors_and_empty_input_are_explained() {
        let (base, handle) = fake_service("429 Too Many Requests", String::new());
        assert!(fetch_range(&base, "ABCDE").unwrap_err().contains("Trop de demandes"));
        handle.join().unwrap();
        let (base, handle) = fake_service("500 Internal Server Error", String::new());
        assert!(fetch_range(&base, "ABCDE").unwrap_err().contains("500"));
        handle.join().unwrap();
        assert!(fetch_range("http://127.0.0.1:1", "ABCDE").is_err());
        assert!(PwnedPassword.run(&Input::new().with("password", "")).is_err());
    }

    #[test]
    fn the_english_report_gives_verdict_and_advice() {
        use multitool_core::i18n::{with_lang, Lang};
        let clean = with_lang(Lang::En, || report("correct horse battery staple", 0));
        let verdict = clean.table.iter().find(|row| row.label == "Verdict").expect("verdict");
        assert_eq!(verdict.value, "absent from the known breaches");
        assert!(clean.text.contains("did not leave this computer"), "{}", clean.text);
        let leaked = with_lang(Lang::En, || report("password", 12));
        let verdict = leaked.table.iter().find(|row| row.label == "Verdict").expect("verdict");
        assert!(verdict.value.starts_with("COMPROMISED"), "{}", verdict.value);
        assert_eq!(with_lang(Lang::En, || group(9_545_824)), "9,545,824");
    }
}
