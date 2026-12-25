//! Mots de passe : génération aléatoire (source du système) et estimation de la force d'un mot de passe existant.
//! L'estimation tient compte des motifs faciles à deviner (répétitions, suites, claviers, mots courants, années) : elle est
//! volontairement prudente et ne remplace pas la vérification des fuites (outil « Mot de passe compromis »). Rien ne sort de la machine.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::Output;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
/// Caractères que l'on confond à l'écran ou sur papier (mode « lisible »).
const AMBIGUOUS: &str = "0O1lI";

/// Hypothèse de taille du dictionnaire d'un attaquant (mots et mots de passe courants) pour chiffrer un mot « du dictionnaire ».
const DICTIONARY_SIZE: f64 = 10_000.0;
/// Essais par seconde d'un attaquant hors ligne sur une empreinte rapide (MD5, NTLM) avec du matériel de pointe.
const OFFLINE_FAST: f64 = 1e11;
/// Essais par seconde d'une attaque en ligne, avec limitation de débit du service.
const ONLINE_THROTTLED: f64 = 100.0;

/// Demande de génération : longueur, nombre de mots de passe, jeu de caractères.
#[derive(Debug, PartialEq)]
pub struct Request {
    pub length: usize,
    pub count: usize,
    pub symbols: bool,
    pub readable: bool,
}

/// Lit « 20 5 simple lisible » : longueur, nombre, puis les mots-clés `simple` (sans symboles) et `lisible` (sans caractères ambigus).
pub fn parse_request(text: &str) -> Result<Request, String> {
    let mut request = Request { length: 20, count: 5, symbols: true, readable: false };
    let mut numbers = Vec::new();
    for word in text.split_whitespace() {
        match word.to_lowercase().as_str() {
            "simple" => request.symbols = false,
            "lisible" | "readable" => request.readable = true,
            w => numbers.push(w.parse::<usize>().map_err(|_| {
                tf!("« {word} » n'est pas compris. Écrivez par exemple « 20 5 » (longueur, nombre), avec « simple » (sans symboles) ou « lisible » (sans 0 O 1 l I).", "“{word}” is not understood. Write for example “20 5” (length, count), with “simple” (no symbols) or “readable” (without 0 O 1 l I).")
            })?),
        }
    }
    if numbers.len() > 2 {
        return Err(tr("Indiquez au plus deux nombres : la longueur puis le nombre de mots de passe.", "Give at most two numbers: the length then the number of passwords.").into());
    }
    if let Some(&n) = numbers.first() {
        request.length = n;
    }
    if let Some(&n) = numbers.get(1) {
        request.count = n;
    }
    if !(8..=128).contains(&request.length) {
        return Err(tr("La longueur doit être comprise entre 8 et 128 caractères.", "The length must be between 8 and 128 characters.").into());
    }
    if !(1..=20).contains(&request.count) {
        return Err(tr("Le nombre de mots de passe doit être compris entre 1 et 20.", "The number of passwords must be between 1 and 20.").into());
    }
    Ok(request)
}

/// Les quatre familles de caractères autorisées par la demande (une famille peut être vide, jamais toutes).
fn classes(request: &Request) -> Vec<Vec<char>> {
    let keep = |set: &str| -> Vec<char> { set.chars().filter(|c| !(request.readable && AMBIGUOUS.contains(*c))).collect() };
    let mut classes = vec![keep(LOWER), keep(UPPER), keep(DIGITS)];
    if request.symbols {
        classes.push(keep(SYMBOLS));
    }
    classes
}

/// Entier uniforme dans `0..n`, sans biais (rejet des valeurs qui fausseraient la répartition).
fn random_below(n: usize) -> Result<usize, String> {
    let n = n as u32;
    let limit = u32::MAX - u32::MAX % n;
    loop {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).map_err(|e| tf!("Pas de source aléatoire : {e}", "No random source: {e}"))?;
        let value = u32::from_le_bytes(bytes);
        if value < limit {
            return Ok((value % n) as usize);
        }
    }
}

/// Génère les mots de passe demandés. Chacun contient au moins un caractère de chaque famille (exigence fréquente des sites).
pub fn generate(request: &Request) -> Result<Vec<String>, String> {
    let classes = classes(request);
    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    let mut passwords = Vec::new();
    while passwords.len() < request.count {
        let mut chars = Vec::with_capacity(request.length);
        for _ in 0..request.length {
            chars.push(alphabet[random_below(alphabet.len())?]);
        }
        // Tirage refusé s'il manque une famille : la répartition reste uniforme parmi les mots de passe acceptables.
        if classes.iter().all(|class| chars.iter().any(|c| class.contains(c))) {
            passwords.push(chars.into_iter().collect());
        }
    }
    Ok(passwords)
}

/// Entropie (en bits) d'un mot de passe tiré au hasard avec cette demande : longueur × log2(taille de l'alphabet).
pub fn generated_bits(request: &Request) -> (f64, usize) {
    let size = classes(request).iter().map(Vec::len).sum::<usize>();
    (request.length as f64 * (size as f64).log2(), size)
}

/// Résultat d'une estimation de force.
pub struct Estimate {
    pub length: usize,
    pub pool: usize,
    pub naive_bits: f64,
    pub bits: f64,
    pub notes: Vec<String>,
}

/// Mots et mots de passe courants (français et anglais) repérés dans un mot de passe ; liste d'échantillon, pas exhaustive.
const COMMON: &[&str] = &[
    "password", "passw0rd", "motdepasse", "admin", "administrateur", "root", "user", "test", "azerty", "qwerty", "qwertz", "azertyuiop", "qwertyuiop",
    "welcome", "bienvenue", "bonjour", "salut", "soleil", "iloveyou", "jetaime", "monkey", "dragon", "master", "letmein", "login", "secret", "abc",
    "football", "foot", "marseille", "psg", "paris", "france", "lyon", "chocolat", "doudou", "loulou", "princesse", "superman", "batman", "pokemon",
    "naruto", "minecraft", "azeqsd", "wxcvbn", "motdepasse", "changeme", "default", "guest", "hello", "bonheur", "liberte", "famille", "maison",
    "amour", "chat", "chien", "poulet", "banane", "cheval", "bebe", "maman", "papa", "marie", "thomas", "julien", "nicolas", "david", "sophie",
    "camille", "lucas", "hugo", "jordan", "alexandre", "kevin", "sandra", "julie", "laura", "manon", "jeremy", "romain", "pierre", "paul", "eliot",
    "janvier", "fevrier", "mars", "avril", "juin", "juillet", "aout", "septembre", "octobre", "novembre", "decembre", "lundi", "mardi", "mercredi",
    "jeudi", "vendredi", "samedi", "dimanche", "summer", "winter", "spring", "autumn", "love", "sunshine", "shadow", "freedom", "whatever", "trustno",
    "les", "des", "une", "the", "and", "computer", "internet", "wifi", "windows", "linux", "google", "facebook", "orange", "free", "sfr", "bouygues", "livebox", "freebox",
];

/// Rangées de clavier AZERTY et QWERTY : une suite de touches voisines se devine très vite.
const KEYBOARD_ROWS: &[&str] = &["azertyuiop", "qsdfghjklm", "wxcvbn", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

/// Remplace les substitutions courantes (@ → a, 0 → o, 3 → e, $ → s…) pour retrouver le mot de départ.
fn unleet(c: char) -> char {
    match c {
        '@' | '4' => 'a',
        '0' => 'o',
        '3' => 'e',
        '1' | '!' | '|' => 'i',
        '$' | '5' => 's',
        '7' | '+' => 't',
        other => other,
    }
}

/// Vrai si ces lettres alternent voyelles et consonnes comme un mot (25 à 70 % de voyelles, jamais plus de trois consonnes de suite).
fn looks_like_word(letters: &[char]) -> bool {
    let is_vowel = |c: &char| "aeiouyàâäéèêëîïôöùûü".contains(*c);
    let vowels = letters.iter().filter(|c| is_vowel(c)).count();
    let ratio = vowels as f64 / letters.len() as f64;
    let mut streak = 0;
    let mut longest = 0;
    for c in letters {
        streak = if is_vowel(c) { 0 } else { streak + 1 };
        longest = longest.max(streak);
    }
    (0.25..=0.7).contains(&ratio) && longest <= 3 && letters.iter().all(|c| c.is_alphabetic())
}

/// Coût (en bits) du meilleur motif qui commence à `start`, avec la longueur couverte : suite, répétition, clavier, année ou mot courant.
fn patterns_at(chars: &[char], start: usize, pool_bits: f64) -> Vec<(usize, f64, &'static str)> {
    let rest = &chars[start..];
    let mut found = Vec::new();
    // Répétition d'un même caractère (aaaa, 0000).
    let repeat = rest.iter().take_while(|&&c| c == rest[0]).count();
    if repeat >= 3 {
        found.push((repeat, pool_bits + (repeat as f64).log2() + 1.0, tr("répétition d'un même caractère", "repetition of the same character")));
    }
    // Suite de caractères consécutifs (abcd, 4321).
    for step in [1i64, -1] {
        let run = 1 + rest.windows(2).take_while(|w| w[1] as i64 - w[0] as i64 == step && w[0].is_alphanumeric()).count();
        if run >= 3 {
            found.push((run, pool_bits + 2.0 + (run as f64).log2(), tr("suite de caractères consécutifs", "sequence of consecutive characters")));
        }
    }
    // Touches voisines du clavier (azerty, qsdf), dans les deux sens.
    let lowered: Vec<char> = rest.iter().take(12).map(|c| c.to_ascii_lowercase()).collect();
    for row in KEYBOARD_ROWS {
        let reversed: String = row.chars().rev().collect();
        for line in [*row, reversed.as_str()] {
            if let Some(at) = line.find(lowered[0]) {
                let common = lowered.iter().zip(line[at..].chars()).take_while(|(a, b)| *a == b).count();
                if common >= 4 {
                    found.push((common, pool_bits + 3.0 + (common as f64).log2(), tr("touches voisines du clavier", "neighbouring keyboard keys")));
                }
            }
        }
    }
    // Séparateur courant entre deux mots (espace, tiret, point…).
    if " -_.,".contains(rest[0]) {
        found.push((1, 3.0, tr("séparateur", "separator")));
    }
    // Suite de lettres qui ressemble à un mot (voyelles et consonnes alternées) : bien moins coûteuse à deviner que du hasard.
    let letters: Vec<char> = rest.iter().take_while(|c| c.is_alphabetic() || "@4031$57".contains(**c)).take(24).map(|&c| unleet(c.to_lowercase().next().unwrap_or(c))).collect();
    for len in 4..=letters.len() {
        if looks_like_word(&letters[..len]) {
            found.push((len, 2.4 * len as f64 + 2.0, tr("suite de lettres qui ressemble à un mot", "run of letters that looks like a word")));
        }
    }
    // Année plausible (1900 à 2099).
    if rest.len() >= 4 && matches!(rest[..2], ['1', '9'] | ['2', '0']) && rest[2..4].iter().all(char::is_ascii_digit) {
        found.push((4, 7.5, tr("année", "year")));
    }
    // Mot courant, avec ou sans majuscules et substitutions de type « p@ssw0rd ».
    for len in (3..=rest.len().min(16)).rev() {
        let word: String = rest[..len].iter().map(|&c| unleet(c.to_ascii_lowercase())).collect();
        let plain: String = rest[..len].iter().map(|c| c.to_ascii_lowercase()).collect();
        if COMMON.contains(&word.as_str()) || COMMON.contains(&plain.as_str()) {
            let mut bits = DICTIONARY_SIZE.log2();
            if rest[..len].iter().any(|c| c.is_uppercase()) {
                bits += 1.5;
            }
            if word != plain {
                bits += 1.5;
            }
            found.push((len, bits, tr("mot ou mot de passe courant", "common word or password")));
            break;
        }
    }
    found
}

/// Estime l'entropie d'un mot de passe : coût minimal pour le « deviner » en combinant motifs connus et caractères isolés.
pub fn estimate(password: &str) -> Estimate {
    let chars: Vec<char> = password.chars().collect();
    let mut pool = 0;
    if chars.iter().any(char::is_ascii_lowercase) {
        pool += 26;
    }
    if chars.iter().any(char::is_ascii_uppercase) {
        pool += 26;
    }
    if chars.iter().any(char::is_ascii_digit) {
        pool += 10;
    }
    if chars.iter().any(|c| c.is_ascii() && !c.is_ascii_alphanumeric()) {
        pool += 33;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    let pool = pool.max(2);
    let pool_bits = (pool as f64).log2();
    let naive_bits = chars.len() as f64 * pool_bits;

    // Programmation dynamique : coût minimal de chaque préfixe, en retenant le motif choisi pour expliquer le résultat.
    let n = chars.len();
    let mut best = vec![f64::INFINITY; n + 1];
    let mut how: Vec<Option<(usize, &'static str)>> = vec![None; n + 1];
    best[0] = 0.0;
    for i in 0..n {
        if !best[i].is_finite() {
            continue;
        }
        let single = best[i] + pool_bits;
        if single < best[i + 1] {
            best[i + 1] = single;
            how[i + 1] = None;
        }
        for (len, bits, label) in patterns_at(&chars, i, pool_bits) {
            let total = best[i] + bits;
            if i + len <= n && total < best[i + len] {
                best[i + len] = total;
                how[i + len] = Some((i, label));
            }
        }
    }
    let mut notes: Vec<String> = Vec::new();
    let mut at = n;
    while at > 0 {
        match how[at] {
            Some((from, label)) => {
                let text: String = chars[from..at].iter().collect();
                // On ne recopie pas le mot de passe en clair : seulement la nature et la taille du motif.
                if label != tr("séparateur", "separator") {
                    let size = text.chars().count();
                    notes.push(tf!("{label} ({size} caractère{})", "{label} ({size} character{})", if size > 1 { "s" } else { "" }));
                }
                at = from;
            }
            None => at -= 1,
        }
    }
    notes.reverse();
    notes.dedup();
    if n < 12 {
        notes.push(tr("moins de 12 caractères : trop court pour un mot de passe important", "fewer than 12 characters: too short for an important password").into());
    }
    Estimate { length: n, pool, naive_bits, bits: best[n], notes }
}

/// Appréciation en mots selon l'entropie estimée.
pub fn verdict(bits: f64) -> &'static str {
    match bits {
        b if b < 28.0 => tr("très faible", "very weak"),
        b if b < 40.0 => tr("faible", "weak"),
        b if b < 60.0 => tr("moyen", "medium"),
        b if b < 80.0 => tr("fort", "strong"),
        _ => tr("très fort", "very strong"),
    }
}

/// Durée moyenne pour trouver un mot de passe de `bits` bits à `rate` essais par seconde (on en essaie la moitié en moyenne).
pub fn crack_time(bits: f64, rate: f64) -> String {
    let seconds = 2f64.powf(bits - 1.0) / rate;
    let minute = 60.0;
    let hour = 3600.0;
    let day = 86_400.0;
    let year = 31_557_600.0;
    match seconds {
        s if s < 1.0 => tr("instantané", "instant").into(),
        s if s < minute => tf!("{s:.0} secondes", "{s:.0} seconds"),
        s if s < hour => tf!("{:.0} minutes", "{:.0} minutes", s / minute),
        s if s < day => tf!("{:.0} heures", "{:.0} hours", s / hour),
        s if s < year => tf!("{:.0} jours", "{:.0} days", s / day),
        s if s < 1000.0 * year => tf!("{:.0} ans", "{:.0} years", s / year),
        s if s < 1.4e10 * year => tf!("{:.2e} ans", "{:.2e} years", s / year),
        _ => tr("bien plus que l'âge de l'univers", "far more than the age of the universe").into(),
    }
}

/// Sortie de l'opération « mots de passe aléatoires ».
pub fn generation_output(request: &Request) -> Result<Output, String> {
    let passwords = generate(request)?;
    let (bits, size) = generated_bits(request);
    let mut rows: Vec<(String, String)> = passwords.iter().enumerate().map(|(i, p)| (tf!("Mot de passe {}", "Password {}", i + 1), p.clone())).collect();
    rows.push((tr("Alphabet", "Alphabet").into(), tf!("{size} caractères possibles par position{}", "{size} possible characters per position{}", if request.readable { tr(" (sans 0 O 1 l I)", " (without 0 O 1 l I)") } else { "" })));
    rows.push((tr("Entropie", "Entropy").into(), tf!("{bits:.0} bits ({})", "{bits:.0} bits ({})", verdict(bits))));
    rows.push((tr("Temps moyen pour le casser (hors ligne rapide)", "Average time to crack it (fast offline)").into(), crack_time(bits, OFFLINE_FAST)));
    Ok(Output::table(rows).with_text(passwords.join("\n")))
}

/// Sortie de l'opération « force d'un mot de passe ».
pub fn estimate_output(password: &str) -> Output {
    let e = estimate(password);
    let mut rows = vec![
        (tr("Longueur", "Length").to_string(), tf!("{} caractères", "{} characters", e.length)),
        (tr("Alphabet estimé", "Estimated alphabet").to_string(), tf!("{} caractères possibles par position", "{} possible characters per position", e.pool)),
        (tr("Entropie si tout était aléatoire", "Entropy if everything were random").to_string(), format!("{:.0} bits", e.naive_bits)),
        (tr("Entropie estimée", "Estimated entropy").to_string(), format!("{:.0} bits", e.bits)),
        (tr("Appréciation", "Assessment").to_string(), verdict(e.bits).to_string()),
        (tr("Temps moyen, attaque hors ligne rapide", "Average time, fast offline attack").to_string(), crack_time(e.bits, OFFLINE_FAST)),
        (tr("Temps moyen, attaque en ligne limitée", "Average time, throttled online attack").to_string(), crack_time(e.bits, ONLINE_THROTTLED)),
    ];
    let remarks = if e.notes.is_empty() { tr("aucun motif facile à deviner repéré", "no easy-to-guess pattern spotted").to_string() } else { e.notes.join(tr(" ; ", "; ")) };
    rows.push((tr("Remarques", "Remarks").to_string(), remarks));
    let text = tf!(
        "Estimation locale : le mot de passe n'a pas quitté cette machine et n'est pas conservé.\n\
         Hypothèses : {OFFLINE_FAST:.0e} essais par seconde hors ligne sur une empreinte rapide, {ONLINE_THROTTLED:.0} essais par seconde en ligne.\n\
         Un bon résultat ne prouve pas que le mot de passe n'a pas fuité : vérifiez-le aussi avec l'outil « Mot de passe compromis ».", "Local estimate: the password never left this machine and is not kept.\nAssumptions: {OFFLINE_FAST:.0e} guesses per second offline on a fast hash, {ONLINE_THROTTLED:.0} guesses per second online.\nA good result does not prove the password has not leaked: also check it with the “Compromised password” tool."
    );
    Output::table(rows).with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_parsed_and_bounded() {
        assert_eq!(parse_request("").unwrap(), Request { length: 20, count: 5, symbols: true, readable: false });
        assert_eq!(parse_request("16 3 simple").unwrap(), Request { length: 16, count: 3, symbols: false, readable: false });
        assert!(parse_request("lisible 12").unwrap().readable);
        assert!(parse_request("7").is_err() && parse_request("129").is_err());
        assert!(parse_request("20 0").is_err() && parse_request("20 21").is_err());
        assert!(parse_request("20 5 3").is_err() && parse_request("vingt").is_err());
    }

    #[test]
    fn generated_passwords_respect_the_request() {
        let request = parse_request("24 10").unwrap();
        let all = generate(&request).unwrap();
        assert_eq!(all.len(), 10);
        for p in &all {
            assert_eq!(p.chars().count(), 24);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()) && p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| SYMBOLS.contains(c)));
        }
        assert_ne!(all[0], all[1]);
        let simple = generate(&parse_request("30 5 simple").unwrap()).unwrap();
        assert!(simple.iter().all(|p| p.chars().all(|c| c.is_ascii_alphanumeric())));
        let readable = generate(&parse_request("64 5 lisible").unwrap()).unwrap();
        assert!(readable.iter().all(|p| !p.chars().any(|c| AMBIGUOUS.contains(c))));
    }

    #[test]
    fn random_below_covers_the_whole_range_without_leaving_it() {
        let mut seen = [false; 7];
        for _ in 0..2000 {
            seen[random_below(7).unwrap()] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    fn generated_entropy_is_length_times_log2_of_alphabet() {
        let (bits, size) = generated_bits(&parse_request("20 1 simple").unwrap());
        assert_eq!(size, 62);
        assert!((bits - 20.0 * 62f64.log2()).abs() < 1e-9);
        let (_, readable) = generated_bits(&parse_request("20 1 lisible").unwrap());
        // 25 minuscules (sans l) + 24 majuscules (sans O ni I) + 8 chiffres (sans 0 ni 1) + 24 symboles
        assert_eq!(readable, 25 + 24 + 8 + 24);
    }

    #[test]
    fn weak_patterns_are_scored_below_random_text() {
        let weak = ["123456", "password", "aaaaaaaaaaaa", "azertyuiop", "abcdefgh", "P@ssw0rd", "Marie1985"];
        let strong = estimate("kP9#vL2$xQ7!mZ4&");
        for w in weak {
            let e = estimate(w);
            assert!(e.bits < 40.0, "{w} : {} bits", e.bits);
            assert!(e.bits < strong.bits, "{w}");
            assert!(e.bits <= e.naive_bits + 1e-9, "{w}");
        }
        assert!(strong.bits > 80.0, "{}", strong.bits);
        assert_eq!(verdict(strong.bits), "très fort");
        assert_eq!(verdict(estimate("123456").bits), "très faible");
    }

    #[test]
    fn notes_describe_patterns_without_repeating_the_password() {
        let e = estimate("azertyuiop2024");
        let notes = e.notes.join(tr(" ; ", "; "));
        assert!(notes.contains("clavier") && notes.contains("année"), "{notes}");
        assert!(!notes.contains("azerty") && !notes.contains("2024"));
        assert!(estimate("abcd").notes.iter().any(|n| n.contains("trop court")));
    }

    #[test]
    fn words_and_passphrases_are_not_taken_for_random_text() {
        // Un mot connu masqué par des substitutions ou des majuscules reste faible.
        assert!(estimate("Tr0ub4dor&3").bits < 45.0);
        // Du hasard en minuscules (peu de voyelles) n'est pas pris pour un mot.
        let random = estimate("xkqjvbzpwrmnl");
        assert!((random.bits - random.naive_bits).abs() < 1e-9 && random.notes.is_empty());
        // Une phrase de passe de quatre mots vaut nettement moins que sa longueur ne le laisserait croire, sans être jugée faible.
        let phrase = estimate("correct horse battery staple");
        assert!(phrase.bits < phrase.naive_bits / 1.5 && phrase.bits > 60.0, "{}", phrase.bits);
    }

    #[test]
    fn crack_times_are_scaled_and_capped() {
        assert_eq!(crack_time(10.0, OFFLINE_FAST), "instantané");
        assert!(crack_time(60.0, OFFLINE_FAST).contains("jours") || crack_time(60.0, OFFLINE_FAST).contains("heures") || crack_time(60.0, OFFLINE_FAST).contains("minutes"));
        assert!(crack_time(128.0, OFFLINE_FAST).contains("univers"));
    }

    #[test]
    fn outputs_expose_the_expected_rows() {
        let generated = generation_output(&parse_request("16 2").unwrap()).unwrap();
        assert_eq!(generated.text.lines().count(), 2);
        assert!(generated.table.iter().any(|r| r.label == "Entropie"));
        let estimated = estimate_output("correct horse battery staple");
        assert!(estimated.table.iter().any(|r| r.label == "Appréciation"));
        assert!(estimated.text.contains("n'a pas quitté"));
    }
}
