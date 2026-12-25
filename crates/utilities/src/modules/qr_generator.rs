//! « Générateur de QR codes » : texte ou adresse web, connexion Wi-Fi, adresse e-mail, numéro de téléphone ou position GPS.
//! Le code est calculé sur la machine (rien n'est envoyé), dessiné par l'interface et exportable en SVG. Le mot de passe Wi-Fi
//! se saisit dans un champ masqué, jamais enregistré, et n'est pas affiché dans le résultat.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Matrix, Output, Utility, UtilityError, UtilityInfo};
use qrcode::{Color, EcLevel, QrCode, Version};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(QrGenerator));
}

pub struct QrGenerator;

fn kinds() -> [(&'static str, &'static str); 5] {
    [
    ("text", tr("Texte libre ou adresse web", "Free text or web address")),
    ("wifi", tr("Connexion Wi-Fi (le contenu est le nom du réseau)", "Wi-Fi connection (the content is the network name)")),
    ("email", tr("Adresse e-mail", "E-mail address")),
    ("phone", tr("Numéro de téléphone", "Phone number")),
    ("geo", tr("Position GPS (latitude, longitude)", "GPS position (latitude, longitude)")),
]
}

fn security() -> [(&'static str, &'static str); 3] {
    [("WPA", tr("WPA / WPA2 / WPA3", "WPA / WPA2 / WPA3")), ("WEP", tr("WEP (ancien)", "WEP (old)")), ("nopass", tr("Réseau ouvert (sans mot de passe)", "Open network (no password)"))]
}

fn levels() -> [(&'static str, &'static str); 4] {
    [
    ("L", tr("L : 7 % de dégâts tolérés (code le plus petit)", "L: 7 % damage tolerated (smallest code)")),
    ("M", tr("M : 15 % de dégâts tolérés (recommandé)", "M: 15 % damage tolerated (recommended)")),
    ("Q", tr("Q : 25 % de dégâts tolérés", "Q: 25 % damage tolerated")),
    ("H", tr("H : 30 % de dégâts tolérés (code le plus grand)", "H: 30 % damage tolerated (largest code)")),
]
}

impl Utility for QrGenerator {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "qr_generator",
            tr("Générateur de QR codes", "QR code generator"),
            tr("Crée un QR code pour un texte, une adresse web, une connexion Wi-Fi, un e-mail, un téléphone ou une position GPS. Calculé sur cette machine, exportable en SVG.", "Creates a QR code for a text, a web address, a Wi-Fi connection, an e-mail, a phone number or a GPS position. Computed on this machine, exportable as SVG."),
            tr("Texte", "Text"),
        )
        .order(40)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select("kind", tr("Type de contenu", "Type of content"), &kinds()),
            Field::textarea("content", tr("Contenu (texte, adresse web, nom du réseau Wi-Fi, e-mail, numéro ou « latitude, longitude »)", "Content (text, web address, Wi-Fi network name, e-mail, number or “latitude, longitude”)")),
            Field::select("security", tr("Wi-Fi : sécurité du réseau", "Wi-Fi: network security"), &security()).optional(),
            Field::secret("password", tr("Wi-Fi : mot de passe du réseau", "Wi-Fi: network password")).optional(),
            Field::checkbox("hidden", tr("Wi-Fi : réseau masqué", "Wi-Fi: hidden network")),
            Field::select("level", tr("Correction d'erreurs", "Error correction"), &levels()).default_value(serde_json::json!("M")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let bad = UtilityError::InvalidInput;
        let kind = input.string("kind");
        let content = input.string("content");
        if content.trim().is_empty() {
            return Err(bad(tr("Saisissez le contenu du QR code.", "Enter the content of the QR code.").into()));
        }
        let level = match input.string("level").as_str() {
            "L" => EcLevel::L,
            "Q" => EcLevel::Q,
            "H" => EcLevel::H,
            _ => EcLevel::M,
        };
        let payload = match kind.as_str() {
            "wifi" => wifi_payload(content.trim(), &input.string("security"), &input.string("password"), input.bool("hidden")).map_err(bad)?,
            "email" => email_payload(&content).map_err(bad)?,
            "phone" => phone_payload(&content).map_err(bad)?,
            "geo" => geo_payload(&content).map_err(bad)?,
            "text" => content.trim_end_matches(['\r', '\n']).to_string(),
            other => return Err(bad(tf!("Type de contenu inconnu : {other}", "Unknown content type: {other}"))),
        };
        let code = QrCode::with_error_correction_level(payload.as_bytes(), level).map_err(|e| {
            bad(match e {
                qrcode::types::QrError::DataTooLong => tr("Le contenu est trop long pour un QR code (environ 2 900 octets au maximum, moins avec une forte correction d'erreurs).", "The content is too long for a QR code (about 2,900 bytes at most, less with strong error correction).").to_string(),
                other => tf!("Impossible de fabriquer le QR code : {other}", "Cannot build the QR code: {other}"),
            })
        })?;
        let width = code.width();
        let modules: Vec<Vec<bool>> = code.to_colors().chunks(width).map(|row| row.iter().map(|c| *c == Color::Dark).collect()).collect();
        // Le mot de passe Wi-Fi ne doit apparaître ni dans le tableau ni dans la description de l'image.
        let shown = if kind == "wifi" { masked_wifi(&payload) } else { payload.clone() };
        let version = match code.version() {
            Version::Normal(n) | Version::Micro(n) => n,
        };
        let level_name = match level {
            EcLevel::L => "L (7 %)",
            EcLevel::M => "M (15 %)",
            EcLevel::Q => "Q (25 %)",
            EcLevel::H => "H (30 %)",
        };
        let rows = vec![
            (tr("Contenu encodé", "Encoded content").to_string(), shown.clone()),
            (tr("Taille", "Size").to_string(), tf!("{width} × {width} modules (version {version})", "{width} × {width} modules (version {version})")),
            (tr("Correction d'erreurs", "Error correction").to_string(), level_name.to_string()),
            (tr("Données", "Data").to_string(), tf!("{} octets", "{} bytes", payload.len())),
        ];
        let caption = tf!("Code QR contenant : {shown}", "QR code containing: {shown}");
        Ok(Output::table(rows).with_matrix(Matrix::from_modules(&modules, caption)))
    }
}

/// Protège les caractères spéciaux du format Wi-Fi (`\ ; , : "`).
fn wifi_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if matches!(c, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Format reconnu par les téléphones : `WIFI:T:WPA;S:nom;P:motdepasse;H:true;;`.
fn wifi_payload(ssid: &str, security: &str, password: &str, hidden: bool) -> Result<String, String> {
    let security = if security.is_empty() { "WPA" } else { security };
    if !matches!(security, "WPA" | "WEP" | "nopass") {
        return Err(tf!("Sécurité Wi-Fi inconnue : {security}", "Unknown Wi-Fi security: {security}"));
    }
    if ssid.chars().count() > 32 {
        return Err(tr("Un nom de réseau Wi-Fi fait au plus 32 caractères.", "A Wi-Fi network name is 32 characters at most.").into());
    }
    if security != "nopass" && password.is_empty() {
        return Err(tr("Saisissez le mot de passe du réseau, ou choisissez « Réseau ouvert ».", "Enter the network password, or choose “Open network”.").into());
    }
    let mut payload = format!("WIFI:T:{security};S:{};", wifi_escape(ssid));
    if security != "nopass" {
        payload.push_str(&format!("P:{};", wifi_escape(password)));
    }
    if hidden {
        payload.push_str("H:true;");
    }
    payload.push(';');
    Ok(payload)
}

/// Même texte avec le mot de passe remplacé par des points (pour l'affichage).
fn masked_wifi(payload: &str) -> String {
    let Some(start) = payload.find(";P:") else {
        return payload.to_string();
    };
    let value_start = start + 3;
    let bytes = payload.as_bytes();
    let mut end = value_start;
    while end < bytes.len() {
        match bytes[end] {
            b'\\' => end += 2,
            b';' => break,
            _ => end += 1,
        }
    }
    format!("{}••••••••{}", &payload[..value_start], &payload[end.min(payload.len())..])
}

/// `mailto:adresse`, après un contrôle élémentaire de l'adresse.
fn email_payload(text: &str) -> Result<String, String> {
    let address = text.trim().trim_start_matches("mailto:");
    let valid = address.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') && !address.contains(char::is_whitespace)
    });
    if !valid {
        return Err(tr("Adresse e-mail invalide : écrivez par exemple « nom@exemple.fr ».", "Invalid e-mail address: write for example “name@example.com”.").into());
    }
    Ok(format!("mailto:{address}"))
}

/// `tel:+33612345678` : seuls les chiffres, le « + » initial, les espaces et les séparateurs usuels sont acceptés.
fn phone_payload(text: &str) -> Result<String, String> {
    let digits: String = text.trim().chars().filter(|c| !matches!(c, ' ' | '.' | '-' | '(' | ')')).collect();
    let number = digits.strip_prefix('+').unwrap_or(&digits);
    if number.len() < 3 || !number.chars().all(|c| c.is_ascii_digit()) {
        return Err(tr("Numéro invalide : écrivez par exemple « +33 6 12 34 56 78 ».", "Invalid number: write for example “+44 7700 900123”.").into());
    }
    Ok(format!("tel:{digits}"))
}

/// `geo:latitude,longitude` avec des degrés décimaux (le point ou la virgule sont acceptés comme séparateur décimal).
fn geo_payload(text: &str) -> Result<String, String> {
    let normalized = text.trim().replace(';', ",");
    let numbers: Vec<f64> = if normalized.matches(',').count() == 1 {
        normalized.split(',').filter_map(|p| p.trim().parse().ok()).collect()
    } else {
        // « 48,8566 2,3522 » : la virgule décimale est alors séparée de l'autre nombre par une espace.
        normalized.split_whitespace().filter_map(|p| p.replace(',', ".").parse().ok()).collect()
    };
    match numbers.as_slice() {
        [lat, lon] if (-90.0..=90.0).contains(lat) && (-180.0..=180.0).contains(lon) => Ok(format!("geo:{lat},{lon}")),
        [_, _] => Err(tr("Coordonnées hors limites : la latitude va de -90 à 90 et la longitude de -180 à 180.", "Coordinates out of range: latitude goes from -90 to 90 and longitude from -180 to 180.").into()),
        _ => Err(tr("Écrivez la latitude puis la longitude en degrés décimaux, par exemple « 48.8566, 2.3522 ».", "Write the latitude then the longitude in decimal degrees, for example “48.8566, 2.3522”.").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(kind: &str, content: &str) -> Result<Output, UtilityError> {
        QrGenerator.run(&Input::new().with("kind", kind).with("content", content))
    }

    /// Dessine la matrice en niveaux de gris avec une marge blanche et la relit avec un décodeur indépendant.
    fn decode(matrix: &Matrix) -> String {
        let scale = 6;
        let quiet = 4;
        let side = (matrix.size() + 2 * quiet) * scale;
        let pixel = |x: usize, y: usize| {
            let (mx, my) = ((x / scale) as isize - quiet as isize, (y / scale) as isize - quiet as isize);
            if mx >= 0 && my >= 0 && matrix.is_dark(mx as usize, my as usize) {
                0u8
            } else {
                255u8
            }
        };
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(side, side, pixel);
        let grids = image.detect_grids();
        assert_eq!(grids.len(), 1, "un seul code attendu");
        let (_, content) = grids[0].decode().expect("décodage");
        content
    }

    #[test]
    fn codes_decode_back_to_their_content() {
        for text in ["https://exemple.fr/page?x=1&y=é", "Bonjour", &"données ".repeat(40)] {
            let out = run("text", text).unwrap();
            assert_eq!(decode(out.matrix.as_ref().unwrap()), text);
        }
    }

    #[test]
    fn every_error_level_round_trips_and_bigger_levels_make_bigger_codes() {
        let size = |level: &str| {
            let out = QrGenerator.run(&Input::new().with("kind", "text").with("content", "Multitool : essai de correction d'erreurs").with("level", level)).unwrap();
            let matrix = out.matrix.unwrap();
            assert_eq!(decode(&matrix), "Multitool : essai de correction d'erreurs");
            matrix.size()
        };
        assert!(size("L") <= size("M") && size("M") <= size("Q") && size("Q") <= size("H"));
        assert!(size("L") < size("H"));
    }

    #[test]
    fn wifi_payload_follows_the_phone_format_and_hides_the_password() {
        let input = Input::new().with("kind", "wifi").with("content", "Maison;5G").with("security", "WPA").with("password", "p@ss:\"1\\2").with("hidden", true);
        let out = QrGenerator.run(&input).unwrap();
        let matrix = out.matrix.as_ref().unwrap();
        assert_eq!(decode(matrix), r#"WIFI:T:WPA;S:Maison\;5G;P:p@ss\:\"1\\2;H:true;;"#);
        let shown = &out.table[0].value;
        assert!(shown.contains("••••") && !shown.contains("p@ss") && shown.contains("Maison") && shown.ends_with(";H:true;;"), "{shown}");
        assert!(!matrix.caption.contains("p@ss"));
        let open = QrGenerator.run(&Input::new().with("kind", "wifi").with("content", "Invités").with("security", "nopass")).unwrap();
        assert_eq!(decode(open.matrix.as_ref().unwrap()), "WIFI:T:nopass;S:Invités;;");
        assert!(QrGenerator.run(&Input::new().with("kind", "wifi").with("content", "Maison").with("security", "WPA")).is_err());
        assert!(wifi_payload(&"x".repeat(33), "WPA", "motdepasse", false).is_err());
    }

    #[test]
    fn email_phone_and_geo_payloads_are_validated() {
        assert_eq!(email_payload(" eliot@exemple.fr ").unwrap(), "mailto:eliot@exemple.fr");
        assert!(email_payload("eliot@exemple").is_err() && email_payload("@exemple.fr").is_err() && email_payload("a b@c.fr").is_err());
        assert_eq!(phone_payload("+33 6 12 34 56 78").unwrap(), "tel:+33612345678");
        assert_eq!(phone_payload("01.23.45.67.89").unwrap(), "tel:0123456789");
        assert!(phone_payload("06 abc").is_err() && phone_payload("1").is_err());
        assert_eq!(geo_payload("48.8566, 2.3522").unwrap(), "geo:48.8566,2.3522");
        assert_eq!(geo_payload("48,8566 2,3522").unwrap(), "geo:48.8566,2.3522");
        assert!(geo_payload("91, 2").is_err() && geo_payload("48.85").is_err() && geo_payload("a, b").is_err());
        assert_eq!(decode(run("email", "eliot@exemple.fr").unwrap().matrix.as_ref().unwrap()), "mailto:eliot@exemple.fr");
    }

    #[test]
    fn empty_unknown_and_oversized_contents_are_refused() {
        assert!(run("text", "  \n").is_err());
        assert!(run("autre", "x").is_err());
        let err = run("text", &"a".repeat(4000)).unwrap_err().to_string();
        assert!(err.contains("trop long"), "{err}");
    }

    #[test]
    fn block_drawing_has_one_text_line_per_two_module_rows() {
        let out = run("text", "ok").unwrap();
        let matrix = out.matrix.unwrap();
        let drawing = matrix.to_blocks(2);
        let lines: Vec<&str> = drawing.lines().collect();
        assert_eq!(lines.len(), (matrix.size() + 4).div_ceil(2));
        assert!(lines.iter().all(|l| l.chars().count() == matrix.size() + 4));
        assert!(lines[0].chars().all(|c| c == '█'), "la marge est blanche (caractère plein)");
    }

    #[test]
    fn english_messages_and_choices() {
        use multitool_core::i18n::{with_lang, Lang};
        let error = with_lang(Lang::En, || QrGenerator.run(&Input::new().with("kind", "email").with("content", "nope")).unwrap_err().to_string());
        assert!(error.contains("Invalid e-mail address"), "{error}");
        let fields = with_lang(Lang::En, || QrGenerator.fields());
        let json = serde_json::to_string(&fields).unwrap();
        assert!(json.contains("Free text or web address") && json.contains("Error correction"), "{json}");
        assert!(!json.contains("dégâts"));
    }
}
