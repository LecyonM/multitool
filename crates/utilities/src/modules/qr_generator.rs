//! « Générateur de QR codes » : texte ou adresse web, connexion Wi-Fi, adresse e-mail, numéro de téléphone ou position GPS.
//! Le code est calculé sur la machine (rien n'est envoyé), dessiné par l'interface et exportable en SVG. Le mot de passe Wi-Fi
//! se saisit dans un champ masqué, jamais enregistré, et n'est pas affiché dans le résultat.

use multitool_core::{Field, Input, Matrix, Output, Utility, UtilityError, UtilityInfo};
use qrcode::{Color, EcLevel, QrCode, Version};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(QrGenerator));
}

pub struct QrGenerator;

const KINDS: [(&str, &str); 5] = [
    ("text", "Texte libre ou adresse web"),
    ("wifi", "Connexion Wi-Fi (le contenu est le nom du réseau)"),
    ("email", "Adresse e-mail"),
    ("phone", "Numéro de téléphone"),
    ("geo", "Position GPS (latitude, longitude)"),
];

const SECURITY: [(&str, &str); 3] = [("WPA", "WPA / WPA2 / WPA3"), ("WEP", "WEP (ancien)"), ("nopass", "Réseau ouvert (sans mot de passe)")];

const LEVELS: [(&str, &str); 4] = [
    ("L", "L : 7 % de dégâts tolérés (code le plus petit)"),
    ("M", "M : 15 % de dégâts tolérés (recommandé)"),
    ("Q", "Q : 25 % de dégâts tolérés"),
    ("H", "H : 30 % de dégâts tolérés (code le plus grand)"),
];

impl Utility for QrGenerator {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "qr_generator",
            "Générateur de QR codes",
            "Crée un QR code pour un texte, une adresse web, une connexion Wi-Fi, un e-mail, un téléphone ou une position GPS. Calculé sur cette machine, exportable en SVG.",
            "Texte",
        )
        .order(40)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select("kind", "Type de contenu", &KINDS),
            Field::textarea("content", "Contenu (texte, adresse web, nom du réseau Wi-Fi, e-mail, numéro ou « latitude, longitude »)"),
            Field::select("security", "Wi-Fi : sécurité du réseau", &SECURITY).optional(),
            Field::secret("password", "Wi-Fi : mot de passe du réseau").optional(),
            Field::checkbox("hidden", "Wi-Fi : réseau masqué"),
            Field::select("level", "Correction d'erreurs", &LEVELS).default_value(serde_json::json!("M")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let bad = UtilityError::InvalidInput;
        let kind = input.string("kind");
        let content = input.string("content");
        if content.trim().is_empty() {
            return Err(bad("Saisissez le contenu du QR code.".into()));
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
            other => return Err(bad(format!("Type de contenu inconnu : {other}"))),
        };
        let code = QrCode::with_error_correction_level(payload.as_bytes(), level).map_err(|e| {
            bad(match e {
                qrcode::types::QrError::DataTooLong => "Le contenu est trop long pour un QR code (environ 2 900 octets au maximum, moins avec une forte correction d'erreurs).".to_string(),
                other => format!("Impossible de fabriquer le QR code : {other}"),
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
            ("Contenu encodé".to_string(), shown.clone()),
            ("Taille".to_string(), format!("{width} × {width} modules (version {version})")),
            ("Correction d'erreurs".to_string(), level_name.to_string()),
            ("Données".to_string(), format!("{} octets", payload.len())),
        ];
        let caption = format!("Code QR contenant : {shown}");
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
        return Err(format!("Sécurité Wi-Fi inconnue : {security}"));
    }
    if ssid.chars().count() > 32 {
        return Err("Un nom de réseau Wi-Fi fait au plus 32 caractères.".into());
    }
    if security != "nopass" && password.is_empty() {
        return Err("Saisissez le mot de passe du réseau, ou choisissez « Réseau ouvert ».".into());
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
        return Err("Adresse e-mail invalide : écrivez par exemple « nom@exemple.fr ».".into());
    }
    Ok(format!("mailto:{address}"))
}

/// `tel:+33612345678` : seuls les chiffres, le « + » initial, les espaces et les séparateurs usuels sont acceptés.
fn phone_payload(text: &str) -> Result<String, String> {
    let digits: String = text.trim().chars().filter(|c| !matches!(c, ' ' | '.' | '-' | '(' | ')')).collect();
    let number = digits.strip_prefix('+').unwrap_or(&digits);
    if number.len() < 3 || !number.chars().all(|c| c.is_ascii_digit()) {
        return Err("Numéro invalide : écrivez par exemple « +33 6 12 34 56 78 ».".into());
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
        [_, _] => Err("Coordonnées hors limites : la latitude va de -90 à 90 et la longitude de -180 à 180.".into()),
        _ => Err("Écrivez la latitude puis la longitude en degrés décimaux, par exemple « 48.8566, 2.3522 ».".into()),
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
}
