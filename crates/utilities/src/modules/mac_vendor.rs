//! « Fabricant d'une adresse MAC » : retrouve le constructeur d'après les 3 premiers octets (base officielle de l'IEEE,
//! embarquée : fonctionne hors connexion) et dit si l'adresse est « aléatoire » (confidentialité des téléphones) ou de groupe.

use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};

/// Enregistre l'utilitaire dans le registre ; appelée par la découverte des modules.
pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(MacVendor));
}

/// Utilitaire « Fabricant d'une adresse MAC » : sans état, toute la saisie vient du formulaire.
pub struct MacVendor;

/// Constructeur d'une adresse MAC (6 octets hexadécimaux, ou au moins les 3 premiers).
pub(crate) fn vendor_of(mac: &str) -> Option<&'static str> {
    // Les séparateurs sont écartés d'office : seuls les chiffres hexadécimaux comptent, 6 au minimum (préfixe OUI).
    let hex: String = mac.chars().filter(char::is_ascii_hexdigit).collect::<String>().to_uppercase();
    if hex.len() < 6 {
        return None;
    }
    oui_data::lookup(&hex).map(|r| r.organization())
}

/// Nature de l'adresse d'après les deux bits de poids faible du premier octet.
pub(crate) fn address_kind(first_octet: u8) -> &'static str {
    match (first_octet & 1 != 0, first_octet & 2 != 0) {
        // Bit 0 du premier octet = groupe (multicast) ; bit 1 = administrée localement (U/L). Le bit « groupe » l'emporte.
        (true, _) => "Groupe (diffusion / multicast), pas une machine",
        (false, true) => "Administrée localement (adresse aléatoire ou virtuelle : téléphone en Wi-Fi privé, machine virtuelle, conteneur…)",
        (false, false) => "Unique, attribuée par le constructeur",
    }
}

/// Normalise en `aa:bb:cc:dd:ee:ff` (ou 3 octets pour un préfixe).
pub(crate) fn normalize(token: &str) -> Option<Vec<u8>> {
    let hex: Vec<char> = token.chars().filter(|c| !matches!(c, ':' | '-' | '.' | ' ')).collect();
    if !(hex.len() == 6 || hex.len() == 12) || !hex.iter().all(char::is_ascii_hexdigit) {
        return None;
    }
    let s: String = hex.into_iter().collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Origine probable d'une adresse administrée localement (préfixes connus des conteneurs et machines virtuelles).
pub(crate) fn origin(bytes: &[u8]) -> &'static str {
    let local = bytes[0] & 2 != 0 && bytes[0] & 1 == 0;
    match (bytes[0], bytes[1], bytes.get(2).copied()) {
        _ if bytes[0] & 1 != 0 => "—",
        (0x02, 0x42, _) => "Conteneur Docker",
        (0x52, 0x54, Some(0x00)) => "Machine virtuelle QEMU / KVM",
        (0x0a, 0x00, Some(0x27)) => "VirtualBox (réseau privé hôte)",
        (0x00, 0x50, Some(0x56)) | (0x00, 0x0c, Some(0x29)) | (0x00, 0x05, Some(0x69)) => "Machine virtuelle VMware",
        (0x00, 0x15, Some(0x5d)) => "Machine virtuelle Hyper-V",
        _ if local => "Probablement le Wi-Fi privé d'un téléphone ou d'un ordinateur, ou une machine virtuelle",
        _ => "Matériel réel",
    }
}

/// Les trois écritures courantes : Linux/Unix, Windows, Cisco.
pub(crate) fn other_formats(bytes: &[u8]) -> String {
    if bytes.len() != 6 {
        return "—".into();
    }
    let up: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{} · {}.{}.{}",
        up.join("-"),
        format!("{}{}", up[0], up[1]).to_lowercase(),
        format!("{}{}", up[2], up[3]).to_lowercase(),
        format!("{}{}", up[4], up[5]).to_lowercase()
    )
}

/// Écrit des octets en `aa:bb:cc:dd:ee:ff` (minuscules, séparés par `:`), forme d'affichage unique des adresses dans le tableau.
fn text(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

impl Utility for MacVendor {
    /// Métadonnées de l'outil dans la liste (identifiant, titre, catégorie « Réseau », ordre 90).
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "mac_vendor",
            "Fabricant d'une adresse MAC",
            "Retrouve le constructeur d'une ou plusieurs adresses MAC (base IEEE intégrée, sans internet) et repère les adresses aléatoires.",
            "Réseau",
        ).order(90)
    }

    /// Un seul champ : zone de texte multiligne contenant les adresses à examiner.
    fn fields(&self) -> Vec<Field> {
        vec![Field::textarea("macs", "Adresses MAC (une par ligne ou séparées par des espaces)")
            .placeholder("50:a6:d8:12:34:56\n00-1A-2B-3C-4D-5E\n001a.2b3c.4d5e")]
    }

    /// Analyse chaque adresse saisie (une par ligne, ou plusieurs séparées par espace, virgule, point-virgule ou tabulation) et remplit le tableau.
    /// Erreur si la saisie est vide ou dépasse 500 adresses ; une adresse invalide produit une ligne signalée, sans faire échouer l'ensemble.
    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let raw = input.string("macs");
        let mut tokens: Vec<String> = Vec::new();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // Une ligne peut être une adresse (avec ou sans séparateurs) ou plusieurs adresses séparées par espace, virgule, point-virgule.
            if normalize(line).is_some() {
                tokens.push(line.to_string());
            } else {
                tokens.extend(line.split([' ', ',', ';', '\t']).filter(|t| !t.is_empty()).map(String::from));
            }
        }
        if tokens.is_empty() {
            return Err(UtilityError::InvalidInput("Saisissez au moins une adresse MAC, par exemple 50:a6:d8:12:34:56.".into()));
        }
        if tokens.len() > 500 {
            return Err(UtilityError::InvalidInput("500 adresses au plus à la fois.".into()));
        }
        let mut grid = Grid::new(&["Adresse", "Fabricant", "Nature", "Origine probable", "Autres écritures"]);
        let (mut found, mut random) = (0, 0);
        for token in &tokens {
            match normalize(token) {
                None => grid.push(vec![token.clone(), "—".into(), "Adresse MAC invalide (6 octets hexadécimaux attendus)".into(), "—".into(), "—".into()]),
                Some(bytes) => {
                    let vendor = vendor_of(&text(&bytes));
                    let local = bytes[0] & 2 != 0 && bytes[0] & 1 == 0;
                    if vendor.is_some() {
                        found += 1;
                    }
                    if local {
                        random += 1;
                    }
                    grid.push(vec![
                        text(&bytes),
                        vendor.map(String::from).unwrap_or_else(|| if local { "— (adresse locale : pas de fabricant)".into() } else { "Inconnu dans la base".into() }),
                        address_kind(bytes[0]).into(),
                        origin(&bytes).into(),
                        other_formats(&bytes),
                    ]);
                }
            }
        }
        let mut out = Output::table(vec![
            ("Adresses examinées", tokens.len().to_string()),
            ("Fabricant trouvé", found.to_string()),
            ("Adresses aléatoires ou virtuelles", random.to_string()),
        ])
        .with_grid(grid);
        if random > 0 {
            out = out.with_text("Une adresse « administrée localement » ne désigne aucun constructeur : les téléphones récents en changent par réseau Wi-Fi, et les machines virtuelles ou conteneurs en fabriquent une.");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Output {
        MacVendor.run(&Input::new().with("macs", text)).unwrap()
    }

    #[test]
    fn known_prefixes_are_found_in_any_notation() {
        for mac in ["50:a6:d8:12:34:56", "50-A6-D8-12-34-56", "50a6.d812.3456", "50A6D8123456"] {
            let g = run(mac).grid.unwrap();
            assert_eq!(g.rows[0][1], "Apple, Inc.", "{mac}");
            assert_eq!(g.rows[0][0], "50:a6:d8:12:34:56");
        }
        assert_eq!(vendor_of("00:00:00:00:00:00"), Some("XEROX CORPORATION"));
    }

    #[test]
    fn random_group_and_invalid_addresses() {
        let g = run("12:34:56:00:00:01\n01:00:5e:00:00:fb\nzz:zz\n00:00:00:00:00:00").grid.unwrap();
        assert!(g.rows[0][2].contains("localement"));
        assert!(g.rows[0][1].contains("locale"));
        assert!(g.rows[1][2].contains("Groupe"));
        assert!(g.rows[2][2].contains("invalide"));
        assert_eq!(g.rows[3][1], "XEROX CORPORATION");
        assert!(!run("12:34:56:00:00:01").text.is_empty());
    }

    #[test]
    fn several_per_line_and_errors() {
        assert_eq!(run("50:a6:d8:00:00:01, 00:00:00:00:00:00").grid.unwrap().rows.len(), 2);
        assert!(MacVendor.run(&Input::new().with("macs", "  \n ")).is_err());
        let too_many = (0..501).map(|_| "00:00:00:00:00:00").collect::<Vec<_>>().join("\n");
        assert!(MacVendor.run(&Input::new().with("macs", too_many)).is_err());
    }

    #[test]
    fn origins_and_formats_are_given() {
        assert_eq!(origin(&[0x02, 0x42, 0xac, 1, 2, 3]), "Conteneur Docker");
        assert_eq!(origin(&[0x52, 0x54, 0x00, 1, 2, 3]), "Machine virtuelle QEMU / KVM");
        assert_eq!(origin(&[0x3a, 0x11, 0x22, 1, 2, 3]).chars().next(), Some('P'));
        assert_eq!(origin(&[0x50, 0xa6, 0xd8, 1, 2, 3]), "Matériel réel");
        assert_eq!(origin(&[0xff; 6]), "—");
        assert_eq!(other_formats(&[0x50, 0xa6, 0xd8, 0x12, 0x34, 0x56]), "50-A6-D8-12-34-56 · 50a6.d812.3456");
    }
}
