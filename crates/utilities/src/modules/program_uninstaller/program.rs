//! Programmes installés : lecture de la liste du registre et rapprochement de noms.

use serde::{Deserialize, Serialize};

use super::system::{RegistryApi, UNINSTALL_ROOTS};

/// Un programme tel que le décrit sa clé « Uninstall » du registre Windows. Sérialisable : il sert de contexte
/// (JSON) entre la liste des restes et les actions suivantes. `Default` représente un programme « fantôme ».
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Program {
    /// Clé de la liste des programmes (`HKLM\…\Uninstall\Nom`) ; vide pour un programme déjà désinstallé.
    pub key: String,
    /// Nom affiché (`DisplayName`).
    pub name: String,
    /// Éditeur (`Publisher`), éventuellement vide.
    pub publisher: String,
    /// Version affichée (`DisplayVersion`), éventuellement vide.
    pub version: String,
    /// Dossier d'installation (`InstallLocation`), sans guillemets ; vide si non renseigné.
    pub install_location: String,
    /// Commande de désinstallation interactive (`UninstallString`).
    pub uninstall_command: String,
    /// Taille estimée en Ko (`EstimatedSize`) ; 0 si absente ou illisible.
    pub size_kb: u64,
    /// Icône affichée (`DisplayIcon`), souvent le programme principal : sert à retrouver son dossier.
    #[serde(default)]
    pub display_icon: String,
    /// Date d'installation brute (`InstallDate`, `AAAAMMJJ`), éventuellement vide.
    #[serde(default)]
    pub install_date: String,
}

/// Programmes que l'utilisateur peut désinstaller (composants système et mises à jour exclus),
/// triés par nom.
pub fn installed(registry: &dyn RegistryApi) -> Vec<Program> {
    let mut programs: Vec<Program> = Vec::new();
    for root in UNINSTALL_ROOTS {
        for name in registry.subkeys(root) {
            let key = format!("{root}\\{name}");
            let values = registry.values(&key);
            // Lecture insensible à la casse : les noms de valeurs du registre ne sont pas normalisés par les éditeurs.
            let get = |field: &str| {
                values
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(field))
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default()
            };
            let display = get("DisplayName");
            // Désinstallation normale (avec sa fenêtre), pas la version silencieuse.
            let command = get("UninstallString");
            if display.is_empty() || command.is_empty() {
                continue;
            }
            // Composants système, correctifs et mises à jour : pas des programmes à désinstaller.
            if get("SystemComponent") == "1"
                || !get("ParentKeyName").is_empty()
                || matches!(get("ReleaseType").as_str(), "Update" | "Hotfix" | "Security Update")
                || is_kb(&display)
            {
                continue;
            }
            // Un même programme est souvent déclaré dans plusieurs ruches (64 bits, 32 bits, utilisateur) : on garde la première.
            let duplicate = programs
                .iter()
                .any(|p| p.name == display && p.version == get("DisplayVersion"));
            if duplicate {
                continue;
            }
            programs.push(Program {
                key,
                name: display,
                publisher: get("Publisher"),
                version: get("DisplayVersion"),
                install_location: get("InstallLocation").trim_matches('"').to_string(),
                uninstall_command: command,
                size_kb: get("EstimatedSize").parse().unwrap_or(0),
                display_icon: get("DisplayIcon"),
                install_date: get("InstallDate"),
            });
        }
    }
    programs.sort_by_key(|p| p.name.to_lowercase());
    programs
}

/// Reconnaît un correctif Windows par son nom : « … (KB5012345) » ou « KB5012345 … ».
fn is_kb(name: &str) -> bool {
    let upper = name.to_uppercase();
    upper.contains("(KB") || upper.starts_with("KB") && upper[2..].chars().take(4).all(|c| c.is_ascii_digit())
}

/// Minuscules, sans accents courants, uniquement lettres et chiffres : « Mozilla Firefox » → `mozillafirefox`.
pub fn normalize(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'à' | 'â' | 'ä' | 'á' | 'ã' => 'a',
            'ç' => 'c',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' | 'í' => 'i',
            'ô' | 'ö' | 'ó' | 'õ' => 'o',
            'ù' | 'û' | 'ü' | 'ú' => 'u',
            'ÿ' => 'y',
            'ñ' => 'n',
            other => other,
        })
        .filter(|c| c.is_alphanumeric())
        .collect()
}

/// Nom « de base » d'un programme, sans version ni architecture :
/// `7-Zip 23.01 (x64)` → `7-Zip`, `Python 3.11.4 (64-bit)` → `Python`.
pub fn core_name(name: &str) -> String {
    let mut without_brackets = String::new();
    let mut depth = 0;
    for c in name.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = (depth - 1).max(0),
            _ if depth == 0 => without_brackets.push(c),
            _ => {}
        }
    }
    let kept: Vec<&str> = without_brackets
        .split_whitespace()
        .filter(|token| !is_version_or_arch(token))
        .collect();
    let joined = kept.join(" ");
    if joined.is_empty() {
        name.trim().to_string()
    } else {
        joined
    }
}

/// Vrai pour un mot qui n'appartient pas au nom d'un programme : architecture (`x64`, `32-bit`), mot « version »,
/// tiret isolé, ou numéro de version (`23.01`, `v1_2`).
fn is_version_or_arch(token: &str) -> bool {
    let lower = token.to_lowercase();
    if matches!(
        lower.as_str(),
        "x64" | "x86" | "64-bit" | "32-bit" | "64bit" | "32bit" | "version" | "-" | "–"
    ) {
        return true;
    }
    let digits = lower.trim_start_matches('v');
    !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '_')
        && digits.chars().any(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::program_uninstaller::system::fake::FakeRegistry;

    #[test]
    fn names_lose_versions_and_architectures() {
        assert_eq!(core_name("7-Zip 23.01 (x64)"), "7-Zip");
        assert_eq!(core_name("Python 3.11.4 (64-bit)"), "Python");
        assert_eq!(core_name("Mozilla Firefox (x64 fr)"), "Mozilla Firefox");
        assert_eq!(core_name("Visual Studio Community 2022"), "Visual Studio Community");
        assert_eq!(core_name("Notepad++"), "Notepad++");
        assert_eq!(core_name("2048"), "2048");
        assert_eq!(normalize("Café  Déjà-vu!"), "cafedejavu");
    }

    #[test]
    fn only_real_programs_are_listed() {
        let registry = FakeRegistry::in_memory();
        let root = UNINSTALL_ROOTS[0];
        registry.add(&format!("{root}\\Foo"), &[("DisplayName", "Foo 1.0"), ("UninstallString", "foo-uninst.exe"), ("Publisher", "Acme"), ("EstimatedSize", "2048")]);
        registry.add(&format!("{root}\\Sys"), &[("DisplayName", "Composant"), ("UninstallString", "x"), ("SystemComponent", "1")]);
        registry.add(&format!("{root}\\Upd"), &[("DisplayName", "Mise à jour"), ("UninstallString", "x"), ("ParentKeyName", "Foo")]);
        registry.add(&format!("{root}\\Kb"), &[("DisplayName", "Correctif (KB5012345)"), ("UninstallString", "x")]);
        registry.add(&format!("{root}\\NoCmd"), &[("DisplayName", "Sans désinstalleur")]);
        registry.add(&format!("{root}\\NoName"), &[("UninstallString", "x")]);
        registry.add(&format!("{}\\Foo2", UNINSTALL_ROOTS[1]), &[("DisplayName", "Foo 1.0"), ("UninstallString", "foo-uninst.exe")]);
        registry.add(&format!("{}\\Bar", UNINSTALL_ROOTS[2]), &[("DisplayName", "bar"), ("UninstallString", "bar.exe")]);
        let programs = installed(&registry);
        let names: Vec<&str> = programs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["bar", "Foo 1.0"]);
        let foo = programs.iter().find(|p| p.name == "Foo 1.0").unwrap();
        assert_eq!((foo.publisher.as_str(), foo.size_kb), ("Acme", 2048));
    }
}
