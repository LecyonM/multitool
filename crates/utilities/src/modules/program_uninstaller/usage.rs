//! « Programmes rarement utilisés » : estimation de la dernière utilisation d'un programme.
//!
//! Windows ne garde pas de « date de dernière utilisation » par programme. La meilleure source lisible sans droits
//! particuliers est **UserAssist** (`HKCU\…\Explorer\UserAssist`) : l'Explorateur y note, pour chaque programme ou
//! raccourci qu'il lance (double-clic, menu Démarrer, barre des tâches), le nombre de lancements et la date du dernier.
//! Les noms y sont codés en ROT13 et commencent parfois par l'identifiant d'un dossier connu (`{6D809377-…}` = Program
//! Files). Ce fichier ne contient que de la logique **sans système** (décodage, rapprochement, verdict) : la lecture du
//! registre est dans `system/windows.rs`, ce qui permet de tout essayer sur des données factices.
//!
//! Limites assumées (dites à l'utilisateur) : un programme lancé par un autre programme, par une tâche planifiée ou en
//! ligne de commande n'est pas vu ; « jamais vu » ne veut donc pas dire « jamais utilisé ».

// La lecture d'UserAssist n'existe que sous Windows : ailleurs, ces fonctions ne servent qu'aux tests.
#![cfg_attr(not(windows), allow(dead_code))]

use super::program::{core_name, normalize, Program};
use crate::modules::encoding_toolbox::{civil_from_days, days_from_civil};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Un lancement relevé : chemin complet (ou nom de raccourci `.lnk`) en minuscules, date du dernier lancement
/// (secondes depuis 1970) et nombre de lancements.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Launch {
    pub path: String,
    pub at: i64,
    pub count: u32,
}

/// Identifiants des dossiers connus que Windows met en tête des chemins d'UserAssist → variable d'environnement qui
/// donne le dossier sur la machine, éventuellement suivie d'un sous-dossier (`SystemRoot\System32`).
pub const KNOWN_FOLDERS: [(&str, &str); 12] = [
    ("{6D809377-6AF0-444B-8957-A3773F02200E}", "ProgramW6432"),
    ("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", "ProgramFiles(x86)"),
    ("{905E63B6-C1BF-494E-B29C-65B732D3D21A}", "ProgramFiles"),
    ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "SystemRoot\\System32"),
    ("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", "SystemRoot\\SysWOW64"),
    ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", "SystemRoot"),
    ("{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}", "LOCALAPPDATA"),
    ("{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}", "APPDATA"),
    ("{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}", "ProgramData"),
    ("{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "USERPROFILE"),
    ("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", "USERPROFILE\\Desktop"),
    ("{374DE290-123F-4565-9164-39C4925E467B}", "USERPROFILE\\Downloads"),
];

/// ROT13 : décale chaque lettre de 13 rangs, le reste ne change pas (les noms d'UserAssist sont codés ainsi).
pub fn rot13(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            other => other,
        })
        .collect()
}

/// Remplace l'identifiant de dossier connu en tête d'un chemin (`{GUID}\Dossier\x.exe`) par le vrai dossier.
/// `resolve` donne le dossier d'une entrée de [`KNOWN_FOLDERS`] (« ProgramFiles », « SystemRoot\System32 »…) ;
/// un identifiant inconnu est laissé tel quel (le chemin ne correspondra alors à aucun programme).
pub fn expand_known_folder(path: &str, resolve: &dyn Fn(&str) -> Option<String>) -> String {
    for (guid, folder) in KNOWN_FOLDERS {
        let Some(rest) = strip_prefix_ignore_case(path, guid) else {
            continue;
        };
        if let Some(base) = resolve(folder) {
            return format!("{}{}", base.trim_end_matches('\\'), rest);
        }
    }
    path.to_string()
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

/// Instant Windows (`FILETIME` : intervalles de 100 ns depuis 1601) → secondes depuis 1970. `None` pour 0 (jamais) ou
/// une date avant 1970 ou plus de 100 ans dans le futur (donnée corrompue).
pub fn filetime_to_unix(filetime: u64) -> Option<i64> {
    if filetime == 0 {
        return None;
    }
    let secs = i64::try_from(filetime / 10_000_000).ok()? - 11_644_473_600;
    (secs > 0 && secs < 4_102_444_800).then_some(secs) // 1970 < … < 2100
}

/// Lit une valeur d'UserAssist : `encoded_name` (ROT13) et ses 72 octets de données (Windows 7 et suivants :
/// octets 4..8 = nombre de lancements, octets 60..68 = date du dernier). `None` pour les valeurs de service
/// (`UEME_CTLSESSION`…), les données trop courtes ou une date nulle.
pub fn launch_from_userassist(encoded_name: &str, data: &[u8], resolve: &dyn Fn(&str) -> Option<String>) -> Option<Launch> {
    let decoded = rot13(encoded_name);
    if decoded.starts_with("UEME_") || data.len() < 68 {
        return None;
    }
    let count = u32::from_le_bytes(data[4..8].try_into().ok()?);
    let at = filetime_to_unix(u64::from_le_bytes(data[60..68].try_into().ok()?))?;
    let path = expand_known_folder(&decoded, resolve).to_lowercase();
    Some(Launch { path, at, count })
}

/// Dossier d'un programme, en minuscules et sans `\` final : `InstallLocation`, sinon le dossier de l'icône affichée
/// (`DisplayIcon`), sinon celui du désinstalleur. `None` quand il est trop général pour désigner le programme (la racine
/// d'un disque, `Program Files`, `Windows`, `Installer`…).
pub fn program_dir(program: &Program) -> Option<String> {
    let candidates = [
        program.install_location.clone(),
        parent_of(&executable_of(&program.display_icon)),
        parent_of(&executable_of(&program.uninstall_command)),
    ];
    candidates.into_iter().map(|c| clean_dir(&c)).find(|c| !c.is_empty() && !too_general(c))
}

fn clean_dir(dir: &str) -> String {
    dir.trim().trim_matches('"').trim_end_matches('\\').trim_end_matches('/').to_lowercase()
}

/// Premier chemin d'une commande : entre guillemets (`"C:\x y\a.exe",0` ou `"…" /S`), sinon jusqu'à `.exe`.
fn executable_of(command: &str) -> String {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        return rest.split('"').next().unwrap_or("").to_string();
    }
    let lower = command.to_lowercase();
    match lower.find(".exe") {
        Some(end) => command[..end + 4].to_string(),
        None => command.split(',').next().unwrap_or("").to_string(),
    }
}

fn parent_of(file: &str) -> String {
    let file = file.trim();
    match file.rfind(['\\', '/']) {
        Some(at) if at > 2 => file[..at].to_string(),
        _ => String::new(),
    }
}

/// Dossiers trop larges : tout programme y serait « utilisé » dès que l'un d'eux l'est.
fn too_general(dir: &str) -> bool {
    let depth = dir.split(['\\', '/']).filter(|part| !part.is_empty()).count();
    if depth <= 1 {
        return true; // `c:` ou `c:\`
    }
    let normalized = dir.replace('/', "\\");
    if ["\\windows\\installer", "\\windows\\system32", "\\windows\\syswow64"].iter().any(|part| normalized.contains(part)) {
        return true;
    }
    let last = dir.rsplit(['\\', '/']).next().unwrap_or("");
    let generic = [
        "program files", "program files (x86)", "windows", "system32", "syswow64", "installer", "programdata", "appdata", "local",
        "roaming", "temp", "programs", "users",
    ];
    depth == 2 && generic.contains(&last)
}

/// Dernier lancement connu du programme : le plus récent des lancements dont le chemin est **dans son dossier**, ou
/// d'un raccourci (`….lnk`) dont le nom ressemble au sien. Renvoie (date, nombre total de lancements relevés).
pub fn last_used(program: &Program, launches: &[Launch]) -> Option<(i64, u32)> {
    let dir = program_dir(program);
    let prefix = dir.as_ref().map(|d| format!("{d}\\"));
    let wanted = normalize(&core_name(&program.name));
    let mut best: Option<(i64, u32)> = None;
    for launch in launches {
        let inside = prefix.as_ref().is_some_and(|p| launch.path.starts_with(p.as_str()));
        let shortcut = wanted.chars().count() >= 4 && shortcut_matches(&launch.path, &wanted);
        if !(inside || shortcut) {
            continue;
        }
        best = Some(match best {
            Some((at, count)) => (at.max(launch.at), count.saturating_add(launch.count)),
            None => (launch.at, launch.count),
        });
    }
    best
}

/// Vrai si `path` est un raccourci dont le nom (sans `.lnk`) contient le nom du programme ou en fait partie
/// (« 7-Zip File Manager.lnk » pour « 7-Zip 23.01 », « Firefox.lnk » pour « Mozilla Firefox »).
fn shortcut_matches(path: &str, wanted: &str) -> bool {
    let Some(stem) = path.strip_suffix(".lnk") else {
        return false;
    };
    let name = normalize(stem.rsplit(['\\', '/']).next().unwrap_or(""));
    name.chars().count() >= 4 && (name.contains(wanted) || wanted.contains(&name))
}

/// `20240315` (valeur `InstallDate` du registre) → secondes depuis 1970 (minuit UTC). `None` si ce n'est pas une date.
pub fn parse_install_date(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.len() != 8 || !text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (year, month, day): (i64, u32, u32) = (text[..4].parse().ok()?, text[4..6].parse().ok()?, text[6..].parse().ok()?);
    if !(1990..=2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

/// `15/03/2024`.
pub fn date_text(secs: i64) -> String {
    let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
    tf!("{day:02}/{month:02}/{year:04}", "{year:04}-{month:02}-{day:02}")
}

/// Ce que l'on peut dire d'un programme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Lancé il y a moins que le seuil.
    Recent,
    /// Dernier lancement connu plus ancien que le seuil.
    Rare,
    /// Aucun lancement relevé, mais installé depuis plus longtemps que le seuil : probablement peu utilisé.
    NeverSeen,
    /// Aucun lancement relevé et installé récemment ou à une date inconnue : on ne conclut pas.
    Unknown,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Recent => tr("Utilisé récemment", "Recently used"),
            Verdict::Rare => tr("Rarement utilisé", "Rarely used"),
            Verdict::NeverSeen => tr("Aucun lancement relevé", "No launch recorded"),
            Verdict::Unknown => tr("Inconnu", "Unknown"),
        }
    }

    /// Les deux verdicts qui méritent l'attention de l'utilisateur.
    pub fn is_rarely_used(self) -> bool {
        matches!(self, Verdict::Rare | Verdict::NeverSeen)
    }
}

/// Verdict d'un programme : `last` = dernier lancement relevé, `installed` = date d'installation, `now`, `days` = seuil.
pub fn verdict(last: Option<i64>, installed: Option<i64>, now: i64, days: i64) -> Verdict {
    let limit = days * 86_400;
    match (last, installed) {
        (Some(at), _) if now - at <= limit => Verdict::Recent,
        (Some(_), _) => Verdict::Rare,
        (None, Some(since)) if now - since > limit => Verdict::NeverSeen,
        (None, _) => Verdict::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folders(name: &str) -> Option<String> {
        Some(match name {
            "ProgramW6432" | "ProgramFiles" => r"C:\Program Files".to_string(),
            "ProgramFiles(x86)" => r"C:\Program Files (x86)".to_string(),
            "SystemRoot\\System32" => r"C:\Windows\System32".to_string(),
            "LOCALAPPDATA" => r"C:\Users\Eliot\AppData\Local".to_string(),
            _ => return None,
        })
    }

    fn program(name: &str, location: &str, icon: &str, uninstall: &str) -> Program {
        Program {
            name: name.into(),
            install_location: location.into(),
            display_icon: icon.into(),
            uninstall_command: uninstall.into(),
            ..Program::default()
        }
    }

    fn data(count: u32, filetime: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; 72];
        bytes[4..8].copy_from_slice(&count.to_le_bytes());
        bytes[60..68].copy_from_slice(&filetime.to_le_bytes());
        bytes
    }

    /// 2024-03-15 12:00:00 UTC en FILETIME.
    const FT_2024_03_15: u64 = (1_710_504_000 + 11_644_473_600) * 10_000_000;

    #[test]
    fn rot13_is_its_own_inverse_and_leaves_the_rest_alone() {
        assert_eq!(rot13("P:\\Cebtenz Svyrf\\7-Mvc\\7mS.rkr"), "C:\\Program Files\\7-Zip\\7zF.exe");
        assert_eq!(rot13(&rot13("Hello, Wörld {6D80}")), "Hello, Wörld {6D80}");
    }

    #[test]
    fn known_folder_guids_are_replaced_when_the_folder_is_known() {
        assert_eq!(
            expand_known_folder(r"{6D809377-6AF0-444B-8957-A3773F02200E}\7-Zip\7zFM.exe", &folders),
            r"C:\Program Files\7-Zip\7zFM.exe"
        );
        assert_eq!(
            expand_known_folder(r"{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}\Foo\foo.exe", &folders),
            r"C:\Program Files (x86)\Foo\foo.exe",
            "casse indifférente"
        );
        assert_eq!(expand_known_folder(r"D:\Jeux\jeu.exe", &folders), r"D:\Jeux\jeu.exe");
        assert_eq!(expand_known_folder(r"{AAAAAAAA-0000-0000-0000-000000000000}\x.exe", &folders), r"{AAAAAAAA-0000-0000-0000-000000000000}\x.exe");
        assert_eq!(expand_known_folder(r"{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}\x.exe", &folders), r"{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}\x.exe", "dossier non résolu : inchangé");
    }

    #[test]
    fn filetimes_become_unix_seconds_and_junk_is_refused() {
        assert_eq!(filetime_to_unix(FT_2024_03_15), Some(1_710_504_000));
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(1_000), None, "1601");
        assert_eq!(filetime_to_unix(u64::MAX), None);
    }

    #[test]
    fn a_userassist_value_gives_a_launch() {
        let name = rot13(r"{6D809377-6AF0-444B-8957-A3773F02200E}\7-Zip\7zFM.exe");
        let launch = launch_from_userassist(&name, &data(12, FT_2024_03_15), &folders).unwrap();
        assert_eq!(launch, Launch { path: r"c:\program files\7-zip\7zfm.exe".into(), at: 1_710_504_000, count: 12 });
        assert!(launch_from_userassist(&rot13("UEME_CTLSESSION"), &data(1, FT_2024_03_15), &folders).is_none());
        assert!(launch_from_userassist(&name, &[0u8; 16], &folders).is_none(), "données trop courtes");
        assert!(launch_from_userassist(&name, &data(3, 0), &folders).is_none(), "jamais lancé");
    }

    #[test]
    fn the_program_folder_comes_from_the_best_source_and_never_from_a_root() {
        assert_eq!(program_dir(&program("A", r"C:\Program Files\A\", "", "")).as_deref(), Some(r"c:\program files\a"));
        assert_eq!(program_dir(&program("A", "", r#""C:\Program Files\7-Zip\7zFM.exe",0"#, "")).as_deref(), Some(r"c:\program files\7-zip"));
        assert_eq!(program_dir(&program("A", "", "", r#""C:\Program Files (x86)\Foo Bar\unins000.exe" /SILENT"#)).as_deref(), Some(r"c:\program files (x86)\foo bar"));
        assert_eq!(program_dir(&program("A", "", "", r"C:\Foo\uninst.exe /S")).as_deref(), Some(r"c:\foo"));
        // Dossiers trop généraux : pas de dossier (sinon tous les programmes se confondraient).
        assert_eq!(program_dir(&program("A", r"C:\Program Files", "", "")), None);
        assert_eq!(program_dir(&program("A", r"C:\", "", "")), None);
        assert_eq!(program_dir(&program("A", "", "", r"MsiExec.exe /X{ABC}")), None);
        assert_eq!(program_dir(&program("A", "", r"C:\Windows\Installer\{ABC}\icon.ico", "")), None, "dossier Installer ignoré");
        // Une source trop générale laisse la place à la suivante.
        assert_eq!(program_dir(&program("A", r"C:\Program Files", r"C:\Program Files\Bar\bar.exe,0", "")).as_deref(), Some(r"c:\program files\bar"));
    }

    #[test]
    fn the_latest_launch_inside_the_folder_or_from_a_shortcut_wins() {
        let launches = vec![
            Launch { path: r"c:\program files\7-zip\7zfm.exe".into(), at: 1_000, count: 2 },
            Launch { path: r"c:\program files\7-zip\7z.exe".into(), at: 5_000, count: 1 },
            Launch { path: r"c:\program files\7-zip2\autre.exe".into(), at: 9_999, count: 9 },
            Launch { path: r"c:\programdata\microsoft\windows\start menu\programs\7-zip\7-zip file manager.lnk".into(), at: 7_000, count: 4 },
            Launch { path: r"c:\users\eliot\desktop\firefox.lnk".into(), at: 8_000, count: 3 },
        ];
        let zip = program("7-Zip 23.01 (x64)", r"C:\Program Files\7-Zip", "", "");
        assert_eq!(last_used(&zip, &launches), Some((7_000, 7)), "le dossier voisin « 7-zip2 » n'est pas le sien ; le raccourci compte");
        let firefox = program("Mozilla Firefox (x64 fr)", r"C:\Program Files\Mozilla Firefox", "", "");
        assert_eq!(last_used(&firefox, &launches), Some((8_000, 3)), "raccourci « Firefox » ⊂ « Mozilla Firefox »");
        let none = program("Inconnu", r"C:\Program Files\Inconnu", "", "");
        assert_eq!(last_used(&none, &launches), None);
        // Un nom trop court n'est jamais rapproché d'un raccourci.
        let short = program("Go", "", "", "");
        assert_eq!(last_used(&short, &[Launch { path: r"c:\x\go.lnk".into(), at: 1, count: 1 }]), None);
    }

    #[test]
    fn install_dates_are_read_and_written_in_french_order() {
        assert_eq!(parse_install_date("20240315"), Some(1_710_460_800));
        assert_eq!(date_text(1_710_460_800), "15/03/2024");
        assert_eq!(parse_install_date("2024-03-15"), None);
        assert_eq!(parse_install_date("20241345"), None);
        assert_eq!(parse_install_date(""), None);
    }

    #[test]
    fn verdicts_follow_the_threshold() {
        let (now, day) = (10_000_000_i64, 86_400_i64);
        assert_eq!(verdict(Some(now - 10 * day), None, now, 180), Verdict::Recent);
        assert_eq!(verdict(Some(now - 200 * day), None, now, 180), Verdict::Rare);
        assert_eq!(verdict(None, Some(now - 400 * day), now, 180), Verdict::NeverSeen);
        assert_eq!(verdict(None, Some(now - 30 * day), now, 180), Verdict::Unknown, "installé récemment : on ne conclut pas");
        assert_eq!(verdict(None, None, now, 180), Verdict::Unknown);
        assert!(Verdict::Rare.is_rarely_used() && Verdict::NeverSeen.is_rarely_used());
        assert!(!Verdict::Recent.is_rarely_used() && !Verdict::Unknown.is_rarely_used());
    }
}
