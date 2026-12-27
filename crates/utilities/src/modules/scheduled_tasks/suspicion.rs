//! Repère les tâches dont la commande ressemble à des techniques courantes de logiciels malveillants : téléchargement exécuté
//! aussitôt, commande encodée, connexion distante, outil Windows détourné, programme lancé depuis un dossier temporaire.
//!
//! Ce n'est qu'un indice : chaque règle décrit ce que la commande **fait**, jamais ce qu'elle **est**. Beaucoup de tâches
//! légitimes téléchargent ou lancent des scripts ; seul le créateur de la tâche sait si elle est normale.

use multitool_core::i18n::tr;
use multitool_core::tf;

use super::cmdline;
use super::task::{Source, Task};

/// Raisons pour lesquelles la tâche mérite un coup d'œil (vide si rien ne ressort).
pub fn examine(task: &Task) -> Vec<String> {
    let mut reasons: Vec<String> = Vec::new();
    for command in &task.commands {
        let text = command.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ");
        for reason in text_reasons(&text).into_iter().chain(location_reasons(command, task.privileged)) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
    }
    reasons
}

/// Les règles qui lisent le texte de la commande (en minuscules, espaces simples).
fn text_reasons(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if reverse_shell(text) {
        out.push(tr("ressemble à une connexion distante de type « shell inversé »", "looks like a remote “reverse shell” connection").to_string());
    }
    if download_and_run(text) {
        out.push(tr("télécharge du code et l'exécute aussitôt", "downloads code and runs it right away").to_string());
    }
    if encoded(text) {
        out.push(tr("lance une commande encodée en base64 (son contenu réel est caché)", "runs a base64-encoded command (its real content is hidden)").to_string());
    }
    if let Some(tool) = abused_tool(text) {
        out.push(tf!("utilise {tool} pour télécharger ou charger du code distant", "uses {tool} to download or load remote code"));
    }
    out
}

const SHELL_PIPES: [&str; 14] = ["| sh", "|sh", "| bash", "|bash", "| zsh", "|zsh", "| dash", "|dash", "| python", "|python", "| perl", "|perl", "| sudo sh", "| sudo bash"];

/// Shell inversé : un shell dont les entrées et sorties sont branchées sur une connexion réseau (`bash -i >& /dev/tcp/…`),
/// ou `netcat -e`. Un simple test de port (`echo > /dev/tcp/hôte/22`) n'en est pas un.
fn reverse_shell(text: &str) -> bool {
    let words: Vec<&str> = text.split(' ').collect();
    let netcat = words.iter().any(|w| matches!(cmdline::program_name(w).as_str(), "nc" | "ncat" | "netcat" | "nc.traditional"));
    let exec_flag = words.iter().any(|w| *w == "-e" || *w == "--exec");
    if netcat && exec_flag || text.contains("socat") && text.contains("exec:") || text.contains("mkfifo") && netcat {
        return true;
    }
    let device = text.contains("/dev/tcp/") || text.contains("/dev/udp/");
    let shell = words.iter().any(|w| matches!(cmdline::program_name(w).as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh"));
    let wired = words.contains(&"-i") || text.contains(">& /dev/") || text.contains(">&/dev/") || text.contains("0>&1") || text.contains("<&");
    device && shell && wired
}

fn download_and_run(text: &str) -> bool {
    let fetch = text.contains("curl ") || text.contains("wget ");
    if fetch && SHELL_PIPES.iter().any(|p| text.contains(p)) {
        return true;
    }
    let substituted = ["$(curl", "$(wget", "<(curl", "<(wget", "`curl", "`wget"].iter().any(|s| text.contains(s));
    if substituted && ["sh -c", "bash -c", "eval ", "source ", "bash <", "sh <", ". <("].iter().any(|s| text.contains(s)) {
        return true;
    }
    let words: Vec<&str> = text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).collect();
    let runs_text = words.iter().any(|w| matches!(*w, "iex" | "invoke-expression"));
    let fetches = text.contains("downloadstring") || ["iwr", "irm", "invoke-webrequest", "invoke-restmethod"].iter().any(|w| words.contains(w)) || text.contains("net.webclient") || text.contains("http://") || text.contains("https://");
    runs_text && fetches
}

/// `-enc`, `-enco`… (abréviations de `-EncodedCommand` de PowerShell), `FromBase64String`, ou du base64 décodé vers un shell.
fn encoded(text: &str) -> bool {
    let powershell_flag = text.split(' ').any(|w| w.len() >= 4 && w.starts_with('-') && "-encodedcommand".starts_with(w));
    let decoded_to_shell = (text.contains("base64 -d") || text.contains("base64 --decode")) && (SHELL_PIPES.iter().any(|p| text.contains(p)) || text.contains("eval"));
    powershell_flag || text.contains("frombase64string") || decoded_to_shell
}

/// Outil Windows connu pour être détourné afin de télécharger ou charger du code distant.
fn abused_tool(text: &str) -> Option<&'static str> {
    let remote = |t: &str| t.contains("http:") || t.contains("https:") || t.contains("javascript:") || t.contains("vbscript:");
    if text.contains("certutil") && (text.contains("-urlcache") || text.contains("-verifyctl")) {
        Some("certutil")
    } else if text.contains("bitsadmin") && text.contains("/transfer") {
        Some("bitsadmin")
    } else if text.contains("mshta") && remote(text) {
        Some("mshta")
    } else if text.contains("regsvr32") && (text.contains("scrobj") || text.contains("/i:http")) {
        Some("regsvr32")
    } else if text.contains("rundll32") && (text.contains("javascript:") || text.contains("vbscript:")) {
        Some("rundll32")
    } else if text.contains("msiexec") && text.contains("/i") && (text.contains("http:") || text.contains("https:")) {
        Some("msiexec")
    } else {
        None
    }
}

/// Règles sur l'endroit d'où part un programme.
fn location_reasons(command: &str, privileged: bool) -> Vec<String> {
    let mut out = Vec::new();
    for program in cmdline::programs(command) {
        if shared_folder(&program) {
            out.push(tf!("lance un programme situé dans un dossier temporaire ou partagé : {program}", "runs a program located in a temporary or shared folder: {program}"));
        } else if privileged && user_folder(&program) {
            out.push(tf!(
                "tâche à droits élevés qui lance un fichier d'un dossier d'utilisateur (modifiable par lui) : {program}",
                "high-privilege task that runs a file from a user's folder (which that user can modify): {program}"
            ));
        }
    }
    out
}

/// Dossiers où n'importe quel utilisateur peut écrire, ou où les téléchargements atterrissent.
fn shared_folder(path: &str) -> bool {
    if path.starts_with('/') {
        return ["/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/tmp/", "/Users/Shared/"].iter().any(|p| path.starts_with(p));
    }
    let l = path.to_lowercase().replace('/', "\\");
    ["\\temp\\", "\\tmp\\", "\\users\\public\\", "\\downloads\\", "\\appdata\\roaming\\"].iter().any(|p| l.contains(p)) || ["%temp%", "%tmp%", "%public%", "%appdata%"].iter().any(|p| l.starts_with(p))
}

fn user_folder(path: &str) -> bool {
    if path.starts_with('/') {
        return path.starts_with("/home/") || path.starts_with("/Users/");
    }
    path.to_lowercase().replace('/', "\\").contains("\\users\\")
}

/// Préfixes (en minuscules, avec `\`) des dossiers où Windows et ses composants s'installent.
const SYSTEM_FOLDERS: [&str; 8] = ["%systemroot%\\", "%windir%\\", "c:\\windows\\", "%programfiles%\\", "%programfiles(x86)%\\", "c:\\program files\\", "c:\\program files (x86)\\", "%systemdrive%\\windows\\"];

/// Tâche intégrée. macOS : fichier de `/System/Library`, que le système protège. Windows : rangée dans `\Microsoft\` et ne lançant que des programmes de dossiers système. On peut la masquer
/// de la liste, à condition qu'aucune règle ne l'ait signalée.
pub fn is_builtin(task: &Task) -> bool {
    if matches!(task.source, Source::LaunchDaemon | Source::LaunchAgent) {
        return task.name.starts_with(super::launchd::APPLE);
    }
    task.source == Source::Windows
        && task.name.to_lowercase().starts_with("\\microsoft\\")
        && task.commands.iter().all(|c| {
            let first = cmdline::words(c).into_iter().next().unwrap_or_default().to_lowercase().replace('/', "\\");
            SYSTEM_FOLDERS.iter().any(|p| first.starts_with(p))
        })
}
