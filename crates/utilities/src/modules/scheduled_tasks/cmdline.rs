//! Lecture d'une ligne de commande : mots, sous-commandes, et programmes réellement lancés
//! (derrière `sh -c`, `cmd /c`, `powershell -File`, `sudo`, `nohup`…).

/// Programmes qui en lancent un autre : on regarde alors ce qu'ils lancent.
const LAUNCHERS: [&str; 36] = [
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "python", "python2", "python3", "perl", "ruby", "node", "php", "lua", "env", "nohup", "sudo", "nice", "ionice", "setsid", "timeout", "flock", "xargs", "cmd", "powershell", "pwsh", "wscript", "cscript",
    "mshta", "start", "call", "rundll32", "regsvr32", "msiexec",
];

/// Profondeur maximale des `sh -c "sh -c '…'"` suivis.
const MAX_DEPTH: usize = 3;

/// Mots d'une commande, guillemets retirés : `"C:\Program Files\x.exe" /s` donne deux mots.
pub fn words(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for c in command.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => current.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                started = true;
            }
            None if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            None => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(current);
    }
    out
}

/// Découpe une ligne en commandes séparées par `;`, `&`, `|`, une parenthèse ou un retour à la ligne (hors guillemets).
/// Les redirections `2>&1` et `&>` ne coupent pas la ligne.
pub fn subcommands(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for (i, &c) in chars.iter().enumerate() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
                current.push(c);
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                current.push(c);
            }
            None if c == '&' && (i > 0 && chars[i - 1] == '>' || chars.get(i + 1) == Some(&'>')) => current.push(c),
            None if matches!(c, ';' | '&' | '|' | '(' | ')' | '`' | '\n' | '\r') => {
                if !current.trim().is_empty() {
                    out.push(current.trim().to_string());
                }
                current.clear();
            }
            None => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_string());
    }
    out
}

/// Nom du programme sans dossier, sans `.exe`, en minuscules : `C:\Windows\System32\CMD.EXE` donne `cmd`.
pub fn program_name(path: &str) -> String {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path).to_lowercase();
    base.strip_suffix(".exe").map(str::to_string).unwrap_or(base)
}

fn is_launcher(path: &str) -> bool {
    let name = program_name(path);
    LAUNCHERS.contains(&name.as_str()) || name.starts_with("python") && name[6..].chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// `NOM=valeur` placé avant la commande (variable d'environnement).
fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
        None => false,
    }
}

/// Option (`-x`) ou commutateur Windows (`/c`, `/i:…`), à ne pas prendre pour un programme.
fn is_switch(word: &str) -> bool {
    if word.starts_with('-') {
        return true;
    }
    word.starts_with('/') && (word.len() <= 3 || word.as_bytes().get(2) == Some(&b':'))
}

/// Cet argument introduit-il une chaîne de commandes à exécuter (`sh -c`, `cmd /c`, `powershell -Command`) ?
fn takes_command_string(launcher: &str, arg: &str) -> bool {
    let (name, arg) = (program_name(launcher), arg.to_lowercase());
    match name.as_str() {
        "cmd" => arg == "/c" || arg == "/k" || arg == "/r",
        "powershell" | "pwsh" => arg.len() >= 2 && arg.starts_with('-') && "-command".starts_with(arg.as_str()),
        _ => arg.starts_with('-') && arg.ends_with('c') && arg[1..].chars().all(|c| c.is_ascii_alphabetic()) && !arg.starts_with("--"),
    }
}

/// Option de PowerShell suivie d'une valeur (`-ExecutionPolicy Bypass`, `-WindowStyle Hidden`, `-EncodedCommand …`) :
/// cette valeur n'est pas un programme. PowerShell accepte les abréviations non ambiguës (`-ep`, `-w`, `-enc`).
fn takes_value(launcher: &str, arg: &str) -> bool {
    const WITH_VALUE: [&str; 8] = ["executionpolicy", "windowstyle", "version", "inputformat", "outputformat", "workingdirectory", "encodedcommand", "encodedarguments"];
    let (name, arg) = (program_name(launcher), arg.to_lowercase());
    if !matches!(name.as_str(), "powershell" | "pwsh") {
        return false;
    }
    match arg.strip_prefix('-') {
        Some("ep" | "w" | "wd" | "e" | "ec" | "ea" | "o" | "of" | "v") => true,
        Some(option) => option.len() >= 2 && WITH_VALUE.iter().any(|known| known.starts_with(option)),
        None => false,
    }
}

/// Chemins des programmes que la commande lance : le premier mot de chaque sous-commande, et ce que lance un lanceur
/// (`bash /tmp/x.sh` donne `bash` et `/tmp/x.sh`).
pub fn programs(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    collect(command, 0, &mut out);
    out
}

fn collect(command: &str, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_DEPTH {
        return;
    }
    for sub in subcommands(command) {
        let all = words(&sub);
        let mut words = all.iter().skip_while(|w| is_assignment(w));
        let Some(first) = words.next() else { continue };
        out.push(first.clone());
        if !is_launcher(first) {
            continue;
        }
        let rest: Vec<&String> = words.collect();
        let mut i = 0;
        while i < rest.len() {
            let arg = rest[i].as_str();
            if takes_command_string(first, arg) {
                if let Some(next) = rest.get(i + 1) {
                    collect(next, depth + 1, out);
                }
                break;
            }
            if takes_value(first, arg) {
                i += 2;
                continue;
            }
            if is_switch(arg) || is_assignment(arg) || arg.chars().all(|c| c.is_ascii_digit() || c == '.') {
                i += 1;
                continue;
            }
            out.push(arg.to_string());
            break;
        }
    }
}
