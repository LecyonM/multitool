//! Système simulé (démonstration, essais de l'application entière) : `crontab` et `systemctl` agissent sur des fichiers d'un dossier.

use std::fs;
use std::path::Path;

/// Compte de la démonstration (voir `FsHost::user`).
const USER: &str = "demo";

pub fn change(root: &Path, program: &str, args: &[&str], stdin: &str) -> Result<String, String> {
    match program {
        "crontab" => crontab(root, args, stdin),
        "systemctl" => systemctl(root, args),
        other => Err(format!("{other} : commande absente du système simulé")),
    }
}

fn crontab(root: &Path, args: &[&str], stdin: &str) -> Result<String, String> {
    let (user, verb) = match args {
        ["-u", user, verb] => (*user, *verb),
        [verb] => (USER, *verb),
        _ => return Err("crontab: usage error".into()),
    };
    let table = root.join("var/spool/cron/crontabs").join(user);
    match verb {
        "-l" => fs::read_to_string(table).map_err(|_| format!("no crontab for {user}")),
        "-" => fs::write(table, stdin).map(|()| String::new()).map_err(|e| e.to_string()),
        _ => Err("crontab: usage error".into()),
    }
}

/// Les unités du système ont leur état dans `commands/systemctl` ; celles de la session, un lien dans `timers.target.wants`.
fn systemctl(root: &Path, args: &[&str]) -> Result<String, String> {
    let (user, args) = match args {
        ["--user", rest @ ..] => (true, rest),
        rest => (false, rest),
    };
    let list = root.join("commands/systemctl");
    let wants = root.join("home").join(USER).join(".config/systemd/user/timers.target.wants");
    let states = fs::read_to_string(&list).unwrap_or_default();
    match args {
        ["daemon-reload"] => Ok(String::new()),
        ["is-enabled", unit] if user => if wants.join(unit).exists() { Ok("enabled\n".into()) } else { Err("disabled".into()) },
        ["is-enabled", unit] => {
            let state = states.lines().find_map(|l| l.strip_prefix(unit)?.split_whitespace().next().map(str::to_string)).unwrap_or_else(|| "disabled".into());
            if state == "disabled" { Err(state) } else { Ok(state) }
        }
        [verb @ ("enable" | "disable"), "--now", unit] if user => {
            let link = wants.join(unit);
            let _ = if *verb == "enable" { fs::create_dir_all(&wants).and_then(|()| fs::write(link, "")) } else { fs::remove_file(link) };
            Ok(String::new())
        }
        [verb @ ("enable" | "disable"), "--now", unit] => {
            let mut lines: Vec<String> = states.lines().filter(|l| l.split_whitespace().next() != Some(unit)).map(str::to_string).collect();
            lines.push(format!("{unit} {verb}d enabled"));
            fs::write(list, lines.join("\n") + "\n").map(|()| String::new()).map_err(|e| e.to_string())
        }
        _ => Err("systemctl: commande non simulée".into()),
    }
}
