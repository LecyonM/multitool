//! cron : `/etc/crontab`, `/etc/cron.d`, tables des utilisateurs (`crontab -l` comprise) et dossiers `cron.hourly`, `cron.daily`,
//! `cron.weekly`, `cron.monthly` (scripts lancés par `run-parts`).

use multitool_core::i18n::tr;
use multitool_core::tf;

use super::change::{Handle, OFF};
use super::cmdline;
use super::host::{Host, Listing};
use super::task::{Inventory, Source, Task};

/// Lecture de tous les cron de la machine.
pub fn collect(host: &dyn Host, inv: &mut Inventory) {
    let mut found = false;
    if let Some(text) = host.read("/etc/crontab") {
        found = true;
        inv.tasks.extend(parse_table(host, &text, true, "/etc/crontab", "root"));
    }
    found |= collect_dir(host, inv, "/etc/cron.d", true);
    let me = host.user().unwrap_or_default();
    let mut own_table = false;
    for dir in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
        match host.list(dir) {
            Listing::Names(names) => {
                found = true;
                for name in names.iter().filter(|n| !n.starts_with('.')) {
                    let path = format!("{dir}/{name}");
                    match host.read(&path) {
                        Some(text) => {
                            own_table |= *name == me;
                            inv.tasks.extend(parse_table(host, &text, false, &path, name));
                        }
                        // Un sous-dossier (`crontabs`, `atjobs`…) n'est pas une table ; un fichier illisible, si.
                        None if host.list(&path) == Listing::Missing => inv.denied(&path),
                        None => {}
                    }
                }
            }
            Listing::Denied => inv.denied(dir),
            Listing::Missing => {}
        }
    }
    // Sans droits d'administrateur, la table de l'utilisateur n'est lisible que par la commande `crontab -l`.
    if !own_table && !me.is_empty() {
        if let Some(text) = host.run("crontab", &["-l"]) {
            found = true;
            inv.tasks.extend(parse_table(host, &text, false, &format!("crontab {me}"), &me));
        }
    }
    if found {
        inv.read.insert(Source::Cron);
    }
    if collect_periodic(host, inv) {
        inv.read.insert(Source::Periodic);
    }
}

/// Lit chaque fichier d'un dossier de tables (`/etc/cron.d`) ; vrai si le dossier est lisible.
fn collect_dir(host: &dyn Host, inv: &mut Inventory, dir: &str, system: bool) -> bool {
    match host.list(dir) {
        Listing::Names(names) => {
            for name in names.iter().filter(|n| !n.starts_with('.') && !n.ends_with('~')) {
                let path = format!("{dir}/{name}");
                match host.read(&path) {
                    Some(text) => inv.tasks.extend(parse_table(host, &text, system, &path, "root")),
                    None => inv.denied(&path),
                }
            }
            true
        }
        Listing::Denied => {
            inv.denied(dir);
            false
        }
        Listing::Missing => false,
    }
}

/// Lignes d'une table cron. `system` : le sixième champ est le compte (fichiers système), sinon la table appartient à `owner`.
pub fn parse_table(host: &dyn Host, text: &str, system: bool, file: &str, owner: &str) -> Vec<Task> {
    let mut tasks = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        // Une ligne mise en sommeil par l'outil : un commentaire pour cron, une tâche désactivée ici.
        let (enabled, line) = match line.strip_prefix(OFF) {
            Some(rest) => (false, rest.trim_start()),
            None => (true, line),
        };
        if line.is_empty() || line.starts_with('#') || is_variable(line) {
            continue;
        }
        let Some((schedule, rest)) = split_schedule(line) else { continue };
        let (account, command) = if system {
            let mut parts = rest.splitn(2, char::is_whitespace);
            match (parts.next(), parts.next()) {
                (Some(user), Some(command)) if !command.trim().is_empty() => (user.to_string(), command.trim().to_string()),
                _ => continue,
            }
        } else {
            (owner.to_string(), rest.to_string())
        };
        if command.is_empty() {
            continue;
        }
        let mut task = Task::new(Source::Cron, format!("{file}:{}", index + 1));
        task.when = describe(&schedule);
        task.privileged = account == "root";
        task.account = account;
        task.commands = vec![command.clone()];
        task.command = command;
        task.enabled = Some(enabled);
        let (raw, nth) = (raw.to_string(), text.lines().take(index).filter(|l| *l == raw).count());
        task.handle = Some(if system { Handle::CronFile { path: file.to_string(), raw, nth } } else { Handle::CronUser { user: owner.to_string(), raw, nth } });
        note_missing_program(host, &mut task);
        tasks.push(task);
    }
    tasks
}

/// `NOM=valeur` (SHELL, PATH, MAILTO…) : une ligne de réglage, pas une tâche.
fn is_variable(line: &str) -> bool {
    let first = line.chars().next().unwrap_or(' ');
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    let name: String = line.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    line[name.len()..].trim_start().starts_with('=')
}

/// Les cinq champs de date (ou le mot `@reboot`, `@daily`…), puis le reste de la ligne.
fn split_schedule(line: &str) -> Option<(Vec<String>, &str)> {
    if line.starts_with('@') {
        let (word, rest) = line.split_once(char::is_whitespace)?;
        return Some((vec![word.to_string()], rest.trim_start()));
    }
    let mut rest = line;
    let mut fields = Vec::new();
    for _ in 0..5 {
        let (field, tail) = rest.split_once(char::is_whitespace)?;
        let valid = field.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '*' | '/' | ',' | '-' | '?' | '~'));
        if !valid || !(field.starts_with(|c: char| c.is_ascii_digit() || c == '*') || fields.len() >= 3) {
            return None;
        }
        fields.push(field.to_string());
        rest = tail.trim_start();
    }
    Some((fields, rest))
}

const WEEKDAYS: [(&str, &str); 7] = [
    ("lundi", "Monday"),
    ("mardi", "Tuesday"),
    ("mercredi", "Wednesday"),
    ("jeudi", "Thursday"),
    ("vendredi", "Friday"),
    ("samedi", "Saturday"),
    ("dimanche", "Sunday"),
];

/// Nom du jour de la semaine : 1 = lundi … 7 (ou 0) = dimanche, ou son abréviation anglaise.
fn weekday(field: &str) -> Option<&'static str> {
    let number = match field.to_ascii_lowercase().as_str() {
        "mon" => 1,
        "tue" => 2,
        "wed" => 3,
        "thu" => 4,
        "fri" => 5,
        "sat" => 6,
        "sun" => 7,
        other => other.parse::<usize>().ok().filter(|n| *n <= 7)?,
    };
    let (fr, en) = WEEKDAYS[(number + 6) % 7];
    Some(tr(fr, en))
}

/// Jour de la semaine d'après son numéro (0 et 7 : dimanche), comme cron et launchd les comptent.
pub fn weekday_name(number: i64) -> Option<&'static str> {
    (0..=7).contains(&number).then(|| weekday(&number.to_string())).flatten()
}

/// `HH:MM`, ou rien si l'heure n'existe pas.
pub fn clock_text(hour: i64, minute: i64) -> Option<String> {
    clock(&minute.to_string(), &hour.to_string())
}

fn two_digits(value: &str) -> Option<u32> {
    (value.len() <= 2 && value.chars().all(|c| c.is_ascii_digit())).then(|| value.parse().ok()).flatten()
}

fn clock(minute: &str, hour: &str) -> Option<String> {
    let (m, h) = (two_digits(minute)?, two_digits(hour)?);
    (m < 60 && h < 24).then(|| format!("{h:02}:{m:02}"))
}

/// Déclenchement en clair, suivi de l'expression d'origine entre parenthèses.
pub fn describe(fields: &[String]) -> String {
    if let [special] = fields {
        return match special.as_str() {
            "@reboot" => tr("au démarrage de la machine", "when the machine starts").to_string(),
            "@hourly" => tr("toutes les heures", "every hour").to_string(),
            "@daily" | "@midnight" => tr("tous les jours à minuit", "every day at midnight").to_string(),
            "@weekly" => tr("chaque dimanche à minuit", "every Sunday at midnight").to_string(),
            "@monthly" => tr("le 1er de chaque mois à minuit", "on the 1st of each month at midnight").to_string(),
            "@yearly" | "@annually" => tr("chaque 1er janvier à minuit", "every January 1st at midnight").to_string(),
            other => other.to_string(),
        };
    }
    let raw = fields.join(" ");
    let [minute, hour, day, month, week] = fields else { return raw };
    let plain = if month == "*" && day == "*" && week == "*" {
        if minute == "*" && hour == "*" {
            Some(tr("chaque minute", "every minute").to_string())
        } else if let (Some(n), true) = (minute.strip_prefix("*/").and_then(two_digits).filter(|n| *n > 0), hour == "*") {
            Some(tf!("toutes les {n} minutes", "every {n} minutes"))
        } else if hour == "*" && two_digits(minute).is_some_and(|m| m < 60) {
            Some(tf!("toutes les heures, à la minute {minute}", "every hour, at minute {minute}"))
        } else {
            clock(minute, hour).map(|c| tf!("tous les jours à {c}", "every day at {c}"))
        }
    } else if month == "*" && day == "*" {
        weekday(week).zip(clock(minute, hour)).map(|(d, c)| tf!("chaque {d} à {c}", "every {d} at {c}"))
    } else if month == "*" && week == "*" {
        two_digits(day).filter(|d| (1..=31).contains(d)).zip(clock(minute, hour)).map(|(d, c)| tf!("le {d} de chaque mois à {c}", "on day {d} of each month at {c}"))
    } else {
        None
    };
    match plain {
        Some(text) => format!("{text} ({raw})"),
        None => format!("cron {raw}"),
    }
}

/// Programme introuvable : l'indiquer (sans gravité).
fn note_missing_program(host: &dyn Host, task: &mut Task) {
    let Some(command) = task.commands.first() else { return };
    for program in cmdline::programs(command) {
        if program.starts_with('/') && host.exists(&program) == Some(false) {
            task.notes.push(tf!("programme introuvable : {program}", "program not found: {program}"));
            return;
        }
    }
}

const PERIODIC: [(&str, &str, &str); 4] = [
    ("/etc/cron.hourly", "toutes les heures, à la minute choisie par cron", "every hour, at the minute chosen by cron"),
    ("/etc/cron.daily", "chaque jour, à l'heure choisie par cron ou anacron", "every day, at the time chosen by cron or anacron"),
    ("/etc/cron.weekly", "chaque semaine, au jour et à l'heure choisis par cron ou anacron", "every week, on the day and time chosen by cron or anacron"),
    ("/etc/cron.monthly", "chaque mois, au jour et à l'heure choisis par cron ou anacron", "every month, on the day and time chosen by cron or anacron"),
];

/// Le nom accepté par le `run-parts` de Debian : lettres, chiffres, `_` et `-` seulement.
fn run_parts_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Scripts des dossiers périodiques ; vrai si l'un des dossiers est lisible.
fn collect_periodic(host: &dyn Host, inv: &mut Inventory) -> bool {
    let mut found = false;
    for (dir, fr, en) in PERIODIC {
        match host.list(dir) {
            Listing::Names(names) => {
                found = true;
                for name in names.iter().filter(|n| !n.starts_with('.')) {
                    let path = format!("{dir}/{name}");
                    inv.tasks.push(periodic_task(host, &path, name, tr(fr, en)));
                }
            }
            Listing::Denied => inv.denied(dir),
            Listing::Missing => {}
        }
    }
    found
}

fn periodic_task(host: &dyn Host, path: &str, name: &str, when: &str) -> Task {
    let mut task = Task::new(Source::Periodic, path);
    task.when = when.to_string();
    task.account = "root".into();
    task.privileged = true;
    task.command = path.to_string();
    task.handle = Some(Handle::Script { path: path.to_string() });
    task.commands = vec![path.to_string()];
    if host.is_executable(path) == Some(false) {
        task.enabled = Some(false);
        task.notes.push(tr("fichier non exécutable : run-parts ne lance que les fichiers exécutables", "file is not executable: run-parts only runs executable files").to_string());
    } else if !run_parts_name(name) {
        task.enabled = None;
        task.notes.push(tr("run-parts de Debian ignore ce nom (lettres, chiffres, _ et - seulement)", "Debian's run-parts ignores this name (letters, digits, _ and - only)").to_string());
    }
    // Le contenu d'un script est examiné ligne à ligne ; un programme binaire, non.
    if let Some(text) = host.read(path).filter(|t| !t.contains('\0')) {
        let lines: Vec<String> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(400).map(str::to_string).collect();
        if !lines.is_empty() {
            task.commands = lines;
        }
    }
    task
}
