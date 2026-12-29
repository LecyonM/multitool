//! Minuteries systemd (`*.timer`) : leur déclenchement, et le service qu'elles lancent (`ExecStart`, `User`).

use multitool_core::i18n::tr;
use multitool_core::tf;

use super::change::Handle;
use super::cmdline;
use super::host::{Host, Listing};
use super::task::{Inventory, Source, Task};

/// Dossiers des unités du système, du plus prioritaire au moins prioritaire.
const SYSTEM_DIRS: [&str; 5] = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];

/// Une ligne `Clé=valeur` d'une unité, avec sa section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub section: String,
    pub key: String,
    pub value: String,
}

/// Une unité : son fichier, puis ses fichiers `.d/*.conf` par ordre alphabétique.
#[derive(Debug, Default)]
pub struct Unit {
    pub lines: Vec<Line>,
    /// Fichier vide ou lien vers `/dev/null` : l'unité ne peut pas être lancée.
    pub masked: bool,
}

impl Unit {
    /// Valeurs d'une clé ; une valeur vide efface les précédentes, comme dans systemd.
    pub fn values(&self, section: &str, key: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for line in self.lines.iter().filter(|l| l.section == section && l.key == key) {
            if line.value.is_empty() {
                out.clear();
            } else {
                out.push(line.value.as_str());
            }
        }
        out
    }

    pub fn first(&self, section: &str, key: &str) -> Option<&str> {
        self.values(section, key).first().copied()
    }
}

/// Lit le texte d'une unité : sections, `Clé=valeur`, commentaires (`#`, `;`), lignes coupées par `\`.
pub fn parse_unit(text: &str) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut section = String::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let raw = raw.trim();
        if pending.is_empty() && (raw.is_empty() || raw.starts_with('#') || raw.starts_with(';')) {
            continue;
        }
        let joined = if pending.is_empty() { raw.to_string() } else { format!("{pending} {raw}") };
        if let Some(rest) = joined.strip_suffix('\\') {
            pending = rest.trim_end().to_string();
            continue;
        }
        pending.clear();
        if let Some(name) = joined.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.to_string();
        } else if let Some((key, value)) = joined.split_once('=') {
            lines.push(Line { section: section.clone(), key: key.trim().to_string(), value: value.trim().to_string() });
        }
    }
    lines
}

/// Charge une unité en cherchant son fichier dans les dossiers donnés, puis ses compléments `<unité>.d/*.conf`.
fn load_unit(host: &dyn Host, dirs: &[String], name: &str) -> Option<Unit> {
    let base = dirs.iter().find_map(|dir| host.read(&format!("{dir}/{name}")))?;
    let mut unit = Unit { masked: base.trim().is_empty(), lines: parse_unit(&base) };
    let mut drop_ins: Vec<(String, String)> = Vec::new();
    for dir in dirs {
        if let Listing::Names(files) = host.list(&format!("{dir}/{name}.d")) {
            for file in files.into_iter().filter(|f| f.ends_with(".conf")) {
                if let Some(text) = host.read(&format!("{dir}/{name}.d/{file}")) {
                    drop_ins.push((file, text));
                }
            }
        }
    }
    drop_ins.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, text) in drop_ins {
        unit.lines.extend(parse_unit(&text));
    }
    Some(unit)
}

pub fn collect(host: &dyn Host, inv: &mut Inventory) {
    let system: Vec<String> = SYSTEM_DIRS.iter().map(|d| d.to_string()).collect();
    let states = unit_file_states(host);
    let mut found = collect_scope(host, inv, &system, Source::Systemd, "root", &states);
    if let Some(home) = host.home() {
        let dirs = vec![format!("{home}/.config/systemd/user"), "/etc/systemd/user".to_string(), format!("{home}/.local/share/systemd/user"), "/usr/lib/systemd/user".to_string()];
        let me = host.user().unwrap_or_default();
        found |= collect_scope(host, inv, &dirs, Source::SystemdUser, &me, &[]);
    }
    if found {
        inv.read.insert(Source::Systemd);
    }
}

/// État d'activation des minuteries du système d'après `systemctl list-unit-files` (rien si la commande manque).
fn unit_file_states(host: &dyn Host) -> Vec<(String, String)> {
    let Some(text) = host.run("systemctl", &["list-unit-files", "--type=timer", "--no-pager", "--no-legend"]) else { return Vec::new() };
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            Some((parts.next()?.to_string(), parts.next()?.to_string()))
        })
        .collect()
}

/// Minuteries d'un ensemble de dossiers ; vrai si au moins un dossier est lisible.
fn collect_scope(host: &dyn Host, inv: &mut Inventory, dirs: &[String], source: Source, default_user: &str, states: &[(String, String)]) -> bool {
    let mut names: Vec<String> = Vec::new();
    let mut readable = false;
    for dir in dirs {
        match host.list(dir) {
            Listing::Names(files) => {
                readable = true;
                for file in files.into_iter().filter(|f| f.ends_with(".timer") && !f.ends_with("@.timer")) {
                    if !names.contains(&file) {
                        names.push(file);
                    }
                }
            }
            Listing::Denied => inv.denied(dir),
            Listing::Missing => {}
        }
    }
    names.sort();
    for name in names {
        let Some(unit) = load_unit(host, dirs, &name) else { continue };
        inv.tasks.push(timer_task(host, dirs, source, &name, &unit, default_user, states));
    }
    readable
}

fn timer_task(host: &dyn Host, dirs: &[String], source: Source, name: &str, timer: &Unit, default_user: &str, states: &[(String, String)]) -> Task {
    let mut task = Task::new(source, name);
    if let Some(dir) = dirs.iter().find(|dir| host.read(&format!("{dir}/{name}")).is_some()) {
        task.handle = Some(Handle::Timer { unit: name.to_string(), user: source == Source::SystemdUser, file: format!("{dir}/{name}") });
    }
    task.when = describe_timer(timer);
    task.enabled = enabled_state(host, dirs, name, timer, states, &mut task.notes);
    let target = timer.first("Timer", "Unit").map(str::to_string).unwrap_or_else(|| format!("{}.service", name.trim_end_matches(".timer")));
    task.account = if default_user.is_empty() { tr("utilisateur courant", "current user").to_string() } else { default_user.to_string() };
    if !target.ends_with(".service") {
        task.command = tf!("active l'unité {target}", "activates unit {target}");
        return task;
    }
    let Some(service) = load_unit(host, dirs, &target).or_else(|| load_unit(host, dirs, &template_of(&target))) else {
        task.command = tf!("(service {target} introuvable)", "(service {target} not found)");
        task.notes.push(tf!("la minuterie vise {target}, qui n'existe pas", "the timer points to {target}, which does not exist"));
        return task;
    };
    if let Some(user) = service.first("Service", "User") {
        task.account = user.to_string();
    }
    task.privileged = task.account == "root";
    let starts: Vec<String> = service.values("Service", "ExecStart").into_iter().map(strip_modifiers).collect();
    for key in ["ExecStartPre", "ExecStart", "ExecStartPost"] {
        task.commands.extend(service.values("Service", key).into_iter().map(strip_modifiers));
    }
    task.command = match (starts.first(), starts.len()) {
        (Some(first), 1) => first.clone(),
        (Some(first), n) => tf!("{first} (+{} autre(s))", "{first} (+{} more)", n - 1),
        (None, _) => task.commands.first().cloned().unwrap_or_default(),
    };
    if service.masked {
        task.notes.push(tr("service masqué (fichier vide ou lien vers /dev/null)", "service masked (empty file or link to /dev/null)").to_string());
    }
    if let Some(program) = task.commands.iter().flat_map(|c| cmdline::programs(c)).find(|p| p.starts_with('/') && host.exists(p) == Some(false)) {
        task.notes.push(tf!("programme introuvable : {program}", "program not found: {program}"));
    }
    task
}

/// `foo@bar.service` s'appuie sur le modèle `foo@.service`.
fn template_of(unit: &str) -> String {
    match unit.split_once('@') {
        Some((prefix, rest)) => format!("{prefix}@.{}", rest.rsplit('.').next().unwrap_or("service")),
        None => unit.to_string(),
    }
}

/// Retire les préfixes de `ExecStart` (`-`, `@`, `:`, `+`, `!`) qui règlent l'exécution mais ne font pas partie de la commande.
fn strip_modifiers(command: &str) -> String {
    command.trim_start_matches(['-', '@', ':', '+', '!']).trim().to_string()
}

/// La minuterie est-elle activée ? Réponse de `systemctl` si on l'a, sinon présence du lien dans `timers.target.wants`.
fn enabled_state(host: &dyn Host, dirs: &[String], name: &str, timer: &Unit, states: &[(String, String)], notes: &mut Vec<String>) -> Option<bool> {
    if timer.masked {
        notes.push(tr("minuterie masquée (fichier vide ou lien vers /dev/null)", "timer masked (empty file or link to /dev/null)").to_string());
        return Some(false);
    }
    if let Some((_, state)) = states.iter().find(|(unit, _)| unit == name) {
        return match state.as_str() {
            "enabled" | "enabled-runtime" => Some(true),
            "disabled" | "masked" | "masked-runtime" => Some(false),
            _ => None,
        };
    }
    let linked = |target: &str| dirs.iter().any(|dir| matches!(host.list(&format!("{dir}/{target}.wants")), Listing::Names(links) if links.iter().any(|l| l == name)));
    let targets: Vec<&str> = timer.values("Install", "WantedBy").into_iter().flat_map(str::split_whitespace).collect();
    if linked("timers.target") || targets.iter().any(|t| linked(t)) {
        return Some(true);
    }
    // Une section [Install] qu'aucun lien n'applique : la minuterie existe mais n'est pas activée.
    (!targets.is_empty()).then_some(false)
}

/// Durée systemd telle qu'écrite (`15min`, `1h`, `2d`) : conservée telle quelle, c'est ce que l'administrateur a écrit.
fn describe_timer(timer: &Unit) -> String {
    let mut parts: Vec<String> = Vec::new();
    for value in timer.values("Timer", "OnCalendar") {
        parts.push(describe_calendar(value));
    }
    for value in timer.values("Timer", "OnBootSec") {
        parts.push(tf!("{value} après le démarrage de la machine", "{value} after the machine boots"));
    }
    for value in timer.values("Timer", "OnStartupSec") {
        parts.push(tf!("{value} après le lancement de systemd", "{value} after systemd starts"));
    }
    for value in timer.values("Timer", "OnActiveSec") {
        parts.push(tf!("{value} après l'activation de la minuterie", "{value} after the timer is activated"));
    }
    for value in timer.values("Timer", "OnUnitActiveSec") {
        parts.push(tf!("{value} après le dernier lancement", "{value} after the last start"));
    }
    for value in timer.values("Timer", "OnUnitInactiveSec") {
        parts.push(tf!("{value} après la fin du dernier lancement", "{value} after the last run ended"));
    }
    if parts.is_empty() {
        return tr("aucun déclencheur défini", "no trigger defined").to_string();
    }
    parts.join(tr(" ; ", "; "))
}

/// Expression `OnCalendar` en clair quand elle est simple ; sinon telle qu'écrite.
fn describe_calendar(expression: &str) -> String {
    let text = match expression.trim() {
        "minutely" => Some(tr("chaque minute", "every minute").to_string()),
        "hourly" => Some(tr("toutes les heures", "every hour").to_string()),
        "daily" => Some(tr("tous les jours à minuit", "every day at midnight").to_string()),
        "weekly" => Some(tr("chaque lundi à minuit", "every Monday at midnight").to_string()),
        "monthly" => Some(tr("le 1er de chaque mois à minuit", "on the 1st of each month at midnight").to_string()),
        "yearly" | "annually" => Some(tr("chaque 1er janvier à minuit", "every January 1st at midnight").to_string()),
        "quarterly" => Some(tr("chaque trimestre (1er janvier, avril, juillet, octobre)", "every quarter (January, April, July, October 1st)").to_string()),
        "semiannually" => Some(tr("chaque semestre (1er janvier et 1er juillet)", "every half year (January 1st and July 1st)").to_string()),
        other => every_day_at(other),
    };
    match text {
        Some(text) => format!("{text} ({expression})"),
        None => tf!("calendrier systemd : {expression}", "systemd calendar: {expression}"),
    }
}

/// `*-*-* 03:00`, `03:00:00` ou `3:00` : tous les jours à 03:00 (sans date, systemd prend « tous les jours »).
fn every_day_at(expression: &str) -> Option<String> {
    let time = expression.strip_prefix("*-*-* ").unwrap_or(expression);
    let mut parts = time.split(':');
    let (hour, minute) = (parts.next()?, parts.next()?);
    let seconds = parts.next();
    if parts.next().is_some() || seconds.is_some_and(|s| s != "00") {
        return None;
    }
    let number = |s: &str, width: std::ops::RangeInclusive<usize>, below: u32| width.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u32>().is_ok_and(|v| v < below);
    if !number(hour, 1..=2, 24) || !number(minute, 2..=2, 60) {
        return None;
    }
    let hour = format!("{:02}", hour.parse::<u32>().ok()?);
    Some(tf!("tous les jours à {hour}:{minute}", "every day at {hour}:{minute}"))
}
