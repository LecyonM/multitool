//! launchd (macOS) : démons (`LaunchDaemons`, au nom du système) et agents (`LaunchAgents`, dans la session), un fichier `.plist` par
//! tâche. Lecture seule. Clés et dossiers d'après la page de manuel `launchd.plist(5)`.

use multitool_core::i18n::tr;
use multitool_core::tf;

use super::change::Handle;
use super::cmdline;
use super::cron::{clock_text, weekday_name};
use super::host::{Host, Listing};
use super::plist::{self, Node};
use super::task::{Inventory, Source, Task};

/// Dossiers fournis par macOS : protégés, et remplis de centaines de tâches d'Apple.
pub const APPLE: &str = "/System/Library/";

pub fn collect(host: &dyn Host, inv: &mut Inventory) {
    let mut folders = vec![(Source::LaunchDaemon, "/Library/LaunchDaemons".to_string()), (Source::LaunchAgent, "/Library/LaunchAgents".to_string())];
    folders.extend(host.home().map(|home| (Source::LaunchAgent, format!("{home}/Library/LaunchAgents"))));
    folders.extend([(Source::LaunchDaemon, format!("{APPLE}LaunchDaemons")), (Source::LaunchAgent, format!("{APPLE}LaunchAgents"))]);
    let mut found: Vec<(Source, String)> = Vec::new();
    for (source, dir) in folders {
        match host.list(&dir) {
            Listing::Names(names) => {
                inv.read.insert(source);
                found.extend(names.iter().filter(|n| n.ends_with(".plist") && !n.starts_with('.')).map(|n| (source, format!("{dir}/{n}"))));
            }
            Listing::Denied => inv.denied(&dir),
            Listing::Missing => {}
        }
    }
    if found.is_empty() {
        return;
    }
    let switches = Switches::read(host);
    for (source, path) in found {
        match host.read_bytes(&path).map(|bytes| plist::parse(&bytes)) {
            None => inv.denied(&path),
            Some(None) => inv.unreadable.push((path, tr("fichier .plist abîmé ou d'un format inattendu", "damaged .plist file or unexpected format").into())),
            Some(Some(node)) => inv.tasks.push(task(host, source, &path, &node, &switches)),
        }
    }
}

/// Interrupteurs de launchd (`launchctl enable` et `disable`) : ils l'emportent sur la clé `Disabled` du fichier. `None` : non lus.
#[derive(Default)]
struct Switches {
    system: Option<Vec<(String, bool)>>,
    session: Option<Vec<(String, bool)>>,
}

impl Switches {
    fn read(host: &dyn Host) -> Self {
        let ask = |domain: &str| host.run("launchctl", &["print-disabled", domain]).map(|text| parse_switches(&text));
        let uid = host.run("id", &["-u"]).map(|t| t.trim().to_string()).filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()));
        Self { system: ask("system"), session: uid.and_then(|uid| ask(&format!("gui/{uid}"))) }
    }

    fn enabled(&self, source: Source, label: &str, disabled_key: bool) -> Option<bool> {
        let list = if source == Source::LaunchDaemon { &self.system } else { &self.session };
        let list = list.as_ref()?;
        Some(list.iter().find(|(name, _)| name == label).map_or(!disabled_key, |(_, enabled)| *enabled))
    }
}

/// Lignes `"com.exemple" => disabled` ou, sur les macOS plus anciens, `"com.exemple" => true` (vrai = désactivée).
pub fn parse_switches(text: &str) -> Vec<(String, bool)> {
    text.lines()
        .filter_map(|line| {
            let (name, state) = line.trim().split_once("=>")?;
            let enabled = match state.trim() {
                "disabled" | "true" => false,
                "enabled" | "false" => true,
                _ => return None,
            };
            Some((name.trim().trim_matches('"').to_string(), enabled))
        })
        .collect()
}

fn flag(node: &Node, key: &str) -> bool {
    node.get(key) == Some(&Node::Bool(true))
}

fn task(host: &dyn Host, source: Source, path: &str, node: &Node, switches: &Switches) -> Task {
    let mut task = Task::new(source, path);
    let label = node.get("Label").and_then(Node::text).unwrap_or_default();
    task.handle = Some(Handle::Launchd { path: path.to_string() });
    task.when = describe(source, node);
    task.enabled = switches.enabled(source, label, flag(node, "Disabled"));
    task.command = command(node);
    if !task.command.is_empty() {
        task.commands = vec![task.command.clone()];
    }
    if source == Source::LaunchDaemon {
        // `UserName` ne compte que pour un démon ; launchd l'ignore pour un agent.
        task.account = node.get("UserName").and_then(Node::text).unwrap_or("root").to_string();
        task.privileged = task.account == "root";
    } else {
        let home = host.home().is_some_and(|h| path.starts_with(&format!("{h}/")));
        task.account = if home { host.user().unwrap_or_else(|| tr("utilisateur courant", "current user").into()) } else { tr("chaque utilisateur", "each user").into() };
    }
    let file = path.rsplit('/').next().unwrap_or_default().trim_end_matches(".plist");
    if label.is_empty() {
        task.notes.push(tr("sans étiquette (Label) : launchd refuse ce fichier", "no label (Label): launchd rejects this file").into());
    } else if label != file {
        task.notes.push(tf!("étiquette : {label}", "label: {label}"));
    }
    if task.command.is_empty() {
        task.notes.push(tr("aucun programme indiqué", "no program given").into());
    }
    if let Some(program) = task.commands.iter().flat_map(|c| cmdline::programs(c)).find(|p| p.starts_with('/') && host.exists(p) == Some(false)) {
        task.notes.push(tf!("programme introuvable : {program}", "program not found: {program}"));
    }
    task
}

/// Un argument tel qu'on le taperait : entre guillemets s'il contient une espace ou un séparateur.
fn quoted(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains(|c: char| c.is_whitespace() || ";&|()`\"'".contains(c)) {
        arg.to_string()
    } else if arg.contains('"') {
        format!("'{arg}'")
    } else {
        format!("\"{arg}\"")
    }
}

/// `Program` est le fichier lancé ; à défaut, c'est le premier élément de `ProgramArguments`.
fn command(node: &Node) -> String {
    let arguments: Vec<&str> = node.get("ProgramArguments").map(Node::array).unwrap_or_default().iter().filter_map(Node::text).collect();
    let program = node.get("Program").or_else(|| node.get("BundleProgram")).and_then(Node::text);
    let all: Vec<&str> = match program {
        Some(program) => std::iter::once(program).chain(arguments.into_iter().skip(1)).collect(),
        None => arguments,
    };
    all.into_iter().map(quoted).collect::<Vec<_>>().join(" ")
}

/// Ce qui déclenche la tâche, en clair.
fn describe(source: Source, node: &Node) -> String {
    let mut parts: Vec<String> = Vec::new();
    let loaded = if source == Source::LaunchDaemon { tr("au démarrage de la machine", "when the machine starts") } else { tr("à l'ouverture de la session", "at sign-in") };
    match node.get("KeepAlive") {
        Some(Node::Bool(true)) => parts.push(tf!("{loaded}, puis relancée dès qu'elle s'arrête", "{loaded}, then restarted whenever it stops")),
        Some(Node::Dict(_)) => parts.push(tf!("{loaded}, puis relancée sous conditions", "{loaded}, then restarted under conditions")),
        _ if flag(node, "RunAtLoad") => parts.push(loaded.to_string()),
        _ => {}
    }
    if let Some(seconds) = node.get("StartInterval").and_then(Node::int) {
        parts.push(every(seconds));
    }
    match node.get("StartCalendarInterval") {
        Some(Node::Array(list)) => parts.extend(list.iter().map(calendar)),
        Some(entry) => parts.push(calendar(entry)),
        None => {}
    }
    let paths = |key: &str| node.get(key).map(Node::array).unwrap_or_default().iter().filter_map(Node::text).collect::<Vec<_>>().join(", ");
    let (watched, queues) = (paths("WatchPaths"), paths("QueueDirectories"));
    if !watched.is_empty() {
        parts.push(tf!("quand un de ces chemins change : {watched}", "when one of these paths changes: {watched}"));
    }
    if !queues.is_empty() {
        parts.push(tf!("tant qu'un de ces dossiers n'est pas vide : {queues}", "as long as one of these folders is not empty: {queues}"));
    }
    if flag(node, "StartOnMount") {
        parts.push(tr("quand un disque est monté", "when a disk is mounted").into());
    }
    if parts.is_empty() {
        return tr("à la demande d'un autre programme", "when another program asks for it").into();
    }
    parts.join(tr(" ; ", "; "))
}

fn every(seconds: i64) -> String {
    match seconds {
        s if s > 0 && s % 3600 == 0 => tf!("toutes les {} h", "every {} h", s / 3600),
        s if s > 0 && s % 60 == 0 => tf!("toutes les {} min", "every {} min", s / 60),
        s => tf!("toutes les {s} s", "every {s} s"),
    }
}

/// Une entrée de `StartCalendarInterval` : comme cron, une clé absente veut dire « n'importe lequel ».
fn calendar(entry: &Node) -> String {
    let field = |key: &str| entry.get(key).and_then(Node::int);
    let (minute, hour, day, week, month) = (field("Minute"), field("Hour"), field("Day"), field("Weekday"), field("Month"));
    let time = match (hour, minute) {
        (Some(h), Some(m)) => clock_text(h, m).map(|c| tf!("à {c}", "at {c}")),
        (None, Some(m)) => Some(tf!("toutes les heures, à la minute {m}", "every hour, at minute {m}")),
        (Some(h), None) => Some(tf!("chaque minute de {h} h à {h} h 59", "every minute from {h}:00 to {h}:59")),
        (None, None) => Some(tr("chaque minute", "every minute").into()),
    };
    let when = match (day, week.map(weekday_name), month) {
        (None, None, None) => Some(tr("tous les jours", "every day").to_string()),
        (None, Some(Some(name)), None) => Some(tf!("chaque {name}", "every {name}")),
        (Some(d), None, None) => Some(tf!("le {d} de chaque mois", "on day {d} of each month")),
        (Some(d), None, Some(m)) => Some(tf!("chaque année le {d:02}/{m:02}", "every year on day {d} of month {m}")),
        _ => None,
    };
    match (when, time) {
        // « tous les jours, chaque minute » n'apprend rien de plus que « chaque minute ».
        (Some(_), Some(time)) if hour.is_none() && day.is_none() && week.is_none() && month.is_none() => time,
        (Some(when), Some(time)) if hour.is_some() && minute.is_some() => format!("{when} {time}"),
        (Some(when), Some(time)) => format!("{when}, {time}"),
        _ => {
            let raw: Vec<String> = [("Minute", minute), ("Hour", hour), ("Day", day), ("Weekday", week), ("Month", month)].iter().filter_map(|(k, v)| v.map(|v| format!("{k}={v}"))).collect();
            tf!("calendrier launchd : {}", "launchd calendar: {}", raw.join(" "))
        }
    }
}
