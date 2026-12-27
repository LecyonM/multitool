//! Planificateur de tâches Windows : lecture des définitions XML (schéma « Task Scheduler », espace de noms
//! `http://schemas.microsoft.com/windows/2004/02/mit/task`) que PowerShell exporte, une par tâche.

use multitool_core::i18n::tr;
use multitool_core::tf;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use super::backup;
use super::change::Handle;
use super::cmdline;
use super::host::Host;
use super::task::{Inventory, Source, Task};

/// Script PowerShell : pour chaque tâche, une ligne `@@TASK <chemin>`, sa définition XML, puis `@@END`.
/// Il ne fait que lire (`Get-ScheduledTask`, `Export-ScheduledTask`) ; les erreurs (tâche illisible avec ces droits) sont ignorées.
pub const SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}; \
Get-ScheduledTask | ForEach-Object { '@@TASK ' + $_.TaskPath + $_.TaskName; Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath | Out-String; '@@END' }";

/// Début commun aux scripts qui agissent : la tâche, donnée par la variable `MULTITOOL_TASK` (jamais collée dans le script), est
/// retrouvée par son nom exact, sans jokers. `$t` est la tâche, `$d` son dossier, `$n` son nom. Toute erreur est écrite sur la sortie d'erreur.
const FIND: &str = "$t = @(Get-ScheduledTask | Where-Object { $_.TaskPath -eq $d -and $_.TaskName -eq $n }); if ($t.Count -ne 1) { throw 'task not found' }; $t = $t[0]; ";
pub const DISABLE: &str = "Disable-ScheduledTask -InputObject $t | Out-Null; if ((Get-ScheduledTask -TaskPath $d -TaskName $n).State -ne 'Disabled') { throw 'the task is still enabled' }";
pub const ENABLE: &str = "Enable-ScheduledTask -InputObject $t | Out-Null; if ((Get-ScheduledTask -TaskPath $d -TaskName $n).State -eq 'Disabled') { throw 'the task is still disabled' }";
pub const DELETE: &str = "Unregister-ScheduledTask -InputObject $t -Confirm:$false";
const EXPORT: &str = "Export-ScheduledTask -InputObject $t";
/// La définition arrive en base64 sur l'entrée : ni sa taille ni ses accents ne posent alors de problème. Sans `-Force`, une tâche
/// recréée entre-temps sous le même nom n'est pas écrasée.
const REGISTER: &str = "$x = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())); Register-ScheduledTask -TaskPath $d -TaskName $n -Xml $x | Out-Null";

fn act(host: &dyn Host, path: &str, body: &str, stdin: &str) -> Result<String, String> {
    let script = format!(
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; try {{ [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false }} catch {{}}; \
try {{ $p = $env:MULTITOOL_TASK; $i = $p.LastIndexOf('\\') + 1; $d = $p.Substring(0, $i); $n = $p.Substring($i); {body} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
    );
    host.change("powershell", &["-NoProfile", "-NonInteractive", "-Command", &script], &[("MULTITOOL_TASK", path)], stdin)
}

/// Désactive, réactive ou supprime la tâche (`DISABLE`, `ENABLE`, `DELETE`).
pub fn change(host: &dyn Host, path: &str, action: &str) -> Result<(), String> {
    act(host, path, &format!("{FIND}{action}"), "").map(|_| ())
}

/// La définition XML complète, pour la sauvegarde ; vérifiée avant d'être acceptée.
pub fn export(host: &dyn Host, path: &str) -> Result<String, String> {
    let xml = act(host, path, &format!("{FIND}{EXPORT}"), "")?.trim_start_matches('\u{feff}').trim().to_string();
    parse_task(host, path, &xml)?;
    if !xml.contains("<Actions") {
        return Err(tr("définition incomplète", "incomplete definition").into());
    }
    Ok(xml)
}

pub fn register(host: &dyn Host, path: &str, xml: &str) -> Result<(), String> {
    act(host, path, REGISTER, &backup::encode(xml.as_bytes())).map(|_| ())
}

const MARK_TASK: &str = "@@TASK ";
const MARK_END: &str = "@@END";

/// Une tâche de plus de 1 Mio de XML est ignorée (aucune tâche réelle n'en approche).
const MAX_XML: usize = 1024 * 1024;

/// Profondeur maximale d'éléments XML suivie.
const MAX_DEPTH: usize = 40;

pub fn collect(host: &dyn Host, inv: &mut Inventory) {
    let Some(output) = host.run("powershell", &["-NoProfile", "-NonInteractive", "-Command", SCRIPT]) else { return };
    let (tasks, unreadable) = parse_dump(host, &output);
    if tasks.is_empty() && unreadable.is_empty() {
        return;
    }
    inv.read.insert(Source::Windows);
    inv.tasks.extend(tasks);
    if !unreadable.is_empty() {
        let shown: Vec<&str> = unreadable.iter().take(3).map(String::as_str).collect();
        let more = if unreadable.len() > 3 { "…" } else { "" };
        inv.unreadable.push((
            tr("Planificateur Windows", "Windows Task Scheduler").to_string(),
            tf!("{} tâche(s) illisible(s) avec vos droits, par exemple : {}{more}", "{} task(s) unreadable with your rights, for example: {}{more}", unreadable.len(), shown.join(", ")),
        ));
    }
}

/// Découpe la sortie du script et lit chaque définition. Renvoie les tâches, et les noms de celles qu'on n'a pas pu lire.
pub fn parse_dump(host: &dyn Host, output: &str) -> (Vec<Task>, Vec<String>) {
    let (mut tasks, mut unreadable) = (Vec::new(), Vec::new());
    let mut current: Option<(String, String)> = None;
    for line in output.trim_start_matches('\u{feff}').lines() {
        if let Some(name) = line.strip_prefix(MARK_TASK) {
            current = Some((name.trim().to_string(), String::new()));
        } else if line.trim() == MARK_END {
            if let Some((name, xml)) = current.take() {
                if xml.trim().is_empty() {
                    unreadable.push(name);
                } else {
                    match parse_task(host, &name, &xml) {
                        Ok(task) => tasks.push(task),
                        Err(_) => unreadable.push(name),
                    }
                }
            }
        } else if let Some((_, xml)) = current.as_mut() {
            if xml.len() < MAX_XML {
                xml.push_str(line);
                xml.push('\n');
            }
        }
    }
    (tasks, unreadable)
}

#[derive(Default)]
struct Trigger {
    kind: String,
    disabled: bool,
    start: String,
    interval: String,
    days: String,
    weeks: String,
    weekdays: Vec<String>,
    monthly: bool,
    delay: String,
    user: String,
    state: String,
}

enum Action {
    Exec { command: String, arguments: String },
    Com(String),
    Other(String),
}

#[derive(Default)]
struct Raw {
    triggers: Vec<Trigger>,
    actions: Vec<Action>,
    user_id: String,
    group_id: String,
    run_level: String,
    disabled: bool,
    hidden: bool,
}

fn truthy(text: &str) -> bool {
    matches!(text.trim().to_ascii_lowercase().as_str(), "true" | "1")
}

fn predefined_entity(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

/// Un élément s'ouvre : à ce niveau naissent les déclencheurs, les actions et les jours de la semaine.
fn on_start(path: &[String], raw: &mut Raw) {
    match (path.len(), path.get(1).map(String::as_str)) {
        (3, Some("Triggers")) => raw.triggers.push(Trigger { kind: path[2].clone(), ..Trigger::default() }),
        (3, Some("Actions")) => raw.actions.push(match path[2].as_str() {
            "Exec" => Action::Exec { command: String::new(), arguments: String::new() },
            "ComHandler" => Action::Com(String::new()),
            other => Action::Other(other.to_string()),
        }),
        (4, Some("Triggers")) if path[3].starts_with("ScheduleByMonth") => {
            if let Some(t) = raw.triggers.last_mut() {
                t.monthly = true;
            }
        }
        (6, Some("Triggers")) if path[3] == "ScheduleByWeek" && path[4] == "DaysOfWeek" => {
            if let Some(t) = raw.triggers.last_mut() {
                t.weekdays.push(path[5].clone());
            }
        }
        _ => {}
    }
}

/// Un élément se ferme : on en connaît le texte.
fn on_end(path: &[String], text: &str, raw: &mut Raw) {
    let text = text.trim();
    let tail: Vec<&str> = path.iter().skip(1).map(String::as_str).collect();
    match tail.as_slice() {
        ["Triggers", _, field] => {
            if let Some(t) = raw.triggers.last_mut() {
                match *field {
                    "StartBoundary" => t.start = text.into(),
                    "Enabled" => t.disabled = !truthy(text),
                    "Delay" => t.delay = text.into(),
                    "UserId" => t.user = text.into(),
                    "StateChange" => t.state = text.into(),
                    _ => {}
                }
            }
        }
        ["Triggers", _, "Repetition", "Interval"] => set(raw.triggers.last_mut().map(|t| &mut t.interval), text),
        ["Triggers", _, "ScheduleByDay", "DaysInterval"] => set(raw.triggers.last_mut().map(|t| &mut t.days), text),
        ["Triggers", _, "ScheduleByWeek", "WeeksInterval"] => set(raw.triggers.last_mut().map(|t| &mut t.weeks), text),
        ["Principals", "Principal", field] => match *field {
            "UserId" => set(Some(&mut raw.user_id), text),
            "GroupId" => set(Some(&mut raw.group_id), text),
            "RunLevel" => set(Some(&mut raw.run_level), text),
            _ => {}
        },
        ["Settings", "Enabled"] => raw.disabled = !truthy(text),
        ["Settings", "Hidden"] => raw.hidden = truthy(text),
        ["Actions", "Exec", field] => {
            if let Some(Action::Exec { command, arguments }) = raw.actions.last_mut() {
                match *field {
                    "Command" => *command = text.into(),
                    "Arguments" => *arguments = text.into(),
                    _ => {}
                }
            }
        }
        ["Actions", "ComHandler", "ClassId"] => {
            if let Some(Action::Com(class)) = raw.actions.last_mut() {
                *class = text.into();
            }
        }
        _ => {}
    }
}

/// Premier texte non vide rencontré : un second `Principal` ne remplace pas le premier.
fn set(target: Option<&mut String>, text: &str) {
    if let Some(target) = target {
        if target.is_empty() {
            *target = text.to_string();
        }
    }
}

fn local_name(start: &BytesStart) -> String {
    let local = start.local_name();
    let name: &str = local.as_ref();
    name.to_string()
}

fn read_raw(xml: &str) -> Result<Raw, String> {
    let mut reader = Reader::from_str(xml.trim_start_matches('\u{feff}'));
    let mut raw = Raw::default();
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    loop {
        let event = reader.read_event().map_err(|e| e.to_string())?;
        match event {
            Event::Eof => break,
            Event::Start(_) | Event::Empty(_) if path.len() >= MAX_DEPTH => return Err("XML trop profond".into()),
            Event::Start(start) => {
                path.push(local_name(&start));
                text.clear();
                on_start(&path, &mut raw);
            }
            Event::Empty(start) => {
                path.push(local_name(&start));
                on_start(&path, &mut raw);
                on_end(&path, "", &mut raw);
                path.pop();
                text.clear();
            }
            Event::End(_) => {
                on_end(&path, &text, &mut raw);
                path.pop();
                text.clear();
            }
            Event::Text(content) => text.push_str(&content.xml10_content()),
            Event::CData(content) => text.push_str(&content.xml10_content()),
            Event::GeneralRef(reference) => {
                let resolved = match reference.resolve_char_ref().map_err(|e| e.to_string())? {
                    Some(c) => Some(c),
                    None => predefined_entity(&reference.xml10_content()),
                };
                text.push(resolved.unwrap_or('\u{fffd}'));
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) => {}
        }
    }
    if !path.is_empty() {
        return Err("XML incomplet".into());
    }
    Ok(raw)
}

/// Lit la définition XML d'une tâche.
pub fn parse_task(host: &dyn Host, name: &str, xml: &str) -> Result<Task, String> {
    let raw = read_raw(xml)?;
    let mut task = Task::new(Source::Windows, name);
    task.handle = Some(Handle::Windows { path: name.to_string() });
    task.when = describe_triggers(&raw.triggers);
    task.enabled = Some(!raw.disabled);
    let identity = if raw.user_id.is_empty() { &raw.group_id } else { &raw.user_id };
    task.privileged = is_system(identity);
    task.account = account_name(identity);
    if raw.run_level == "HighestAvailable" && !task.privileged {
        task.notes.push(tr("demande les droits les plus élevés du compte", "asks for the highest rights of the account").to_string());
    }
    if raw.hidden {
        task.notes.push(tr("tâche marquée « masquée » dans le Planificateur", "task marked “hidden” in the Task Scheduler").to_string());
    }
    let mut shown: Vec<String> = Vec::new();
    for action in &raw.actions {
        match action {
            Action::Exec { command, arguments } => {
                let line = format!("{command} {arguments}").trim().to_string();
                if !line.is_empty() {
                    task.commands.push(line.clone());
                    shown.push(line);
                }
            }
            Action::Com(class) => shown.push(tf!("composant COM {class}", "COM component {class}")),
            Action::Other(kind) => shown.push(kind.clone()),
        }
    }
    task.command = match (shown.first(), shown.len()) {
        (Some(first), 1) => first.clone(),
        (Some(first), n) => tf!("{first} (+{} autre(s) action(s))", "{first} (+{} more action(s))", n - 1),
        (None, _) => String::new(),
    };
    if let Some(program) = task.commands.iter().flat_map(|c| cmdline::programs(c)).find(|p| !p.contains('%') && p.chars().nth(1) == Some(':') && host.exists(p) == Some(false)) {
        task.notes.push(tf!("programme introuvable : {program}", "program not found: {program}"));
    }
    Ok(task)
}

/// Comptes reconnus : `SYSTEM`, `LOCAL SYSTEM`, `NT AUTHORITY\SYSTEM` ou son identifiant S-1-5-18.
fn is_system(identity: &str) -> bool {
    matches!(identity.to_ascii_uppercase().as_str(), "S-1-5-18" | "SYSTEM" | "LOCAL SYSTEM" | "LOCALSYSTEM" | "NT AUTHORITY\\SYSTEM")
}

/// Nom lisible des comptes intégrés (identifiants bien connus de Windows) ; les autres sont montrés tels quels.
fn account_name(identity: &str) -> String {
    match identity {
        "S-1-5-18" => "SYSTEM".into(),
        "S-1-5-19" => "LOCAL SERVICE".into(),
        "S-1-5-20" => "NETWORK SERVICE".into(),
        "S-1-5-32-544" => tr("Administrateurs (groupe)", "Administrators (group)").into(),
        other => other.to_string(),
    }
}

fn describe_triggers(triggers: &[Trigger]) -> String {
    let active: Vec<String> = triggers.iter().filter(|t| !t.disabled).map(describe_trigger).collect();
    if active.is_empty() {
        return tr("aucun déclencheur actif (lancée à la demande)", "no active trigger (started on demand)").to_string();
    }
    active.join(" ; ")
}

/// Date `AAAA-MM-JJ` et heure `HH:MM` d'un `StartBoundary` (`2005-10-11T13:21:17-08:00`), sans conversion de fuseau.
fn date_time(start: &str) -> Option<(String, String)> {
    let (date, time) = start.split_once('T')?;
    if !date.is_ascii() || !time.is_char_boundary(5.min(time.len())) || !time.get(..5)?.is_ascii() {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let ok_date = date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-' && digits(&date[..4]) && digits(&date[5..7]) && digits(&date[8..]);
    let hm = time.get(..5)?;
    let ok_time = hm.as_bytes()[2] == b':' && digits(&hm[..2]) && digits(&hm[3..]);
    (ok_date && ok_time).then(|| (date.to_string(), hm.to_string()))
}

/// Durée ISO 8601 (`PT5M`, `P1D`, `PT1H30M`) en clair ; `None` si elle n'a pas cette forme.
pub fn duration(text: &str) -> Option<String> {
    let body = text.trim().strip_prefix('P')?;
    let (mut parts, mut number, mut in_time) = (Vec::new(), String::new(), false);
    for c in body.chars() {
        match c {
            'T' if number.is_empty() => in_time = true,
            '0'..='9' => number.push(c),
            unit => {
                let n: u64 = number.parse().ok()?;
                number.clear();
                let label = match (unit, in_time) {
                    ('Y', false) => tf!("{n} an(s)", "{n} year(s)"),
                    ('M', false) => tf!("{n} mois", "{n} month(s)"),
                    ('W', false) => tf!("{n} semaine(s)", "{n} week(s)"),
                    ('D', false) => tf!("{n} j", "{n} d"),
                    ('H', true) => format!("{n} h"),
                    ('M', true) => format!("{n} min"),
                    ('S', true) => format!("{n} s"),
                    _ => return None,
                };
                parts.push(label);
            }
        }
    }
    (number.is_empty() && !parts.is_empty()).then(|| parts.join(" "))
}

fn after_delay(delay: &str) -> String {
    if delay.is_empty() {
        return String::new();
    }
    let shown = duration(delay).unwrap_or_else(|| delay.to_string());
    tf!(", après un délai de {shown}", ", after a delay of {shown}")
}

fn day_name(element: &str) -> String {
    let (fr, en) = match element {
        "Monday" => ("lundi", "Monday"),
        "Tuesday" => ("mardi", "Tuesday"),
        "Wednesday" => ("mercredi", "Wednesday"),
        "Thursday" => ("jeudi", "Thursday"),
        "Friday" => ("vendredi", "Friday"),
        "Saturday" => ("samedi", "Saturday"),
        "Sunday" => ("dimanche", "Sunday"),
        other => return other.to_string(),
    };
    tr(fr, en).to_string()
}

fn describe_trigger(t: &Trigger) -> String {
    let at = date_time(&t.start);
    let clock = at.as_ref().map(|(_, h)| h.as_str()).unwrap_or("?");
    let main = match t.kind.as_str() {
        "TimeTrigger" => match &at {
            Some((date, hour)) => tf!("une fois, le {date} à {hour}", "once, on {date} at {hour}"),
            None => tr("une fois", "once").to_string(),
        },
        "CalendarTrigger" if !t.days.is_empty() || (t.weeks.is_empty() && t.weekdays.is_empty() && !t.monthly) => {
            let n = t.days.parse::<u64>().unwrap_or(1);
            if n <= 1 {
                tf!("tous les jours à {clock}", "every day at {clock}")
            } else {
                tf!("tous les {n} jours à {clock}", "every {n} days at {clock}")
            }
        }
        "CalendarTrigger" if t.monthly => tf!("chaque mois, à {clock}", "every month, at {clock}"),
        "CalendarTrigger" => {
            let days = t.weekdays.iter().map(|d| day_name(d)).collect::<Vec<_>>().join(", ");
            match t.weeks.parse::<u64>().unwrap_or(1) {
                0 | 1 => tf!("chaque semaine ({days}), à {clock}", "every week ({days}), at {clock}"),
                n => tf!("toutes les {n} semaines ({days}), à {clock}", "every {n} weeks ({days}), at {clock}"),
            }
        }
        "BootTrigger" => format!("{}{}", tr("au démarrage de Windows", "when Windows starts"), after_delay(&t.delay)),
        "LogonTrigger" if t.user.is_empty() => format!("{}{}", tr("à l'ouverture d'une session", "when someone signs in"), after_delay(&t.delay)),
        "LogonTrigger" => {
            let user = &t.user;
            format!("{}{}", tf!("à l'ouverture de la session de {user}", "when {user} signs in"), after_delay(&t.delay))
        }
        "IdleTrigger" => tr("quand l'ordinateur est inactif", "when the computer is idle").to_string(),
        "EventTrigger" => tr("à l'apparition d'un événement du journal Windows", "when a Windows log event appears").to_string(),
        "RegistrationTrigger" => tr("à l'enregistrement de la tâche", "when the task is registered").to_string(),
        "SessionStateChangeTrigger" if t.state.is_empty() => tr("à un changement d'état de la session", "when the session state changes").to_string(),
        "SessionStateChangeTrigger" => {
            let state = &t.state;
            tf!("à un changement d'état de la session ({state})", "when the session state changes ({state})")
        }
        other => other.to_string(),
    };
    if t.interval.is_empty() {
        return main;
    }
    let every = duration(&t.interval).unwrap_or_else(|| t.interval.clone());
    tf!("{main}, puis toutes les {every}", "{main}, then every {every}")
}
