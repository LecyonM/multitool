//! Tests des changements : désactiver, réactiver, supprimer, restaurer. Tout se passe dans un dossier temporaire qui joue le rôle du
//! système ; seuls les essais « réels », lancés sur les machines jetables de GitHub (`MULTITOOL_REAL_TASKS=1`), créent une vraie tâche.

use std::fs;

use multitool_core::{with_lang, Input, Lang, Output, Utility, UtilityError};

use super::change::{edit_table, insert_line, Change, Handle, OFF};
use super::host::fake::FakeHost;
use super::host::{FsHost, Host, Os};
use super::tests::Dir;
#[cfg(windows)]
use super::winsched;
use super::{backup, collect, ScheduledTasks};

const TABLE: &str = "# ma table\nMAILTO=demo\n0 3 * * * /usr/bin/backup\n\n*/5 * * * * /usr/bin/ping\n0 3 * * * /usr/bin/backup\n";
const SPOOL: &str = "var/spool/cron/crontabs/demo";

struct Bench {
    dir: Dir,
    tool: ScheduledTasks,
}

impl Bench {
    fn new(name: &str) -> Self {
        let dir = Dir::new(&format!("change-{name}"));
        let tool = ScheduledTasks { host: Box::new(FsHost::fixture(dir.path().to_path_buf())) };
        Self { dir, tool }
    }

    fn put(self, path: &str, text: &str) -> Self {
        self.dir.put(path, text);
        self
    }

    fn text(&self, path: &str) -> String {
        fs::read_to_string(self.dir.path().join(path)).unwrap()
    }

    fn exists(&self, path: &str) -> bool {
        self.dir.path().join(path).exists()
    }

    /// Coche les tâches dont le nom ou la commande contient `needle`, puis clique sur le bouton.
    fn act(&self, action: &str, needle: &str) -> Output {
        self.press(action, &self.keys(needle)).unwrap()
    }

    fn press(&self, action: &str, keys: &[String]) -> Result<Output, UtilityError> {
        self.tool.result_action(action, keys, "", &everything(), &|_| {})
    }

    fn keys(&self, needle: &str) -> Vec<String> {
        let rows = self.tool.run(&everything()).unwrap().selection.unwrap().rows;
        let keys: Vec<String> = rows.into_iter().filter(|r| r.cells[1].contains(needle) || r.cells[3].contains(needle)).map(|r| r.key).collect();
        assert!(!keys.is_empty(), "aucune tâche pour {needle}");
        keys
    }

    fn state(&self, needle: &str) -> Vec<String> {
        let rows = self.tool.run(&everything()).unwrap().selection.unwrap().rows;
        rows.into_iter().filter(|r| r.cells[1].contains(needle) || r.cells[3].contains(needle)).map(|r| r.cells[5].clone()).collect()
    }

    fn backups(&self) -> usize {
        fs::read_dir(self.dir.path().join("deleted-tasks")).map_or(0, |d| d.count())
    }
}

fn everything() -> Input {
    Input::new().with("hide_builtin", false).with("only_flagged", false).with("show_deleted", true)
}

#[test]
fn a_table_is_edited_line_by_line_and_the_rest_is_untouched() {
    let raw = "0 3 * * * /usr/bin/backup";
    let (off, line) = edit_table(TABLE, raw, 1, Change::Disable).unwrap();
    assert_eq!(line, 5);
    assert_eq!(off, TABLE.strip_suffix("0 3 * * * /usr/bin/backup\n").unwrap().to_string() + "#multitool-off 0 3 * * * /usr/bin/backup\n");
    let (on, _) = edit_table(&off, &format!("{OFF}{raw}"), 0, Change::Enable).unwrap();
    assert_eq!(on, TABLE);
    let (gone, line) = edit_table(TABLE, raw, 0, Change::Delete).unwrap();
    assert_eq!((gone.matches(raw).count(), line), (1, 2));
    assert_eq!(insert_line(&gone, raw, line), TABLE);
    assert_eq!(edit_table(TABLE, raw, 2, Change::Delete), None, "il n'y en a que deux");
    assert_eq!(edit_table(TABLE, "0 4 * * * x", 0, Change::Delete), None);
    // Fins de ligne Windows, et dernière ligne sans fin de ligne.
    assert_eq!(edit_table("a\r\nb", "a", 0, Change::Disable).unwrap().0, "#multitool-off a\r\nb");
    assert_eq!(edit_table("a\nb", "b", 0, Change::Delete).unwrap().0, "a\n");
    assert_eq!(insert_line("a", "b", 9), "a\nb\n");
    assert_eq!(insert_line("", "b", 3), "b\n");
}

#[test]
fn a_user_cron_line_is_disabled_then_enabled() {
    let bench = Bench::new("user").put(SPOOL, TABLE);
    let out = bench.act("disable", "/usr/bin/ping");
    assert!(out.text.starts_with("1 tâche(s) désactivée(s)."), "{}", out.text);
    assert_eq!(bench.text(SPOOL), TABLE.replace("*/5", "#multitool-off */5"));
    assert_eq!(bench.state("/usr/bin/ping"), ["Désactivé"]);
    assert_eq!(bench.state("/usr/bin/backup"), ["Actif", "Actif"]);
    assert!(bench.act("disable", "/usr/bin/ping").text.contains("déjà désactivée"));
    bench.act("enable", "/usr/bin/ping");
    assert_eq!(bench.text(SPOOL), TABLE);
    assert_eq!(bench.backups(), 0, "désactiver n'a pas besoin de sauvegarde");
}

#[test]
fn identical_lines_can_be_changed_together() {
    let bench = Bench::new("twins").put(SPOOL, TABLE);
    let out = bench.act("disable", "/usr/bin/backup");
    assert!(out.text.starts_with("2 tâche(s) désactivée(s)."), "{}", out.text);
    assert_eq!(bench.text(SPOOL).matches(OFF).count(), 2);
    bench.act("enable", "/usr/bin/backup");
    assert_eq!(bench.text(SPOOL), TABLE);
    bench.act("delete", "/usr/bin/backup");
    assert_eq!(bench.text(SPOOL), "# ma table\nMAILTO=demo\n\n*/5 * * * * /usr/bin/ping\n");
    let out = bench.act("enable", "/usr/bin/backup");
    assert!(out.text.starts_with("2 tâche(s) réactivée(s)"), "{}", out.text);
    assert_eq!(bench.text(SPOOL).lines().filter(|l| l.contains("backup")).count(), 2);
}

#[test]
fn a_system_cron_line_is_deleted_and_restored_at_its_place() {
    let table = "SHELL=/bin/sh\n0 1 * * * root /usr/bin/first\n0 2 * * * root /usr/bin/second\n0 3 * * * root /usr/bin/third\n";
    let bench = Bench::new("system").put("etc/cron.d/jobs", table);
    let out = bench.act("delete", "/usr/bin/second");
    assert!(out.text.contains("Une sauvegarde est gardée"), "{}", out.text);
    assert_eq!(bench.text("etc/cron.d/jobs"), table.replace("0 2 * * * root /usr/bin/second\n", ""));
    assert_eq!(bench.state("/usr/bin/second"), ["Supprimée"]);
    let last = bench.tool.run(&everything()).unwrap().selection.unwrap().rows.pop().unwrap();
    assert!(last.cells[6].contains("supprimée ici le") && last.cells[4] == "root", "{last:?}");
    assert!(bench.act("delete", "/usr/bin/second").text.contains("déjà supprimée"));
    bench.act("enable", "/usr/bin/second");
    assert_eq!(bench.text("etc/cron.d/jobs"), table);
    assert_eq!((bench.backups(), bench.state("/usr/bin/second")), (0, vec!["Actif".to_string()]));
}

#[test]
fn deleted_tasks_are_shown_only_when_asked_and_not_counted() {
    let bench = Bench::new("shown").put(SPOOL, TABLE);
    bench.act("delete", "/usr/bin/ping");
    let hidden = bench.tool.run(&Input::new()).unwrap();
    assert_eq!(hidden.selection.unwrap().rows.len(), 2);
    let shown = bench.tool.run(&everything()).unwrap();
    let value = |label: &str| shown.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
    assert_eq!(value("Tâches trouvées").as_deref(), Some("2"));
    assert_eq!(value("Supprimées ici, restaurables").as_deref(), Some("1"));
    assert_eq!(shown.selection.unwrap().rows.len(), 3);
}

#[test]
fn a_line_changed_since_the_display_is_left_alone() {
    let bench = Bench::new("stale").put(SPOOL, TABLE);
    let keys = bench.keys("/usr/bin/ping");
    let other = TABLE.replace("*/5", "*/10");
    let bench = bench.put(SPOOL, &other);
    for action in ["disable", "delete"] {
        let out = bench.press(action, &keys).unwrap();
        assert!(out.text.starts_with("0 tâche(s)") && out.text.contains("1 tâche(s) disparue(s) ou modifiée(s)"), "{}", out.text);
    }
    assert_eq!((bench.text(SPOOL), bench.backups()), (other, 0));
}

#[test]
fn a_file_that_is_not_utf8_is_not_rewritten() {
    let bench = Bench::new("latin1");
    let bytes = b"0 1 * * * root /usr/bin/caf\xe9\n0 2 * * * root /usr/bin/ok\n";
    bench.dir.put("etc/crontab", "");
    fs::write(bench.dir.path().join("etc/crontab"), bytes).unwrap();
    let out = bench.act("delete", "/usr/bin/ok");
    assert!(out.text.contains("pas en UTF-8"), "{}", out.text);
    assert_eq!(fs::read(bench.dir.path().join("etc/crontab")).unwrap(), bytes);
    assert_eq!(bench.backups(), 0);
}

#[cfg(unix)]
#[test]
fn periodic_scripts_lose_and_regain_their_executable_bit() {
    use std::os::unix::fs::PermissionsExt;
    let bench = Bench::new("script").put("etc/cron.daily/tidy", "#!/bin/sh\necho \u{e9}\n");
    let path = bench.dir.path().join("etc/cron.daily/tidy");
    let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o754)).unwrap();
    bench.act("disable", "tidy");
    assert_eq!((mode(), bench.state("tidy")), (0o644, vec!["Désactivé".to_string()]));
    bench.act("enable", "tidy");
    assert_eq!(mode(), 0o755);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
    bench.act("delete", "tidy");
    assert!(!path.exists());
    let private = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let store = bench.dir.path().join("deleted-tasks");
    assert_eq!((private(&store), private(&fs::read_dir(&store).unwrap().next().unwrap().unwrap().path())), (0o700, 0o600));
    bench.act("enable", "tidy");
    assert_eq!((mode(), bench.text("etc/cron.daily/tidy")), (0o750, "#!/bin/sh\necho \u{e9}\n".to_string()));
}

#[cfg(unix)]
#[test]
fn a_link_is_never_followed() {
    use std::os::unix::fs::PermissionsExt;
    let bench = Bench::new("link").put("usr/bin/tool", "#!/bin/sh\n");
    let target = bench.dir.path().join("usr/bin/tool");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(bench.dir.path().join("etc/cron.daily")).unwrap();
    let link = bench.dir.path().join("etc/cron.daily/tool");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    for action in ["disable", "delete"] {
        assert!(bench.act(action, "cron.daily/tool").text.contains("est un lien"));
    }
    assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(fs::symlink_metadata(&link).is_ok());
}

#[cfg(unix)]
#[test]
fn a_restore_never_overwrites_a_file_that_came_back() {
    let unit = "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n";
    let bench = Bench::new("back").put("etc/systemd/system/job.timer", unit).put("commands/systemctl", "job.timer enabled enabled\n");
    let key = |b: &Bench| b.keys("job.timer").into_iter().find(|k| k.contains("deleted")).unwrap();
    bench.act("delete", "job.timer");
    let deleted = key(&bench);
    let bench = bench.put("etc/systemd/system/job.timer", "[Timer]\nOnCalendar=weekly\n");
    let out = bench.press("enable", &[deleted]).unwrap();
    assert!(out.text.contains("existe déjà"), "{}", out.text);
    assert_eq!(bench.text("etc/systemd/system/job.timer"), "[Timer]\nOnCalendar=weekly\n");
    assert_eq!(bench.backups(), 1, "la sauvegarde reste tant que la restauration n'a pas réussi");
}

#[cfg(unix)]
#[test]
fn system_and_session_timers_are_switched_deleted_and_restored() {
    let unit = "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n";
    let home = "home/demo/.config/systemd/user";
    let bench = Bench::new("timers")
        .put("etc/systemd/system/job.timer", unit)
        .put("commands/systemctl", "job.timer enabled enabled\nother.timer enabled enabled\n")
        .put(&format!("{home}/sync.timer"), unit);
    assert_eq!(bench.state("sync.timer"), ["Désactivé"], "aucun lien n'active cette minuterie");
    for name in ["job.timer", "sync.timer"] {
        if name == "job.timer" {
            bench.act("disable", name);
            assert_eq!(bench.state(name), ["Désactivé"]);
        }
        let out = bench.act("enable", name);
        assert_eq!(bench.state(name), ["Actif"], "{}", out.text);
        bench.act("delete", name);
        assert_eq!(bench.state(name), ["Supprimée"]);
        bench.act("enable", name);
        assert_eq!(bench.state(name), ["Actif"], "{name} : restaurée et de nouveau activée");
    }
    assert_eq!((bench.text("etc/systemd/system/job.timer"), bench.text(&format!("{home}/sync.timer"))), (unit.to_string(), unit.to_string()));
    assert!(bench.text("commands/systemctl").contains("other.timer enabled"));
}

#[test]
fn a_package_timer_is_not_deleted_and_a_static_one_has_no_switch() {
    let bench = Bench::new("package").put("usr/lib/systemd/system/fstrim.timer", "[Timer]\nOnCalendar=weekly\n").put("commands/systemctl", "fstrim.timer static -\n");
    let out = bench.act("delete", "fstrim.timer");
    assert!(out.text.contains("vient d'un paquet installé"), "{}", out.text);
    assert!(bench.exists("usr/lib/systemd/system/fstrim.timer") && bench.backups() == 0);
    assert!(bench.act("disable", "fstrim.timer").text.contains("n'a pas d'interrupteur"));
}

#[test]
fn buttons_ask_before_acting_and_warn_about_sensitive_tasks() {
    let bench = Bench::new("buttons").put(SPOOL, TABLE).put("etc/crontab", "0 1 * * * root /usr/bin/job\n");
    let selection = bench.tool.run(&everything()).unwrap().selection.unwrap();
    let ids: Vec<&str> = selection.actions.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["disable", "enable", "delete", "refresh"]);
    assert!(selection.actions[0].confirm.is_some() && selection.actions[2].confirm.is_some() && selection.actions[2].danger);
    assert!(selection.actions[..3].iter().all(|a| a.min == 1));
    for row in &selection.rows {
        assert!(!row.checked && !row.key.is_empty());
        assert_eq!(row.warning.contains("tous les droits"), row.cells[4] == "root", "{row:?}");
    }
    assert!(matches!(bench.press("disable", &[]), Err(UtilityError::InvalidInput(_))));
    assert!(matches!(bench.press("explode", &["x".into()]), Err(UtilityError::NotFound(_))));
    assert!(bench.press("refresh", &[]).is_ok());
    with_lang(Lang::En, || assert!(bench.act("delete", "/usr/bin/job").text.starts_with("1 task(s) deleted. A backup is kept")));
}

#[test]
fn a_backup_name_cannot_leave_its_folder() {
    let bench = Bench::new("names").put("secret.json", "{}");
    for name in ["../secret.json", "secret.json", ".json", "/etc/passwd", "1-1.json/../../secret.json"] {
        assert!(backup::load(bench.tool.host.as_ref(), name).is_err(), "{name}");
        backup::forget(bench.tool.host.as_ref(), name);
    }
    assert!(bench.exists("secret.json"));
}

// ------------------------------------------------------------------------------------------------------------- Windows

const XML: &str = "<Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\\x.exe</Command></Exec></Actions></Task>";

fn windows(name: &str, dir: &Dir, answers: Vec<Result<String, String>>) -> (FakeHost, String) {
    let mut host = FakeHost::new(Os::Windows).command("powershell", &format!("@@TASK {name}\n{XML}\n@@END\n"));
    host.store = dir.path().join("store");
    host.answers = answers.into();
    (host, Handle::Windows { path: name.into() }.key())
}

#[test]
fn a_windows_task_name_is_never_part_of_the_script() {
    let dir = Dir::new("change-win");
    let name = "\\Perso\\l'été; Remove-Item 'C:\\' \u{2019} $(calc)";
    let (host, key) = windows(name, &dir, vec![Ok(XML.into()), Ok(String::new())]);
    let host: &'static FakeHost = Box::leak(Box::new(host));
    let task = collect(host).tasks.remove(0);
    assert_eq!(task.handle.as_ref().unwrap().key(), key);
    super::change::apply(host, &task, Change::Delete, 5).unwrap();
    let asked = host.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    for call in &asked {
        assert!(!call.args.concat().contains("Remove-Item") && !call.args.concat().contains("calc"));
        assert_eq!(call.env, vec![("MULTITOOL_TASK".to_string(), name.to_string())]);
    }
    assert!(asked[0].args[3].contains("Export-ScheduledTask") && asked[1].args[3].contains("Unregister-ScheduledTask"), "sauvegarde d'abord");
    // Restauration : la définition repart telle quelle.
    host.answers.lock().unwrap().push(Ok(String::new()));
    let deleted = backup::list(host).remove(0);
    super::change::apply(host, &deleted, Change::Enable, 6).unwrap();
    let last = host.asked.lock().unwrap().last().unwrap().clone();
    assert_eq!(backup::decode(&last.stdin).unwrap(), XML.as_bytes());
    assert!(last.args[3].contains("Register-ScheduledTask") && !last.args[3].contains("-Force"));
    assert!(backup::list(host).is_empty());
}

#[test]
fn a_windows_deletion_stops_at_the_first_problem() {
    for (answers, expected) in [
        (vec![Ok("<Task></Task>".to_string())], "définition incomplète"),
        (vec![Err("Access is denied.".to_string())], "relancez Multitool en administrateur"),
        (vec![Ok(XML.to_string()), Err("Accès refusé.".to_string())], "relancez Multitool en administrateur"),
    ] {
        let dir = Dir::new("change-win-stop");
        let calls = answers.len();
        let (host, _) = windows("\\Job", &dir, answers);
        let task = collect(&host).tasks.remove(0);
        let error = super::change::apply(&host, &task, Change::Delete, 5).unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert_eq!(host.asked.lock().unwrap().len(), calls);
        assert!(backup::list(&host).is_empty(), "pas de sauvegarde d'une tâche toujours là");
    }
}

/// `-TaskName` prend `[1]`, `*` et `?` pour des jokers : une tâche se cherche toujours par égalité.
#[test]
fn windows_scripts_never_look_a_task_up_with_wildcards() {
    use super::winsched::{DELETE, DISABLE, ENABLE};
    for script in [DISABLE, ENABLE, DELETE] {
        assert!(!script.contains("-TaskName"), "{script}");
    }
}

#[test]
fn built_in_windows_tasks_can_only_be_disabled() {
    let dir = Dir::new("change-win-builtin");
    let (host, _) = windows("\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", &dir, vec![Ok(String::new())]);
    let task = collect(&host).tasks.remove(0);
    assert!(super::change::apply(&host, &task, Change::Delete, 5).unwrap_err().contains("intégrée à Windows"));
    super::change::apply(&host, &task, Change::Disable, 5).unwrap();
    assert!(host.asked.lock().unwrap()[0].args[3].contains("Disable-ScheduledTask"));
}

#[test]
fn a_system_that_refuses_changes_loses_nothing() {
    let host = FakeHost::new(Os::Linux).file("/etc/crontab", "0 1 * * * root /usr/bin/job\n");
    let task = collect(&host).tasks.remove(0);
    for change in [Change::Disable, Change::Delete] {
        assert!(super::change::apply(&host, &task, change, 5).unwrap_err().contains("modification impossible"));
    }
}

// ------------------------------------------------------------------------------------------------- essais sur un vrai système

/// Vrai seulement sur les machines de test de GitHub, neuves à chaque fois (voir `.github/workflows/build.yml`).
fn real_tasks_allowed() -> bool {
    std::env::var("MULTITOOL_REAL_TASKS").is_ok_and(|v| v == "1")
}

/// Le vrai système, avec les sauvegardes dans le dossier du test.
struct Real(FsHost, Dir);

macro_rules! forward {
    ($($name:ident($($arg:ident: $kind:ty),*) -> $out:ty;)*) => { $(fn $name(&self, $($arg: $kind),*) -> $out { self.0.$name($($arg),*) })* };
}

impl Host for Real {
    forward! {
        os() -> Os;
        read(path: &str) -> Option<String>;
        list(dir: &str) -> super::host::Listing;
        is_executable(path: &str) -> Option<bool>;
        exists(path: &str) -> Option<bool>;
        home() -> Option<String>;
        user() -> Option<String>;
        run(program: &str, args: &[&str]) -> Option<String>;
        change(program: &str, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Result<String, String>;
        read_exact(path: &str) -> Result<Vec<u8>, String>;
        replace(path: &str, bytes: &[u8]) -> Result<(), String>;
        create(path: &str, bytes: &[u8], mode: u32) -> Result<(), String>;
        mode(path: &str) -> Result<u32, String>;
        set_mode(path: &str, mode: u32) -> Result<(), String>;
        remove(path: &str) -> Result<(), String>;
    }
    fn store(&self) -> std::path::PathBuf {
        self.1.path().join("store")
    }
}

/// Le tour complet sur une vraie tâche : désactivée, réactivée, supprimée, restaurée.
fn round_trip(host: &dyn Host, needle: &str) {
    let find = || collect(host).tasks.into_iter().find(|t| t.name.contains(needle) || t.command.contains(needle));
    let state = |expected: Option<bool>| assert_eq!(find().and_then(|t| t.enabled), expected);
    let act = |change| super::change::apply(host, &find().unwrap(), change, 5).unwrap();
    state(Some(true));
    let before = find();
    act(Change::Disable);
    state(Some(false));
    act(Change::Enable);
    state(Some(true));
    act(Change::Delete);
    assert!(find().is_none());
    super::change::apply(host, &backup::list(host).remove(0), Change::Enable, 6).unwrap();
    assert_eq!(find(), before);
    assert!(backup::list(host).is_empty());
}

#[cfg(windows)]
#[test]
fn a_real_windows_task_survives_the_round_trip() {
    if !real_tasks_allowed() {
        return;
    }
    let host = Real(FsHost::real(), Dir::new("change-real"));
    let path = "\\Multitool essai\\l'été [1] d'essai";
    let command = "C:\\Windows\\System32\\whoami.exe";
    let xml = format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers><CalendarTrigger><StartBoundary>2030-01-01T03:00:00</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>");
    winsched::register(&host, path, &xml).unwrap();
    round_trip(&host, "[1] d'essai");
    winsched::change(&host, path, winsched::DELETE).unwrap();
    assert!(winsched::change(&host, path, winsched::DISABLE).unwrap_err().contains("task not found"));
}

#[cfg(target_os = "linux")]
#[test]
fn a_real_crontab_survives_the_round_trip() {
    if !real_tasks_allowed() {
        return;
    }
    let host = Real(FsHost::real(), Dir::new("change-real"));
    let before = host.change("crontab", &["-l"], &[("LC_ALL", "C")], "").unwrap_or_default();
    host.change("crontab", &["-"], &[], &format!("{before}# essai\n17 3 * * * /bin/true multitool-essai\n18 3 * * * /bin/true autre\n")).unwrap();
    round_trip(&host, "multitool-essai");
    let after = host.change("crontab", &["-l"], &[("LC_ALL", "C")], "").unwrap();
    assert!(after.ends_with("# essai\n17 3 * * * /bin/true multitool-essai\n18 3 * * * /bin/true autre\n"), "{after}");
    host.change("crontab", &["-"], &[], &before).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_real_session_timer_survives_the_round_trip() {
    if !real_tasks_allowed() {
        return;
    }
    let host = Real(FsHost::real(), Dir::new("change-real-timer"));
    if let Err(error) = host.change("systemctl", &["--user", "daemon-reload"], &[], "") {
        eprintln!("ESSAI NON FAIT : pas de systemd de session ici ({error})");
        return;
    }
    let units = std::path::PathBuf::from(host.home().unwrap()).join(".config/systemd/user");
    fs::create_dir_all(&units).unwrap();
    let (timer, service) = (units.join("multitool-essai.timer"), units.join("multitool-essai.service"));
    fs::write(&service, "[Service]\nType=oneshot\nExecStart=/bin/true\n").unwrap();
    fs::write(&timer, "[Timer]\nOnCalendar=2099-01-01\n[Install]\nWantedBy=timers.target\n").unwrap();
    for args in [&["--user", "daemon-reload"][..], &["--user", "enable", "--now", "multitool-essai.timer"]] {
        host.change("systemctl", args, &[], "").unwrap();
    }
    round_trip(&host, "multitool-essai.timer");
    let task = collect(&host).tasks.into_iter().find(|t| t.name == "multitool-essai.timer").unwrap();
    super::change::apply(&host, &task, Change::Delete, 7).unwrap();
    fs::remove_file(service).unwrap();
    eprintln!("essai fait avec le systemd de la session");
}
