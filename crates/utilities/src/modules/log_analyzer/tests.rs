//! Tests de « Analyseur de journaux » : lecture (texte, gzip, lignes énormes), dates, journaux web et SSH, détection du type, résultats chiffrés.
//! Les journaux sont fabriqués ici, avec des adresses de documentation (192.0.2.x, 198.51.100.x, 203.0.113.x, 2001:db8::) ; rien n'est envoyé.

use std::io::Write;
use std::path::PathBuf;

use flate2::write::GzEncoder;
use flate2::Compression;
use multitool_core::{with_lang, Input, Lang, Output, Utility};
use serde_json::json;

use super::analysis::{self, Analysis, Kind};
use super::counter::{Counter, Table};
use super::reader::{Lines, MAX_LINE};
use super::ssh::{self, Event, SshStats};
use super::timefmt::{civil_from_days, days_from_civil, format_local, hour_label, parse_web_time};
use super::view::{self, Limits};
use super::web::{self, client_of, probe_of, Client, Probe, WebStats};
use super::*;
use crate::modules::disk_tools::walk::testing::{put, scratch};

// ---------------------------------------------------------------------------------------------------------------------------
// Fabrication de journaux

fn web_line(ip: &str, time: &str, request: &str, status: u16, bytes: &str, agent: &str) -> String {
    format!("{ip} - - [{time}] \"{request}\" {status} {bytes} \"-\" \"{agent}\"")
}

const T0: &str = "26/Dec/2026:08:51:03 +0100";

fn get(ip: &str, path: &str, status: u16) -> String {
    web_line(ip, T0, &format!("GET {path} HTTP/1.1"), status, "512", "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0")
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn write_log(name: &str, lines: &[String]) -> PathBuf {
    let dir = scratch(name);
    let path = dir.join("journal.log");
    put(&path, (lines.join("\n") + "\n").as_bytes());
    path
}

fn run(path: &std::path::Path, extra: serde_json::Value) -> Result<Output, multitool_core::UtilityError> {
    let mut input = Input::new().with("file", json!(path.to_string_lossy()));
    if let Some(map) = extra.as_object() {
        for (k, v) in map {
            input = input.with(k, v.clone());
        }
    }
    LogAnalyzer.run(&input)
}

fn summary(output: &Output, label: &str) -> String {
    output.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_else(|| panic!("ligne « {label} » absente : {:?}", output.table))
}

fn grid_rows(output: &Output, section: &str) -> Vec<Vec<String>> {
    output.grid.as_ref().expect("tableau").rows.iter().filter(|r| r[0] == section).cloned().collect()
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lecture

#[test]
fn lines_handle_lf_crlf_and_a_missing_final_newline() {
    let dir = scratch("la-lines");
    let path = dir.join("a.log");
    put(&path, b"un\ndeux\r\ntrois\n\nquatre");
    let mut lines = Lines::open(&path).unwrap();
    let mut seen = Vec::new();
    while let Some(l) = lines.next_line().unwrap() {
        seen.push(String::from_utf8_lossy(l).into_owned());
    }
    assert_eq!(seen, ["un", "deux", "trois", "", "quatre"]);
    assert!(!lines.compressed);
    assert!((lines.fraction() - 1.0).abs() < 1e-9);
}

#[test]
fn an_empty_file_has_no_line() {
    let dir = scratch("la-empty");
    let path = dir.join("a.log");
    put(&path, b"");
    let mut lines = Lines::open(&path).unwrap();
    assert!(lines.next_line().unwrap().is_none());
    assert!((lines.fraction() - 1.0).abs() < 1e-9);
}

#[test]
fn a_gzip_file_is_read_through_its_content_not_its_name() {
    let dir = scratch("la-gz");
    let path = dir.join("plain-name.log");
    put(&path, &gzip(b"alpha\nbeta\n"));
    let mut lines = Lines::open(&path).unwrap();
    assert!(lines.compressed);
    assert_eq!(lines.next_line().unwrap().unwrap(), b"alpha");
    assert_eq!(lines.next_line().unwrap().unwrap(), b"beta");
    assert!(lines.next_line().unwrap().is_none());
    assert!((lines.fraction() - 1.0).abs() < 1e-9);
}

#[test]
fn several_gzip_members_are_read_as_one_stream() {
    let dir = scratch("la-gz-multi");
    let path = dir.join("a.gz");
    let mut data = gzip(b"un\n");
    data.extend(gzip(b"deux\n"));
    put(&path, &data);
    let mut lines = Lines::open(&path).unwrap();
    assert_eq!(lines.next_line().unwrap().unwrap(), b"un");
    assert_eq!(lines.next_line().unwrap().unwrap(), b"deux");
    assert!(lines.next_line().unwrap().is_none());
}

#[test]
fn a_huge_line_is_cut_and_counted_and_the_next_line_is_intact() {
    let dir = scratch("la-huge");
    let path = dir.join("a.log");
    let mut data = vec![b'x'; MAX_LINE * 3 + 17];
    data.extend_from_slice(b"\nsuite\n");
    put(&path, &data);
    let mut lines = Lines::open(&path).unwrap();
    assert_eq!(lines.next_line().unwrap().unwrap().len(), MAX_LINE);
    assert_eq!(lines.next_line().unwrap().unwrap(), b"suite");
    assert!(lines.next_line().unwrap().is_none());
    assert_eq!(lines.too_long, 1);
}

#[test]
fn a_line_of_exactly_the_maximum_length_is_not_reported_as_cut() {
    let dir = scratch("la-exact");
    let path = dir.join("a.log");
    let mut data = vec![b'y'; MAX_LINE];
    data.push(b'\n');
    put(&path, &data);
    let mut lines = Lines::open(&path).unwrap();
    assert_eq!(lines.next_line().unwrap().unwrap().len(), MAX_LINE);
    assert_eq!(lines.too_long, 0);
}

#[test]
fn a_corrupt_gzip_file_gives_an_error_message_not_a_panic() {
    let dir = scratch("la-badgz");
    let path = dir.join("a.log.gz");
    let mut data = gzip(&b"ligne\n".repeat(5000));
    let cut = data.len() / 2;
    data.truncate(cut);
    put(&path, &data);
    let input = Input::new().with("file", json!(path.to_string_lossy())).with("log_type", json!("web"));
    let err = LogAnalyzer.run(&input).unwrap_err();
    assert!(err.to_string().contains("Lecture interrompue"), "{err}");
}

#[test]
fn reading_stops_at_the_line_limit_and_says_so() {
    let lines: Vec<String> = (0..2500).map(|i| get("192.0.2.1", &format!("/p{i}"), 200)).collect();
    let path = write_log("la-limit", &lines);
    let out = run(&path, json!({"log_type": "web", "max_lines": 1000})).unwrap();
    assert_eq!(summary(&out, "Requêtes analysées"), "1000");
    assert!(out.text.contains("Lecture arrêtée après 1000 lignes"), "{}", out.text);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Dates

#[test]
fn the_civil_calendar_matches_known_days() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    assert_eq!(days_from_civil(2026, 12, 26), 20_813);
    assert_eq!(days_from_civil(1969, 12, 31), -1);
    // 2100 n'est pas bissextile, 2000 l'est.
    assert_eq!(days_from_civil(2100, 3, 1) - days_from_civil(2100, 2, 28), 1);
    assert_eq!(days_from_civil(2000, 3, 1) - days_from_civil(2000, 2, 28), 2);
}

#[test]
fn civil_dates_round_trip_over_four_centuries() {
    for days in (-40_000..60_000).step_by(7) {
        let (y, m, d) = civil_from_days(days);
        assert_eq!(days_from_civil(y, m, d), days, "{y}-{m}-{d}");
    }
}

#[test]
fn a_web_time_is_read_with_its_time_zone() {
    // Exemple de la documentation d'Apache : 10/Oct/2000:13:55:36 -0700 = 20:55:36 UTC.
    assert_eq!(parse_web_time(b"10/Oct/2000:13:55:36 -0700"), Some((971_211_336, -7 * 3600)));
    assert_eq!(parse_web_time(b"01/Jan/1970:01:00:00 +0100"), Some((0, 3600)));
    assert_eq!(parse_web_time(b"01/Jan/1970:05:30:00 +0530"), Some((0, 19_800)));
}

#[test]
fn malformed_web_times_are_refused() {
    for bad in ["10/Foo/2000:13:55:36 -0700", "32/Oct/2000:13:55:36 -0700", "10/Oct/2000:24:55:36 -0700", "10/Oct/2000:13:60:36 -0700", "10/Oct/2000:13:55:36 *0700", "10/Oct/2000:13:55:36 -0760", "10/Oct/2000 13:55:36 -0700", "00/Oct/2000:13:55:36 -0700", "10/Oct/2000:13:55:36 -1500", "", "x"] {
        assert_eq!(parse_web_time(bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn local_times_are_written_in_iso_order() {
    let (utc, offset) = parse_web_time(b"26/Dec/2026:08:51:03 +0100").unwrap();
    assert_eq!(format_local(utc + offset), "2026-12-26 08:51:03");
    assert_eq!(hour_label((utc + offset).div_euclid(3600)), "2026-12-26, 8 h");
    assert_eq!(format_local(-1), "1969-12-31 23:59:59");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Compteurs

#[test]
fn counters_rank_by_count_then_name() {
    let mut c = Counter::new();
    for k in ["b", "a", "c", "b", "c", "d"] {
        c.add(k);
    }
    assert_eq!(c.top(3), [("b", 2), ("c", 2), ("a", 1)]);
    assert_eq!(c.top(100).len(), 4);
    assert_eq!(c.get("zzz"), 0);
}

#[test]
fn a_full_counter_keeps_counting_known_keys_and_reports_the_overflow() {
    let mut c = Counter::with_cap(2);
    for k in ["a", "b", "c", "a", "d", "a"] {
        c.add(k);
    }
    assert_eq!(c.len(), 2);
    assert_eq!(c.get("a"), 3);
    assert_eq!(c.overflow, 2);
    assert_eq!(c.total(), 6);
}

#[test]
fn a_full_table_refuses_new_keys_but_keeps_updating_known_ones() {
    let mut t: Table<u64> = Table::with_cap(2);
    *t.entry("a").unwrap() += 1;
    *t.entry("b").unwrap() += 1;
    assert!(t.entry("c").is_none());
    *t.entry("a").unwrap() += 1;
    assert_eq!(t.get("a"), Some(&2));
    assert_eq!(t.len(), 2);
    assert_eq!(t.overflow, 1);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lignes web

#[test]
fn a_common_log_line_is_read() {
    let line = br#"192.0.2.7 frank alice [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326"#;
    let e = web::parse(line).unwrap();
    assert_eq!(e.ip, b"192.0.2.7");
    assert_eq!((e.method, e.target), (&b"GET"[..], &b"/apache_pb.gif"[..]));
    assert_eq!((e.status, e.bytes, e.time), (200, 2326, 971_211_336));
    assert!(e.well_formed);
    assert_eq!(e.agent, b"");
}

#[test]
fn a_combined_log_line_gives_the_agent_and_a_dash_means_no_bytes() {
    let line = br#"2001:db8::1 - - [26/Dec/2026:08:51:03 +0100] "POST /login HTTP/2.0" 302 - "https://exemple.test/" "curl/8.5.0""#;
    let e = web::parse(line).unwrap();
    assert_eq!(e.ip, b"2001:db8::1");
    assert_eq!(e.bytes, 0);
    assert_eq!(e.agent, b"curl/8.5.0");
    assert_eq!(e.method, b"POST");
}

#[test]
fn escaped_quotes_inside_the_agent_do_not_cut_it() {
    let line = br#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] "GET / HTTP/1.1" 200 5 "-" "Agent \"citation\" fin""#;
    let e = web::parse(line).unwrap();
    assert_eq!(e.agent, br#"Agent \"citation\" fin"#);
}

#[test]
fn a_path_with_spaces_keeps_all_of_it() {
    let line = br#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] "GET /mon dossier/a b.html HTTP/1.1" 404 10"#;
    let e = web::parse(line).unwrap();
    assert_eq!(e.target, b"/mon dossier/a b.html");
}

#[test]
fn a_request_that_is_not_http_is_kept_but_marked() {
    let line = b"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] \"\\x16\\x03\\x01\" 400 150";
    let e = web::parse(line).unwrap();
    assert!(!e.well_formed);
    assert_eq!(e.method, b"?");
    assert_eq!(e.status, 400);
    let empty = br#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] "-" 408 0"#;
    assert!(!web::parse(empty).unwrap().well_formed);
}

#[test]
fn lines_that_are_not_web_logs_are_refused() {
    for bad in [
        "",
        "bonjour",
        "Dec 26 08:51:03 srv sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
        r#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] "GET / HTTP/1.1" 999 5"#,
        r#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] "GET / HTTP/1.1" 20 5"#,
        r#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] "GET / HTTP/1.1" 200 abc"#,
        r#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] "GET / HTTP/1.1"#,
        r#"192.0.2.7 - - [not a date] "GET / HTTP/1.1" 200 5"#,
        r#"192.0.2.7 - - [26/Dec/2026:08:51:03 +0100] GET / HTTP/1.1 200 5"#,
    ] {
        assert!(web::parse(bad.as_bytes()).is_none(), "{bad}");
    }
    // Aucune panique sur des octets quelconques.
    let noise: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
    for chunk in noise.chunks(97) {
        let _ = web::parse(chunk);
    }
}

#[test]
fn probes_are_recognised_in_clear_and_encoded_form() {
    assert_eq!(probe_of(b"/.env"), Some(Probe::Secrets));
    assert_eq!(probe_of(b"/site/.git/config"), Some(Probe::Secrets));
    assert_eq!(probe_of(b"/wp-config.php.bak"), Some(Probe::Secrets));
    assert_eq!(probe_of(b"/phpMyAdmin/index.php"), Some(Probe::Admin));
    assert_eq!(probe_of(b"/actuator/health"), Some(Probe::Admin));
    assert_eq!(probe_of(b"/a/../../etc/passwd"), Some(Probe::Injection));
    assert_eq!(probe_of(b"/a/%2e%2e%2f%2e%2e%2fetc%2fpasswd"), Some(Probe::Injection));
    assert_eq!(probe_of(b"/search?q=1%20UNION%20SELECT%20password"), Some(Probe::Injection));
    assert_eq!(probe_of(b"/x?q=${jndi:ldap://exemple.test/a}"), Some(Probe::Injection));
    // Une injection dans un chemin d'administration reste une injection.
    assert_eq!(probe_of(b"/phpmyadmin/../../etc/passwd"), Some(Probe::Injection));
    for ordinary in ["/", "/index.html", "/blog/2026/mon-article", "/images/logo.png?v=3", "/environnement", "/api/users/12"] {
        assert_eq!(probe_of(ordinary.as_bytes()), None, "{ordinary}");
    }
}

#[test]
fn clients_are_sorted_by_their_identification() {
    assert!(client_of(b"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0") == Client::Browser);
    assert!(client_of(b"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)") == Client::Robot);
    assert!(client_of(b"curl/8.5.0") == Client::Tool);
    assert!(client_of(b"python-requests/2.31.0") == Client::Tool);
    assert!(client_of(b"-") == Client::Empty);
    assert!(client_of(b"") == Client::Empty);
    assert!(client_of(b"Quelque chose") == Client::Other);
}

#[test]
fn web_statistics_add_up() {
    let lines = [
        get("192.0.2.1", "/", 200),
        get("192.0.2.1", "/a?x=1", 200),
        get("192.0.2.1", "/a?x=2", 304),
        get("192.0.2.2", "/missing", 404),
        get("192.0.2.2", "/missing", 404),
        get("192.0.2.3", "/boom", 500),
        web_line("192.0.2.3", "26/Dec/2026:10:00:00 +0100", "GET /.env HTTP/1.1", 404, "10", "curl/8.5.0"),
    ];
    let mut stats = WebStats::new();
    for l in &lines {
        stats.add(&web::parse(l.as_bytes()).unwrap());
    }
    assert_eq!(stats.requests, 7);
    assert_eq!(stats.statuses[200], 2);
    assert_eq!(stats.statuses[404], 3);
    assert_eq!(stats.paths.get("/a"), 2, "les paramètres ne comptent pas");
    assert_eq!(stats.error_paths.get("404 /missing"), 2);
    assert_eq!(stats.error_paths.get("500 /boom"), 1);
    assert_eq!(stats.ips.len(), 3);
    let two = stats.ips.get("192.0.2.2").unwrap();
    assert_eq!((two.requests, two.not_found, two.client_errors), (2, 2, 2));
    let three = stats.ips.get("192.0.2.3").unwrap();
    assert_eq!((three.server_errors, three.probes), (1, 1));
    assert_eq!(three.example_probe.as_deref(), Some("GET /.env"));
    assert_eq!(stats.bytes, 512 * 6 + 10);
    // Deux heures : 08 h (6 requêtes) et 10 h (1 requête).
    assert_eq!(stats.hours.len(), 2);
    assert_eq!(stats.last.unwrap().0 - stats.first.unwrap().0, 4137, "de 08:51:03 à 10:00:00");
}

#[test]
fn the_period_follows_real_time_even_when_lines_are_out_of_order() {
    let lines = [
        web_line("192.0.2.1", "26/Dec/2026:10:00:00 +0100", "GET / HTTP/1.1", 200, "1", "-"),
        web_line("192.0.2.1", "26/Dec/2026:08:00:00 +0100", "GET / HTTP/1.1", 200, "1", "-"),
        web_line("192.0.2.1", "26/Dec/2026:09:00:00 +0100", "GET / HTTP/1.1", 200, "1", "-"),
    ];
    let path = write_log("web-order", &lines);
    let out = run(&path, json!({"log_type": "web"})).unwrap();
    assert_eq!(summary(&out, "Période"), "2026-12-26 08:00:00 → 2026-12-26 10:00:00 (UTC+01:00)");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lignes SSH

fn parsed(line: &str) -> Event<'_> {
    ssh::parse(line).unwrap().1
}

#[test]
fn failed_passwords_are_read_with_or_without_an_existing_user() {
    let real = "Dec 26 08:51:03 srv sshd[812]: Failed password for root from 192.0.2.50 port 41022 ssh2";
    assert_eq!(parsed(real), Event::Failed { method: "password", user: "root", invalid: false, ip: "192.0.2.50" });
    let fake = "Dec 26 08:51:04 srv sshd[813]: Failed password for invalid user admin from 192.0.2.50 port 41030 ssh2";
    assert_eq!(parsed(fake), Event::Failed { method: "password", user: "admin", invalid: true, ip: "192.0.2.50" });
    let key = "Dec 26 08:51:05 srv sshd[814]: Failed publickey for deploy from 2001:db8::5 port 41031 ssh2: ED25519 SHA256:abcd";
    assert_eq!(parsed(key), Event::Failed { method: "publickey", user: "deploy", invalid: false, ip: "2001:db8::5" });
}

#[test]
fn a_user_name_that_contains_from_is_kept_whole() {
    let line = "Dec 26 08:51:03 srv sshd[812]: Failed password for invalid user bob from alice from 192.0.2.50 port 41022 ssh2";
    assert_eq!(parsed(line), Event::Failed { method: "password", user: "bob from alice", invalid: true, ip: "192.0.2.50" });
}

#[test]
fn accepted_logins_are_read() {
    let line = "Dec 26 09:00:00 srv sshd[900]: Accepted publickey for fred from 198.51.100.61 port 59942 ssh2: ED25519 SHA256:8Cqk";
    assert_eq!(parsed(line), Event::Accepted { method: "publickey", user: "fred", ip: "198.51.100.61" });
    let pw = "Dec 26 09:00:00 srv sshd[901]: Accepted password for fred from 198.51.100.61 port 6647 ssh2";
    assert_eq!(parsed(pw), Event::Accepted { method: "password", user: "fred", ip: "198.51.100.61" });
}

#[test]
fn the_three_timestamp_styles_and_the_new_process_name_are_read() {
    let iso = "2026-12-26T08:51:03.123456+01:00 srv sshd-session[3047126]: Failed password for root from 192.0.2.9 port 35188 ssh2";
    let (when, event) = ssh::parse(iso).unwrap();
    assert_eq!(when, "2026-12-26T08:51:03.123456+01:00");
    assert!(matches!(event, Event::Failed { ip: "192.0.2.9", .. }));
    let single_digit_day = "Dec  6 15:45:59 root sshd-session[1924851]: Connection closed by authenticating user root 192.0.2.145 port 52882 [preauth]";
    let (when, event) = ssh::parse(single_digit_day).unwrap();
    assert_eq!(when, "Dec  6 15:45:59");
    assert_eq!(event, Event::Preauth { ip: "192.0.2.145" });
}

#[test]
fn invalid_user_lines_give_the_name_and_the_address() {
    assert_eq!(parsed("Nov 10 08:33:39 ghost sshd[955506]: Invalid user oracle from 192.0.2.112 port 49372"), Event::InvalidUser { user: "oracle", ip: "192.0.2.112" });
    // Ancien format sans adresse : pas d'événement inventé.
    assert_eq!(parsed("Jun  6 04:17:04 myshot sshd[1189074]: Invalid user  from port 34916"), Event::Other);
}

#[test]
fn connections_dropped_before_authentication_are_recognised() {
    let lines = [
        ("Apr  5 12:44:51 server sshd-session[80932]: Connection closed by authenticating user root 192.0.2.121 port 58164 [preauth]", "192.0.2.121"),
        ("Nov 10 08:33:39 ghost sshd[955506]: Connection closed by invalid user oracle 192.0.2.112 port 49372 [preauth]", "192.0.2.112"),
        ("Aug 12 06:26:52 dls sshd[17235]: Connection closed by 192.0.2.101 port 58304 [preauth]", "192.0.2.101"),
        ("Nov 10 08:15:00 ghost sshd[955225]: Disconnected from invalid user tricomtek 192.0.2.42 port 60683 [preauth]", "192.0.2.42"),
        ("Nov 10 08:33:12 ghost sshd[955500]: Connection reset by authenticating user root 192.0.2.253 port 38845 [preauth]", "192.0.2.253"),
        ("Mar  8 13:47:11 www sshd[5021]: Did not receive identification string from 192.0.2.193 port 46416", "192.0.2.193"),
        ("Mar 12 22:31:14 host sshd[772]: Did not receive identification string from 192.0.2.77", "192.0.2.77"),
        ("Mar 12 22:35:07 host sshd[954]: Bad protocol version identification 'id' from 192.0.2.78", "192.0.2.78"),
        ("Mar  8 07:56:40 www sshd[31528]: error: maximum authentication attempts exceeded for root from 192.0.2.4 port 62254 ssh2 [preauth]", "192.0.2.4"),
        ("Mar  8 07:56:40 www sshd[31528]: Unable to negotiate with 192.0.2.60 port 5555: no matching key exchange method found.", "192.0.2.60"),
    ];
    for (line, ip) in lines {
        assert_eq!(parsed(line), Event::Preauth { ip }, "{line}");
    }
}

#[test]
fn closures_without_an_address_and_normal_disconnections_are_not_counted() {
    for line in [
        "Jul  7 19:19:53 localhost sshd[2840]: Connection closed by port 45991 [preauth]",
        "Jun  6 04:17:09 myshot sshd[1189074]: Connection closed by invalid user port 34916 [preauth]",
        "Dec 26 10:00:00 srv sshd[1]: Disconnected from user fred 198.51.100.61 port 59942",
        "Dec 26 10:00:00 srv sshd[1]: Received disconnect from 192.0.2.3 port 1: 11: Bye Bye [preauth]",
        "Dec 26 10:00:00 srv sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.3  user=root",
        "Dec 26 10:00:00 srv sshd[1]: Server listening on :: port 22.",
    ] {
        assert_eq!(parsed(line), Event::Other, "{line}");
    }
}

#[test]
fn lines_of_other_programs_are_not_sshd_lines() {
    for line in [
        "Dec 26 08:51:03 srv sudo[1]: fred : TTY=pts/0 ; PWD=/home/fred ; USER=root ; COMMAND=/bin/ls",
        "Dec 26 08:51:03 srv CRON[1]: pam_unix(cron:session): session opened for user root",
        "",
        "n'importe quoi",
        "Dec 26",
        "Dec x 08:51:03 srv sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
    ] {
        assert!(ssh::parse(line).is_none(), "{line}");
        assert!(!ssh::is_sshd_line(line), "{line}");
    }
}

#[test]
fn ssh_statistics_count_each_attempt_once_and_remember_logins() {
    let lines = [
        "Dec 26 08:00:00 srv sshd[1]: Invalid user admin from 192.0.2.50 port 1",
        "Dec 26 08:00:01 srv sshd[1]: Failed password for invalid user admin from 192.0.2.50 port 1 ssh2",
        "Dec 26 08:00:02 srv sshd[1]: pam_unix(sshd:auth): authentication failure; rhost=192.0.2.50",
        "Dec 26 08:00:03 srv sshd[2]: Failed password for root from 192.0.2.50 port 2 ssh2",
        "Dec 26 08:00:04 srv sshd[2]: Connection closed by authenticating user root 192.0.2.50 port 2 [preauth]",
        "Dec 26 08:05:00 srv sshd[3]: Accepted password for root from 192.0.2.50 port 3 ssh2",
        "Dec 26 08:06:00 srv sshd[4]: Accepted publickey for fred from 198.51.100.61 port 4 ssh2: ED25519 SHA256:x",
        "Dec 26 08:07:00 srv sshd[5]: Server listening on 0.0.0.0 port 22.",
    ];
    let mut stats = SshStats::new();
    for l in lines {
        let (when, event) = ssh::parse(l).unwrap();
        stats.add(when, &event, l);
    }
    assert_eq!((stats.sshd_lines, stats.failed, stats.accepted), (8, 2, 2));
    let ip = stats.ips.get("192.0.2.50").unwrap();
    assert_eq!((ip.failed, ip.invalid_users, ip.preauth, ip.accepted), (2, 1, 1, 1));
    assert_eq!(stats.users.get("admin"), 1);
    assert_eq!(stats.users.get("root"), 1);
    assert!(stats.invalid_names.get("admin") > 0 && stats.invalid_names.get("root") == 0);
    assert_eq!(stats.logins[0].failures_before, 2);
    assert_eq!(stats.logins[1].failures_before, 0);
    assert_eq!(stats.other_lines, 2);
    assert_eq!((stats.first.as_deref(), stats.last.as_deref()), (Some("Dec 26 08:00:00"), Some("Dec 26 08:07:00")));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Reconnaissance du type

fn many_web() -> Vec<String> {
    (0..10).map(|i| get("192.0.2.1", &format!("/p{i}"), 200)).collect()
}

fn many_ssh() -> Vec<String> {
    (0..10).map(|i| format!("Dec 26 08:00:{i:02} srv sshd[{i}]: Failed password for root from 192.0.2.50 port {} ssh2", 1000 + i)).collect()
}

#[test]
fn the_type_is_detected_from_the_content() {
    let web = write_log("detect-web", &many_web());
    assert_eq!(analysis::detect(&web).unwrap(), Kind::Web);
    let ssh = write_log("detect-ssh", &many_ssh());
    assert_eq!(analysis::detect(&ssh).unwrap(), Kind::Ssh);
    // Un journal compressé se reconnaît comme un autre.
    let dir = scratch("detect-gz");
    let path = dir.join("access.log.2.gz");
    put(&path, &gzip((many_web().join("\n") + "\n").as_bytes()));
    assert_eq!(analysis::detect(&path).unwrap(), Kind::Web);
}

#[test]
fn an_unknown_file_is_refused_with_advice() {
    let path = write_log("detect-none", &["bonjour".to_string(), "rien à voir".to_string(), "ni de web, ni de ssh".to_string(), "lorem ipsum".to_string()]);
    let err = run(&path, json!({})).unwrap_err().to_string();
    assert!(err.contains("Type de journal non reconnu"), "{err}");
    // Moins de trois lignes reconnues : on ne devine pas.
    let two = write_log("detect-two", &many_web()[..2]);
    assert!(run(&two, json!({})).is_err());
    let empty = write_log("detect-empty", &[]);
    assert!(run(&empty, json!({})).is_err());
}

#[test]
fn a_mixed_file_goes_to_the_majority_format() {
    let mut lines = many_web();
    lines.extend(many_ssh()[..4].iter().cloned());
    let path = write_log("detect-mixed", &lines);
    assert_eq!(analysis::detect(&path).unwrap(), Kind::Web);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Résultats

fn attack_log() -> Vec<String> {
    let mut lines = Vec::new();
    for i in 0..30 {
        lines.push(get("192.0.2.1", &format!("/page{}", i % 3), 200));
    }
    for i in 0..12 {
        lines.push(web_line("203.0.113.9", T0, &format!("GET /missing{i} HTTP/1.1"), 404, "100", "python-requests/2.31.0"));
    }
    for _ in 0..11 {
        lines.push(web_line("198.51.100.4", T0, "POST /admin HTTP/1.1", 401, "50", "-"));
    }
    lines.push(web_line("198.51.100.77", T0, "GET /.env HTTP/1.1", 404, "50", "curl/8.5.0"));
    lines.push(web_line("198.51.100.77", T0, "GET /a/../../etc/passwd HTTP/1.1", 400, "50", "curl/8.5.0"));
    lines.push("garbage that is not a log line".to_string());
    lines
}

#[test]
fn a_web_log_is_summarised_with_exact_numbers() {
    let path = write_log("out-web", &attack_log());
    let out = run(&path, json!({})).unwrap();
    assert_eq!(summary(&out, "Type de journal"), "Accès web (Apache, nginx)");
    assert_eq!(summary(&out, "Lignes lues"), "56");
    assert_eq!(summary(&out, "Requêtes analysées"), "55");
    assert_eq!(summary(&out, "Adresses distinctes"), "4");
    assert_eq!(summary(&out, "Adresses à surveiller"), "3");
    assert_eq!(summary(&out, "Période"), "2026-12-26 08:51:03 → 2026-12-26 08:51:03 (UTC+01:00)");
    assert_eq!(summary(&out, "Heure la plus chargée"), "2026-12-26, 8 h (55 requêtes)");
    assert!(out.text.contains("1 ligne(s) n'ont pas pu être lues"), "{}", out.text);
    assert!(out.text.contains("garbage that is not a log line"));

    let active = grid_rows(&out, "Adresses les plus actives");
    assert_eq!(active[0][1..3], ["192.0.2.1", "30"]);
    assert_eq!(active[1][1..3], ["203.0.113.9", "12"]);
    assert_eq!(active[2][1..3], ["198.51.100.4", "11"]);

    let codes = grid_rows(&out, "Codes de réponse");
    assert_eq!(codes[0][1..3], ["200", "30"]);
    assert!(codes[0][3].starts_with("OK — 55 %"), "{:?}", codes[0]);
    assert_eq!(codes[1][1..3], ["404", "13"]);
    assert_eq!(codes[2][1..3], ["401", "11"]);
    assert_eq!(codes[3][1..3], ["400", "1"]);

    let pages = grid_rows(&out, "Pages les plus demandées");
    assert_eq!(pages[0][1..3], ["/admin", "11"].map(String::from)[..]);
    let methods = grid_rows(&out, "Méthodes");
    assert_eq!(methods[0][1..3], ["GET", "44"]);
    assert_eq!(methods[1][1..3], ["POST", "11"]);
}

#[test]
fn watched_addresses_are_ranked_explained_and_copyable() {
    let path = write_log("out-watch", &attack_log());
    let out = run(&path, json!({})).unwrap();
    let watch = grid_rows(&out, "Adresses à surveiller");
    // 203.0.113.9 : 12 pages introuvables ; 198.51.100.4 : 11 refus ; 198.51.100.77 : 2 sondes.
    assert_eq!(watch.iter().map(|r| r[1].as_str()).collect::<Vec<_>>(), ["203.0.113.9", "198.51.100.4", "198.51.100.77"]);
    assert!(watch[0][3].contains("12 pages introuvables (404)"), "{:?}", watch[0]);
    assert!(watch[1][3].contains("11 réponses « refusé » (401 ou 403)"), "{:?}", watch[1]);
    assert!(watch[2][3].contains("2 requête(s) de sonde"), "{:?}", watch[2]);
    assert!(watch[2][3].contains("GET /.env"), "{:?}", watch[2]);
    assert_eq!(out.copy.as_deref(), Some("203.0.113.9\n198.51.100.4\n198.51.100.77"));
    assert!(out.text.contains("jamais « est coupable »"));
}

#[test]
fn the_threshold_decides_who_is_reported_but_probes_always_are() {
    let path = write_log("out-threshold", &attack_log());
    let high = run(&path, json!({"threshold": 12})).unwrap();
    let watch = grid_rows(&high, "Adresses à surveiller");
    assert_eq!(watch.iter().map(|r| r[1].as_str()).collect::<Vec<_>>(), ["203.0.113.9", "198.51.100.77"]);
    let higher = run(&path, json!({"threshold": 13})).unwrap();
    assert_eq!(grid_rows(&higher, "Adresses à surveiller").iter().map(|r| r[1].as_str()).collect::<Vec<_>>(), ["198.51.100.77"]);
    // Un seuil absurde est ramené dans ses bornes, sans erreur.
    assert!(run(&path, json!({"threshold": 0})).is_ok());
    assert!(run(&path, json!({"threshold": 1e12})).is_ok());
}

#[test]
fn the_threshold_is_inclusive_for_denials_and_for_missing_pages() {
    let path = write_log("out-inclusive", &attack_log());
    // 203.0.113.9 : exactement 12 pages introuvables ; 198.51.100.4 : exactement 11 refus.
    let at_11 = run(&path, json!({"threshold": 11})).unwrap();
    let ips: Vec<String> = grid_rows(&at_11, "Adresses à surveiller").iter().map(|r| r[1].clone()).collect();
    assert_eq!(ips, ["203.0.113.9", "198.51.100.4", "198.51.100.77"]);
    let at_12 = run(&path, json!({"threshold": 12})).unwrap();
    assert!(grid_rows(&at_12, "Adresses à surveiller").iter().all(|r| r[1] != "198.51.100.4"));
}

#[test]
fn a_single_probe_is_enough_to_report_an_address() {
    let mut lines = many_web();
    lines.push(get("203.0.113.200", "/.git/config", 404));
    let path = write_log("out-one-probe", &lines);
    let out = run(&path, json!({"threshold": 100})).unwrap();
    let watch = grid_rows(&out, "Adresses à surveiller");
    assert_eq!(watch.len(), 1);
    assert_eq!(watch[0][1], "203.0.113.200");
    assert!(watch[0][3].starts_with("1 requête(s) de sonde (fichiers de configuration ou de secrets) — GET /.git/config"), "{:?}", watch[0]);
}

#[test]
fn dropped_connections_alone_can_report_an_ssh_address_at_the_threshold() {
    let lines: Vec<String> = (0..10).map(|i| format!("Dec 26 08:00:{i:02} srv sshd[{i}]: Did not receive identification string from 192.0.2.99 port {}", 7000 + i)).collect();
    let path = write_log("out-ssh-preauth", &lines);
    let out = run(&path, json!({"log_type": "ssh", "threshold": 10})).unwrap();
    let watch = grid_rows(&out, "Adresses à surveiller");
    assert_eq!(watch.len(), 1);
    assert!(watch[0][3].contains("10 connexions abandonnées avant l'authentification"), "{:?}", watch[0]);
    assert!(!watch[0][3].contains("échecs d'authentification"), "{:?}", watch[0]);
    let higher = run(&path, json!({"log_type": "ssh", "threshold": 11})).unwrap();
    assert!(grid_rows(&higher, "Adresses à surveiller").is_empty());
}

#[test]
fn when_two_hours_are_equally_busy_the_earlier_one_is_named() {
    let lines = [
        web_line("192.0.2.1", "26/Dec/2026:14:10:00 +0100", "GET / HTTP/1.1", 200, "1", "-"),
        web_line("192.0.2.1", "26/Dec/2026:08:10:00 +0100", "GET / HTTP/1.1", 200, "1", "-"),
        web_line("192.0.2.1", "26/Dec/2026:20:10:00 +0100", "GET / HTTP/1.1", 200, "1", "-"),
    ];
    let path = write_log("out-peak-tie", &lines);
    let out = run(&path, json!({"log_type": "web"})).unwrap();
    assert_eq!(summary(&out, "Heure la plus chargée"), "2026-12-26, 8 h (1 requêtes)");
}

#[test]
fn the_ranking_length_is_adjustable_and_bounded() {
    let lines: Vec<String> = (0..40).map(|i| get(&format!("192.0.2.{}", i + 1), "/", 200)).collect();
    let path = write_log("out-top", &lines);
    assert_eq!(grid_rows(&run(&path, json!({"top": 5})).unwrap(), "Adresses les plus actives").len(), 5);
    assert_eq!(grid_rows(&run(&path, json!({})).unwrap(), "Adresses les plus actives").len(), 10);
    assert_eq!(grid_rows(&run(&path, json!({"top": 1000})).unwrap(), "Adresses les plus actives").len(), 40);
    assert_eq!(grid_rows(&run(&path, json!({"top": 0})).unwrap(), "Adresses les plus actives").len(), 1);
}

#[test]
fn a_quiet_log_reports_no_one_and_has_nothing_to_copy() {
    let path = write_log("out-quiet", &many_web());
    let out = run(&path, json!({})).unwrap();
    assert_eq!(summary(&out, "Adresses à surveiller"), "0");
    assert!(grid_rows(&out, "Adresses à surveiller").is_empty());
    assert!(out.copy.is_none());
    assert!(grid_rows(&out, "Requêtes de sonde").is_empty());
}

#[test]
fn a_gzip_web_log_gives_the_same_numbers_as_the_plain_one() {
    let plain = write_log("out-gz-a", &attack_log());
    let dir = scratch("out-gz-b");
    let gz = dir.join("journal.log.1.gz");
    put(&gz, &gzip((attack_log().join("\n") + "\n").as_bytes()));
    let a = run(&plain, json!({})).unwrap();
    let b = run(&gz, json!({})).unwrap();
    assert_eq!(a.grid, b.grid);
    assert_eq!(summary(&b, "Lignes lues"), "56 (fichier compressé en gzip)");
    assert_eq!(a.copy, b.copy);
}

fn ssh_attack_log() -> Vec<String> {
    let mut lines = Vec::new();
    for i in 0..15 {
        let user = ["root", "admin", "test"][i % 3];
        lines.push(format!("Dec 26 03:{i:02}:00 srv sshd[{i}]: Failed password for invalid user {user} from 192.0.2.50 port {} ssh2", 2000 + i));
        lines.push(format!("Dec 26 03:{i:02}:01 srv sshd[{i}]: Connection closed by invalid user {user} 192.0.2.50 port {} [preauth]", 2000 + i));
    }
    for i in 0..3 {
        lines.push(format!("Dec 26 04:0{i}:00 srv sshd[9{i}]: Failed password for fred from 198.51.100.61 port {} ssh2", 3000 + i));
    }
    lines.push("Dec 26 04:10:00 srv sshd[99]: Accepted publickey for fred from 198.51.100.61 port 3100 ssh2: ED25519 SHA256:x".to_string());
    lines.push("Dec 26 05:00:00 srv sshd[100]: Accepted password for root from 192.0.2.50 port 4000 ssh2".to_string());
    lines.push("Dec 26 05:01:00 srv sudo[5]: fred : COMMAND=/bin/ls".to_string());
    lines
}

#[test]
fn an_ssh_log_is_summarised_with_exact_numbers() {
    let path = write_log("out-ssh", &ssh_attack_log());
    let out = run(&path, json!({})).unwrap();
    assert_eq!(summary(&out, "Type de journal"), "Authentification SSH (sshd)");
    assert_eq!(summary(&out, "Lignes lues"), "36");
    assert_eq!(summary(&out, "Lignes de sshd"), "35");
    assert_eq!(summary(&out, "Échecs d'authentification"), "18");
    assert_eq!(summary(&out, "Connexions réussies"), "2");
    assert_eq!(summary(&out, "Adresses distinctes"), "2");
    assert_eq!(summary(&out, "Noms d'utilisateur essayés"), "4");
    assert_eq!(summary(&out, "Période"), "Dec 26 03:00:00 → Dec 26 05:00:00");
    assert!(out.text.contains("1 ligne(s) d'autres programmes"), "{}", out.text);
    assert!(!out.text.contains("Aucune ligne de « sshd »"), "{}", out.text);

    let failing = grid_rows(&out, "Adresses aux échecs les plus nombreux");
    assert_eq!(failing[0][1..3], ["192.0.2.50", "15"]);
    assert_eq!(failing[1][1..3], ["198.51.100.61", "3"]);
    let names = grid_rows(&out, "Noms d'utilisateur essayés");
    assert_eq!(names.iter().map(|r| (r[1].as_str(), r[2].as_str())).collect::<Vec<_>>(), [("admin", "5"), ("root", "5"), ("test", "5"), ("fred", "3")]);
    assert!(names[0][3].contains("nom inexistant"), "{:?}", names[0]);
    assert!(names[3][3].is_empty(), "fred existe : {:?}", names[3]);
}

#[test]
fn a_login_after_many_failures_from_the_same_address_is_put_first_and_flagged() {
    let path = write_log("out-ssh-login", &ssh_attack_log());
    let out = run(&path, json!({})).unwrap();
    let logins = grid_rows(&out, "Connexions réussies");
    assert_eq!(logins.len(), 2);
    assert_eq!(logins[0][1], "root");
    assert!(logins[0][3].contains("après 15 échecs de cette adresse"), "{:?}", logins[0]);
    assert!(logins[0][3].contains("password (depuis 192.0.2.50)"), "{:?}", logins[0]);
    assert_eq!(logins[1][1], "fred");
    assert!(!logins[1][3].contains("après"), "{:?}", logins[1]);
    let watch = grid_rows(&out, "Adresses à surveiller");
    assert_eq!(watch.len(), 1);
    assert_eq!(watch[0][1..3], ["192.0.2.50", "15"], "15 échecs et 15 abandons : 15 tentatives, pas 30");
    assert!(watch[0][3].contains("15 échecs d'authentification"), "{:?}", watch[0]);
    assert!(watch[0][3].contains("15 connexions abandonnées avant l'authentification"), "{:?}", watch[0]);
    assert!(watch[0][3].contains("1 connexion(s) réussie(s)"), "{:?}", watch[0]);
    assert_eq!(out.copy.as_deref(), Some("192.0.2.50"));
}

#[test]
fn ssh_logins_beyond_the_ranking_length_are_announced() {
    let mut lines = many_ssh();
    for i in 0..4 {
        lines.push(format!("Dec 26 09:00:0{i} srv sshd[{i}]: Accepted publickey for user{i} from 198.51.100.{} port 22 ssh2: ED25519 SHA256:x", i + 1));
    }
    let path = write_log("out-ssh-hidden", &lines);
    let out = run(&path, json!({"top": 1})).unwrap();
    assert_eq!(grid_rows(&out, "Connexions réussies").len(), 1);
    assert!(out.text.contains("3 autre(s) couple(s) utilisateur/adresse"), "{}", out.text);
}

#[test]
fn an_ssh_log_with_iso_timestamps_and_ipv6_works_too() {
    let lines: Vec<String> = (0..12).map(|i| format!("2026-12-26T08:00:{i:02}.000000+01:00 pc sshd-session[{i}]: Failed password for root from 2001:db8::dead:beef port {} ssh2", 5000 + i)).collect();
    let path = write_log("out-ssh-iso", &lines);
    let out = run(&path, json!({})).unwrap();
    assert_eq!(grid_rows(&out, "Adresses à surveiller")[0][1], "2001:db8::dead:beef");
    assert_eq!(summary(&out, "Période"), "2026-12-26T08:00:00.000000+01:00 → 2026-12-26T08:00:11.000000+01:00");
}

#[test]
fn forcing_the_wrong_type_says_how_many_lines_could_not_be_read() {
    let path = write_log("out-wrong", &many_web());
    let out = run(&path, json!({"log_type": "ssh"})).unwrap();
    assert_eq!(summary(&out, "Lignes de sshd"), "0");
    assert!(out.text.contains("Aucune ligne de « sshd »"), "{}", out.text);
    let web_on_ssh = write_log("out-wrong2", &many_ssh());
    let out = run(&web_on_ssh, json!({"log_type": "web"})).unwrap();
    assert_eq!(summary(&out, "Requêtes analysées"), "0");
    assert!(out.text.contains("10 ligne(s) n'ont pas pu être lues"), "{}", out.text);
}

#[test]
fn bad_inputs_are_refused_with_clear_messages() {
    assert!(LogAnalyzer.run(&Input::new()).unwrap_err().to_string().contains("Choisissez le journal"));
    let dir = scratch("out-bad");
    let missing = dir.join("absent.log");
    let err = run(&missing, json!({})).unwrap_err().to_string();
    assert!(err.contains("n'est pas un fichier"), "{err}");
    let err = run(&dir, json!({})).unwrap_err().to_string();
    assert!(err.contains("n'est pas un fichier"), "{err}");
    let ok = write_log("out-bad2", &many_web());
    let err = run(&ok, json!({"log_type": "ftp"})).unwrap_err().to_string();
    assert!(err.contains("Type de journal inconnu"), "{err}");
}

#[test]
fn quotes_around_the_path_are_ignored() {
    let path = write_log("out-quotes", &many_web());
    let quoted = format!("\"{}\"", path.display());
    let input = Input::new().with("file", json!(quoted));
    assert!(LogAnalyzer.run(&input).is_ok());
}

#[test]
fn many_distinct_addresses_are_capped_and_the_cap_is_reported() {
    let mut stats = WebStats::new();
    stats.ips = Table::with_cap(3);
    for i in 1..=5 {
        let line = get(&format!("192.0.2.{i}"), "/", 200);
        stats.add(&web::parse(line.as_bytes()).unwrap());
    }
    assert_eq!(stats.ips.len(), 3);
    assert_eq!(stats.ips.overflow, 2);
    assert_eq!(stats.requests, 5);
}

#[test]
fn the_english_interface_has_no_french_left() {
    let path = write_log("out-en", &attack_log());
    let out = with_lang(Lang::En, || run(&path, json!({})).unwrap());
    assert_eq!(summary_en(&out, "Requests analysed"), "55");
    assert_eq!(summary_en(&out, "Addresses to watch"), "3");
    assert_eq!(summary_en(&out, "Busiest hour"), "2026-12-26, 8 h (55 requests)");
    let grid = out.grid.as_ref().unwrap();
    assert_eq!(grid.columns, ["Section", "Item", "Count", "Detail"]);
    let all: String = grid.rows.iter().flatten().cloned().collect::<Vec<_>>().join(" | ") + &out.text;
    for french in ["requête", "refusé", "introuvable", "Adresses", "Pages les", "Méthodes", "surveiller", "Détail"] {
        assert!(!all.contains(french), "« {french} » dans : {all}");
    }
    assert!(all.contains("denied") && all.contains("not found"), "{all}");
    let ssh = write_log("out-en-ssh", &ssh_attack_log());
    let out = with_lang(Lang::En, || run(&ssh, json!({})).unwrap());
    let all: String = out.grid.as_ref().unwrap().rows.iter().flatten().cloned().collect::<Vec<_>>().join(" | ") + &out.text;
    for french in ["échec", "Connexion", "depuis", "nom inexistant", "surveiller", "autres programmes"] {
        assert!(!all.contains(french), "« {french} » dans : {all}");
    }
    assert!(all.contains("after 15 failures from this address"), "{all}");
}

fn summary_en(output: &Output, label: &str) -> String {
    summary(output, label)
}

#[test]
fn a_big_log_is_read_in_a_reasonable_time_and_reports_progress() {
    let lines: Vec<String> = (0..120_000).map(|i| get(&format!("192.0.2.{}", i % 200 + 1), &format!("/p{}", i % 50), if i % 7 == 0 { 404 } else { 200 })).collect();
    let path = write_log("out-big", &lines);
    let reports = std::cell::RefCell::new(Vec::new());
    let started = std::time::Instant::now();
    let input = Input::new().with("file", json!(path.to_string_lossy()));
    let out = LogAnalyzer.run_with_progress(&input, &|p| reports.borrow_mut().push(p.fraction.unwrap_or(0.0))).unwrap();
    assert_eq!(summary(&out, "Requêtes analysées"), "120000");
    assert!(started.elapsed().as_secs() < 30, "trop lent : {:?}", started.elapsed());
    let reports = reports.into_inner();
    assert!(reports.len() >= 2, "{reports:?}");
    assert!(reports.windows(2).all(|w| w[0] <= w[1]) && reports.iter().all(|f| (0.0..=1.0).contains(f)), "{reports:?}");
}

#[test]
fn the_view_and_the_analysis_can_be_driven_directly() {
    let path = write_log("out-direct", &attack_log());
    let a = analysis::analyze(&path, Kind::Web, 1_000_000, &|_| {}).unwrap();
    assert!(matches!(a, Analysis::Web(..)));
    let out = view::output(&a, "x.log", Limits { top: 3, threshold: 5 });
    assert_eq!(summary(&out, "Fichier"), "x.log");
}
