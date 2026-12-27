use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use multitool_core::{with_lang, Input, Lang, LiveSession, Utility};
use serde_json::json;

use super::alarm::Limits;
use super::model::{percent, rate, Kind, Model, Part, HISTORY};
use super::probe::{is_loopback, merge_disks, sorted_nets, DiskReading, NetReading, Probe, RawDisk, Reading, SysProbe};
use super::scripted::Scripted;
use super::session::Session;
use super::{detail, interval_of, view, PerformanceMonitor, MAX_INTERVAL, MIN_INTERVAL};

const GIB: u64 = 1024 * 1024 * 1024;

fn base() -> Reading {
    Reading { cpu: 10.0, cores: vec![10.0, 10.0], cpu_name: "Test CPU".into(), memory_used: 4 * GIB, memory_total: 8 * GIB, memory_available: 3 * GIB, ..Reading::default() }
}

fn disk(id: &str, read: u64, written: u64) -> DiskReading {
    DiskReading { id: id.into(), name: format!("/dev/{id}"), mounts: vec!["/".into()], file_system: "ext4".into(), total: 100 * GIB, available: 40 * GIB, read_total: read, written_total: written }
}

fn net(id: &str, received: u64, sent: u64) -> NetReading {
    NetReading { id: id.into(), received_total: received, sent_total: sent }
}

/// Modèle alimenté par `readings`, un relevé par seconde.
fn model_of(readings: Vec<Reading>) -> Model {
    let mut model = Model::new(1.0);
    for (i, r) in readings.into_iter().enumerate() {
        model.feed(r, i as f64, &format!("12:00:{i:02}"));
    }
    model
}

fn find(model: &Model, part: Part, key: &str) -> usize {
    model.series.iter().position(|s| s.part == part && s.key == key).unwrap_or_else(|| panic!("courbe absente : {part:?} {key}"))
}

fn values(model: &Model, part: Part, key: &str) -> Vec<Option<f64>> {
    model.series[find(model, part, key)].points.iter().copied().collect()
}

// ---------- modèle ----------

#[test]
fn the_first_reading_is_only_a_starting_point() {
    let model = model_of(vec![base()]);
    assert!(model.series.is_empty());
    assert_eq!(model.samples, 0);
    assert!(model.last.is_some());
}

#[test]
fn processor_and_memory_become_percentages() {
    let mut second = base();
    second.cpu = 42.5;
    let model = model_of(vec![base(), second]);
    assert_eq!(values(&model, Part::Cpu, ""), vec![Some(42.5)]);
    assert_eq!(values(&model, Part::Memory, ""), vec![Some(50.0)]);
    assert_eq!(model.samples, 1);
}

#[test]
fn swap_has_a_curve_only_when_the_machine_has_swap() {
    let without = model_of(vec![base(), base()]);
    assert!(without.series.iter().all(|s| s.part != Part::Swap));
    let mut with = base();
    with.swap_total = 2 * GIB;
    with.swap_used = GIB / 2;
    let model = model_of(vec![with.clone(), with]);
    assert_eq!(values(&model, Part::Swap, ""), vec![Some(25.0)]);
}

#[test]
fn disk_and_network_rates_come_from_the_counters() {
    let mut first = base();
    first.disks = vec![disk("sda", 1000, 5000)];
    first.nets = vec![net("eth0", 10_000, 2000)];
    let mut second = base();
    second.disks = vec![disk("sda", 3000, 5600)];
    second.nets = vec![net("eth0", 14_000, 2500)];
    let mut model = Model::new(1.0);
    model.feed(first, 10.0, "a");
    model.feed(second, 12.0, "b"); // deux secondes plus tard
    assert_eq!(values(&model, Part::DiskRead, "sda"), vec![Some(1000.0)]);
    assert_eq!(values(&model, Part::DiskWrite, "sda"), vec![Some(300.0)]);
    assert_eq!(values(&model, Part::NetDown, "eth0"), vec![Some(2000.0)]);
    assert_eq!(values(&model, Part::NetUp, "eth0"), vec![Some(250.0)]);
}

#[test]
fn a_counter_that_goes_back_gives_a_gap_not_a_huge_number() {
    let mk = |read| {
        let mut r = base();
        r.disks = vec![disk("sda", read, 0)];
        r
    };
    let model = model_of(vec![mk(5000), mk(4000), mk(4500)]);
    assert_eq!(values(&model, Part::DiskRead, "sda"), vec![None, Some(500.0)]);
    let series = &model.series[find(&model, Part::DiskRead, "sda")];
    assert_eq!(series.last(), Some(500.0));
    assert_eq!(series.mean(), Some(500.0)); // le trou ne compte pas dans la moyenne
}

#[test]
fn rate_and_percent_edge_cases() {
    assert_eq!(rate(10, 4, 2.0), Some(3.0));
    assert_eq!(rate(5, 5, 1.0), Some(0.0));
    assert_eq!(rate(4, 5, 1.0), None);
    assert_eq!(rate(9, 5, 0.0), None);
    assert_eq!(rate(9, 5, -1.0), None);
    assert_eq!(percent(1, 4), Some(25.0));
    assert_eq!(percent(1, 0), None);
    assert_eq!(percent(9, 4), Some(100.0)); // jamais au-delà de 100
}

#[test]
fn time_that_does_not_advance_gives_a_gap() {
    let mut first = base();
    first.disks = vec![disk("sda", 0, 0)];
    let mut second = base();
    second.disks = vec![disk("sda", 100, 100)];
    let mut model = Model::new(1.0);
    model.feed(first, 5.0, "a");
    model.feed(second, 5.0, "b");
    assert_eq!(values(&model, Part::DiskRead, "sda"), vec![None]);
}

#[test]
fn an_adapter_that_never_carried_anything_is_not_listed_until_it_does() {
    let mk = |idle: u64, busy: u64| {
        let mut r = base();
        r.nets = vec![net("docker0", 0, 0), net("eth0", idle, busy)];
        r
    };
    let model = model_of(vec![mk(0, 0), mk(0, 0), mk(900, 100), mk(1900, 100)]);
    assert!(model.series.iter().all(|s| s.key != "docker0"));
    // eth0 n'apparaît qu'au relevé où il a du trafic : le premier point est celui du troisième relevé.
    assert_eq!(values(&model, Part::NetDown, "eth0"), vec![Some(900.0), Some(1000.0)]);
}

#[test]
fn a_disk_with_no_counter_at_all_is_not_listed_until_it_has_some() {
    let mk = |vda: (u64, u64), wo: u64, ro: u64| {
        let mut r = base();
        r.disks = vec![disk("fuse", 0, 0), disk("ro", ro, 0), disk("vda", vda.0, vda.1), disk("wo", 0, wo)];
        r
    };
    let model = model_of(vec![mk((0, 0), 1000, 500), mk((0, 0), 3000, 1500), mk((900, 100), 3000, 1500), mk((1900, 100), 3000, 1500)]);
    // Un montage sans compteur (FUSE, réseau) ne donne que des zéros : pas de ligne.
    assert!(model.series.iter().all(|s| s.key != "fuse"));
    // Un disque qui n'a fait que lire, ou que écrire, est bien listé.
    assert_eq!(values(&model, Part::DiskWrite, "wo"), vec![Some(2000.0), Some(0.0), Some(0.0)]);
    assert_eq!(values(&model, Part::DiskRead, "wo"), vec![Some(0.0); 3]);
    assert_eq!(values(&model, Part::DiskRead, "ro"), vec![Some(1000.0), Some(0.0), Some(0.0)]);
    // vda n'apparaît qu'au relevé où il a de l'activité : deux points seulement.
    assert_eq!(values(&model, Part::DiskRead, "vda"), vec![Some(900.0), Some(1000.0)]);
    assert_eq!(values(&model, Part::DiskWrite, "vda"), vec![Some(100.0), Some(0.0)]);
}

#[test]
fn a_disk_that_appears_later_starts_at_the_next_reading() {
    let mut late = base();
    late.disks = vec![disk("sdb", 1000, 1000)];
    let mut later = base();
    later.disks = vec![disk("sdb", 3000, 1500)];
    let model = model_of(vec![base(), late, later]);
    assert_eq!(values(&model, Part::DiskRead, "sdb"), vec![Some(2000.0)]);
    assert_eq!(model.series[find(&model, Part::Cpu, "")].points.len(), 2);
}

#[test]
fn a_disk_that_disappears_leaves_gaps_and_keeps_every_curve_aligned() {
    let mut with = base();
    with.disks = vec![disk("sdb", 0, 0)];
    let mut with2 = base();
    with2.disks = vec![disk("sdb", 10, 10)];
    let model = model_of(vec![with, with2, base(), base()]);
    assert_eq!(values(&model, Part::DiskRead, "sdb"), vec![Some(10.0), None, None]);
    let lengths: Vec<usize> = model.series.iter().map(|s| s.points.len()).collect();
    assert!(lengths.iter().all(|l| *l == 3), "{lengths:?}");
    assert_eq!(model.stamps.len(), 3);
}

#[test]
fn statistics_ignore_the_gaps() {
    let mut model = Model::new(1.0);
    for (i, cpu) in [20.0, 80.0, 50.0].into_iter().enumerate() {
        let mut r = base();
        r.cpu = cpu;
        model.feed(r, i as f64, "t");
    }
    let mut r = base();
    r.cpu = 10.0;
    model.feed(r, 3.0, "t");
    let s = &model.series[find(&model, Part::Cpu, "")];
    assert_eq!((s.lowest(), s.peak(), s.known()), (Some(10.0), Some(80.0), 3));
    assert!((s.mean().unwrap() - 46.666_666).abs() < 0.001);
}

#[test]
fn history_is_bounded() {
    let mut model = Model::new(1.0);
    for i in 0..HISTORY + 50 {
        model.feed(base(), i as f64, "t");
    }
    assert_eq!(model.series[0].points.len(), HISTORY);
    assert_eq!(model.stamps.len(), HISTORY);
    assert_eq!(model.samples, (HISTORY + 49) as u64);
    // Les statistiques, elles, portent sur toute la session.
    assert_eq!(model.series[0].known(), (HISTORY + 49) as u64);
}

#[test]
fn session_volume_counts_from_the_first_sight() {
    let mut first = base();
    first.disks = vec![disk("sda", 1_000_000, 2_000_000)];
    first.nets = vec![net("eth0", 500, 100)];
    let mut second = base();
    second.disks = vec![disk("sda", 1_000_400, 2_000_900)];
    second.nets = vec![net("eth0", 800, 150), net("wlan0", 7_000_000, 9_000_000)];
    let mut third = base();
    third.disks = second.disks.clone();
    third.nets = vec![net("eth0", 900, 160), net("wlan0", 7_000_050, 9_000_020)];
    let model = model_of(vec![first, second, third]);
    assert_eq!(model.disk_volume("sda"), Some((400, 900)));
    assert_eq!(model.net_volume("eth0"), Some((400, 60)));
    // wlan0 est apparu en cours de route : seul ce qu'il a transporté depuis compte.
    assert_eq!(model.net_volume("wlan0"), Some((50, 20)));
    assert_eq!(model.net_volume("absent"), None);
}

#[test]
fn clearing_resets_the_curves_and_the_volume_but_keeps_the_curves_listed() {
    let mk = |read, rx| {
        let mut r = base();
        r.disks = vec![disk("sda", read, 0)];
        r.nets = vec![net("eth0", rx, 0)];
        r
    };
    let mut model = model_of(vec![mk(0, 0), mk(100, 1000), mk(300, 5000)]);
    assert_eq!(model.net_volume("eth0"), Some((5000, 0)));
    model.clear();
    assert_eq!(model.samples, 0);
    assert!(model.stamps.is_empty());
    assert!(model.series.iter().all(|s| s.points.is_empty() && s.known() == 0 && s.peak().is_none()));
    assert!(!model.series.is_empty());
    assert_eq!(model.net_volume("eth0"), Some((0, 0)));
    model.feed(mk(500, 6000), 3.0, "t");
    assert_eq!(values(&model, Part::NetDown, "eth0"), vec![Some(1000.0)]);
    assert_eq!(model.net_volume("eth0"), Some((1000, 0)));
}

#[test]
fn kinds_follow_the_parts() {
    assert_eq!(Part::Cpu.kind(), Kind::Percent);
    assert_eq!(Part::Memory.kind(), Kind::Percent);
    assert_eq!(Part::Swap.kind(), Kind::Percent);
    for part in [Part::DiskRead, Part::DiskWrite, Part::NetDown, Part::NetUp] {
        assert_eq!(part.kind(), Kind::Rate);
    }
}

// ---------- affichage ----------

#[test]
fn percentages_and_rates_are_written_in_the_current_language() {
    assert_eq!(view::percent_text(37.4), "37 %");
    assert_eq!(view::percent_text(3.24), "3,2 %");
    assert_eq!(view::percent_text(9.96), "10 %");
    assert_eq!(view::percent_text(0.0), "0,0 %");
    assert_eq!(view::rate_text(0.0), "0 o/s");
    assert_eq!(view::rate_text(1536.0), "1,5 Ko/s");
    assert_eq!(view::rate_text(-5.0), "0 o/s");
    assert_eq!(view::value_text(Kind::Rate, None), "—");
    with_lang(Lang::En, || {
        assert_eq!(view::percent_text(3.24), "3.2 %");
        assert_eq!(view::rate_text(1536.0), "1.5 KB/s");
    });
}

#[test]
fn the_sparkline_shows_the_last_thirty_measures() {
    let mut model = Model::new(1.0);
    for i in 0..40 {
        let mut r = base();
        r.cpu = if i == 39 { 100.0 } else { 0.0 };
        model.feed(r, i as f64, "t");
    }
    let cpu = &model.series[find(&model, Part::Cpu, "")];
    let spark = view::sparkline(cpu);
    assert_eq!(spark.chars().count(), view::SPARK);
    assert_eq!(spark.chars().last(), Some('█'));
    assert_eq!(spark.chars().next(), Some('▁'));
}

#[test]
fn the_sparkline_scales_percentages_on_100_and_rates_on_their_own_maximum() {
    let mut model = Model::new(1.0);
    for (i, (cpu, read)) in [(50.0, 0u64), (50.0, 100), (50.0, 600), (50.0, 1000)].into_iter().enumerate() {
        let mut r = base();
        r.cpu = cpu;
        r.disks = vec![disk("sda", read, 0)];
        model.feed(r, i as f64, "t");
    }
    // 50 % de 100 → 3,5 sur 7 arrondi à 4 → ▅ ; le débit maximal remplit la barre.
    assert_eq!(view::sparkline(&model.series[find(&model, Part::Cpu, "")]), "▅▅▅");
    // Débits 100, 500 et 400 o/s sur un maximum de 500 : 1,4 → ▂, 7 → █, 5,6 → ▇.
    assert_eq!(view::sparkline(&model.series[find(&model, Part::DiskRead, "sda")]), "▂█▇");
}

#[test]
fn a_rate_curve_with_gaps_and_an_idle_one() {
    let mk = |read| {
        let mut r = base();
        r.disks = vec![disk("sda", read, 0)];
        r
    };
    let model = model_of(vec![mk(100), mk(100), mk(50), mk(50)]);
    // 0 puis trou puis 0 : aucune activité (maximum 0) = barres basses, trou = « · ».
    assert_eq!(view::sparkline(&model.series[find(&model, Part::DiskRead, "sda")]), "▁·▁");
}

#[test]
fn durations_and_intervals_are_short_and_translated() {
    assert_eq!(view::seconds_text(1.0), "1");
    assert_eq!(view::seconds_text(0.5), "0,5");
    assert_eq!(view::seconds_text(2.5), "2,5");
    assert_eq!(view::ago(45, 1.0), "il y a 45 s");
    assert_eq!(view::ago(89, 1.0), "il y a 89 s");
    assert_eq!(view::ago(600, 1.0), "il y a 10 min");
    assert_eq!(view::ago(60, 5.0), "il y a 5 min");
    with_lang(Lang::En, || {
        assert_eq!(view::ago(45, 1.0), "45 s ago");
        assert_eq!(view::ago(600, 1.0), "10 min ago");
        assert_eq!(view::seconds_text(0.5), "0.5");
    });
}

#[test]
fn disk_titles_read_naturally() {
    let mut d = disk("vda", 0, 0);
    assert_eq!(view::disk_title(&d), "vda (/)");
    d.name = String::new();
    assert_eq!(view::disk_title(&d), "/");
    d.name = "Windows".into();
    d.mounts = vec!["C:\\".into()];
    assert_eq!(view::disk_title(&d), "Windows (C:\\)");
    d.name = "/".into();
    d.mounts = vec!["/".into()];
    assert_eq!(view::disk_title(&d), "/");
}

fn rich_model() -> Model {
    let mk = |i: u64| {
        let mut r = base();
        r.cpu = 20.0 + i as f64;
        r.cores = vec![10.0 + i as f64, 30.0];
        r.swap_total = GIB;
        r.swap_used = GIB / 4;
        r.disks = vec![disk("vda", 1000 * i, 500 * i)];
        r.nets = vec![net("eth0", 2000 * i + 10, 100 * i + 10)];
        r
    };
    model_of((0..4).map(mk).collect())
}

#[test]
fn rows_have_one_cell_per_column_and_are_numbered_from_one() {
    let model = rich_model();
    let rows = view::rows(&model);
    assert_eq!(rows.len(), model.series.len());
    let columns = view::columns();
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.len(), columns.len());
        assert_eq!(row[0], (i + 1).to_string());
    }
    let labels: Vec<&str> = rows.iter().map(|r| r[1].as_str()).collect();
    assert_eq!(
        labels,
        ["Processeur", "Mémoire", "Mémoire d'échange", "Disque vda (/) · lecture", "Disque vda (/) · écriture", "Réseau eth0 · réception", "Réseau eth0 · émission"]
    );
    assert_eq!(rows[0][2], "23 %");
    assert_eq!(rows[0][3], "22 %"); // moyenne de 21, 22, 23
    assert_eq!(rows[0][4], "23 %");
    assert_eq!(rows[3][2], "1000 o/s");
    assert_eq!(rows[5][2], "2 Ko/s"); // 2000 o/s = 1,95 Ko, arrondi par `format_size`
}

#[test]
fn rows_and_columns_follow_the_language() {
    let model = rich_model();
    with_lang(Lang::En, || {
        let labels: Vec<String> = view::rows(&model).into_iter().map(|r| r[1].clone()).collect();
        assert_eq!(labels[0], "Processor");
        assert_eq!(labels[2], "Swap");
        assert_eq!(labels[3], "Disk vda (/) · read");
        assert_eq!(labels[5], "Network eth0 · download");
        assert_eq!(labels[6], "Network eth0 · upload");
        assert_eq!(view::columns()[2], "Now");
    });
    assert_eq!(view::columns()[2], "Maintenant");
}

#[test]
fn a_disk_label_falls_back_to_its_identifier_when_the_reading_is_gone() {
    let mut model = rich_model();
    model.last = None;
    let rows = view::rows(&model);
    assert_eq!(rows[3][1], "Disque vda · lecture");
}

#[test]
fn the_status_line_tells_where_things_are() {
    let model = rich_model();
    assert_eq!(view::status(&model, true), "3 mesure(s), une toutes les 1 s · processeur 23 % · mémoire 50 %");
    assert_eq!(view::status(&model, false), "3 mesure(s), une toutes les 1 s · processeur 23 % · mémoire 50 % · arrêté");
    let empty = Model::new(1.0);
    assert_eq!(view::status(&empty, true), "Première mesure en cours…");
    assert_eq!(view::status(&empty, false), "Arrêté, aucune mesure en mémoire.");
    with_lang(Lang::En, || {
        assert_eq!(view::status(&model, false), "3 measurement(s), one every 1 s · processor 23 % · memory 50 % · stopped");
        assert_eq!(view::status(&empty, true), "First measurement in progress…");
    });
}

// ---------- détail, courbe, export ----------

#[test]
fn a_percentage_chart_has_a_fixed_axis() {
    let model = rich_model();
    let cpu = &model.series[find(&model, Part::Cpu, "")];
    let chart = detail::chart(&model, cpu);
    assert_eq!(chart.unit, "%");
    assert_eq!(chart.ceiling, Some(100.0));
    assert_eq!(chart.points, vec![Some(21.0), Some(22.0), Some(23.0)]);
    assert_eq!(chart.threshold, None);
    assert_eq!(chart.since.as_deref(), Some("il y a 3 s"));
    assert_eq!(chart.title, "Processeur : les 3 dernières mesures");
    assert_eq!(chart.summary, "Courbe : Processeur sur les 3 dernières mesures, de 21 % à 23 %, dernière valeur 23 %.");
}

#[test]
fn a_rate_chart_picks_its_unit_from_the_largest_value() {
    let mk = |read: u64| {
        let mut r = base();
        r.disks = vec![disk("sda", read, 0)];
        r
    };
    let mib = 1024 * 1024;
    let small = model_of(vec![mk(0), mk(500), mk(1500)]);
    let chart = detail::chart(&small, &small.series[find(&small, Part::DiskRead, "sda")]);
    assert_eq!((chart.unit.as_str(), chart.points.clone(), chart.ceiling), ("o/s", vec![Some(500.0), Some(1000.0)], None));
    let large = model_of(vec![mk(0), mk(mib), mk(4 * mib + mib / 2)]);
    let chart = detail::chart(&large, &large.series[find(&large, Part::DiskRead, "sda")]);
    assert_eq!(chart.unit, "Mo/s");
    assert_eq!(chart.points, vec![Some(1.0), Some(3.5)]);
    with_lang(Lang::En, || {
        assert_eq!(detail::chart(&large, &large.series[find(&large, Part::DiskRead, "sda")]).unit, "MB/s");
    });
}

#[test]
fn rate_units_change_at_each_power_of_1024() {
    let kib = 1024u64;
    let unit_for = |rate: u64| {
        let mk = |read: u64| {
            let mut r = base();
            r.disks = vec![disk("d", read, 0)];
            r
        };
        let m = model_of(vec![mk(0), mk(rate)]);
        detail::chart(&m, &m.series[find(&m, Part::DiskRead, "d")]).unit
    };
    assert_eq!(unit_for(kib - 1), "o/s");
    assert_eq!(unit_for(kib), "Ko/s");
    assert_eq!(unit_for(kib * kib - 1), "Ko/s");
    assert_eq!(unit_for(kib * kib), "Mo/s");
    assert_eq!(unit_for(kib * kib * kib - 1), "Mo/s");
    assert_eq!(unit_for(kib * kib * kib), "Go/s");
}

#[test]
fn a_chart_without_any_valid_measure_says_so() {
    let mut model = Model::new(1.0);
    let mk = |read| {
        let mut r = base();
        r.disks = vec![disk("sda", read, 0)];
        r
    };
    model.feed(mk(10), 0.0, "a");
    model.feed(mk(20), 1.0, "b");
    model.feed(mk(5), 2.0, "c"); // compteur en arrière : trou
    let series = &model.series[find(&model, Part::DiskRead, "sda")];
    assert_eq!(series.points.iter().flatten().count(), 1);
    // Série sans aucune valeur valable :
    let mut lone = Model::new(1.0);
    lone.feed(mk(10), 0.0, "a");
    lone.feed(mk(5), 1.0, "b");
    let chart = detail::chart(&lone, &lone.series[find(&lone, Part::DiskRead, "sda")]);
    assert_eq!(chart.points, vec![None]);
    assert!(chart.summary.contains("aucune mesure valable sur les 1 dernières"), "{}", chart.summary);
    let info = detail::detail(&lone, (find(&lone, Part::DiskRead, "sda") + 1) as u64).unwrap();
    assert_eq!(info.explain, "Disque sda (/) · lecture : pas encore de mesure valable.");
}

fn detail_of(model: &Model, part: Part, key: &str) -> multitool_core::LiveDetail {
    detail::detail(model, (find(model, part, key) + 1) as u64).unwrap()
}

fn rows_of<'a>(info: &'a multitool_core::LiveDetail, title: &str) -> &'a Vec<(String, String)> {
    &info.sections.iter().find(|s| s.title == title).unwrap_or_else(|| panic!("section absente : {title}")).rows
}

fn cell<'a>(rows: &'a [(String, String)], name: &str) -> &'a str {
    rows.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or_else(|| panic!("ligne absente : {name}"))
}

#[test]
fn the_processor_detail_lists_the_model_and_every_core() {
    let model = rich_model();
    let info = detail_of(&model, Part::Cpu, "");
    assert_eq!(info.title, "Processeur");
    assert_eq!(info.explain, "Le processeur est utilisé à 23 % (moyenne 22 %, pic 23 %).");
    let stats = rows_of(&info, "Mesures de la session");
    assert_eq!((cell(stats, "Maintenant"), cell(stats, "Minimum"), cell(stats, "Pic"), cell(stats, "Mesures valables")), ("23 %", "21 %", "23 %", "3"));
    let cpu = rows_of(&info, "Processeur");
    assert_eq!((cell(cpu, "Modèle"), cell(cpu, "Cœurs logiques")), ("Test CPU", "2"));
    let cores = rows_of(&info, "Utilisation par cœur, à l'instant");
    assert_eq!((cell(cores, "Cœur 1"), cell(cores, "Cœur 2")), ("13 %", "30 %"));
    assert!(info.chart.is_some());
}

#[test]
fn a_huge_core_count_is_cut_in_the_detail() {
    let mut r = base();
    r.cores = vec![5.0; 130];
    let model = model_of(vec![r.clone(), r]);
    let info = detail_of(&model, Part::Cpu, "");
    let cores = rows_of(&info, "Utilisation par cœur, à l'instant");
    assert_eq!(cores.len(), 129);
    assert_eq!(cores[128], ("…".to_string(), "2 autres cœurs".to_string()));
}

#[test]
fn memory_and_swap_details_give_amounts_and_shares() {
    let model = rich_model();
    let info = detail_of(&model, Part::Memory, "");
    let ram = rows_of(&info, "Mémoire vive");
    assert_eq!(cell(ram, "Utilisée"), "4 Go sur 8 Go (50 %)");
    assert_eq!(cell(ram, "Disponible"), "3 Go");
    assert_eq!(cell(ram, "Échange"), "256 Mo sur 1 Go (25 %)");
    assert_eq!(info.explain, "La mémoire est occupée à 50 % (moyenne 50 %, pic 50 %).");
    let swap = detail_of(&model, Part::Swap, "");
    assert_eq!(cell(rows_of(&swap, "Mémoire d'échange"), "Utilisée"), "256 Mo sur 1 Go (25 %)");
    // Sans échange : la ligne le dit.
    let plain = model_of(vec![base(), base()]);
    assert_eq!(cell(rows_of(&detail_of(&plain, Part::Memory, ""), "Mémoire vive"), "Échange"), "aucun");
}

#[test]
fn the_disk_detail_gives_device_space_and_session_volume() {
    let model = rich_model();
    let info = detail_of(&model, Part::DiskWrite, "vda");
    assert_eq!(info.title, "Disque vda (/) · écriture");
    let disk = rows_of(&info, "Disque");
    assert_eq!(cell(disk, "Nom"), "vda (/)");
    assert_eq!(cell(disk, "Périphérique"), "/dev/vda");
    assert_eq!(cell(disk, "Monté sur"), "/");
    assert_eq!(cell(disk, "Système de fichiers"), "ext4");
    assert_eq!(cell(disk, "Occupé (capacité moins libre)"), "60 Go sur 100 Go (60 %)");
    assert_eq!(cell(disk, "Libre"), "40 Go");
    let volume = rows_of(&info, "Volume depuis le début de la session");
    assert_eq!((cell(volume, "Lu"), cell(volume, "Écrit")), ("2,9 Ko", "1,5 Ko"));
    assert_eq!(detail_of(&model, Part::DiskRead, "vda").title, "Disque vda (/) · lecture");
}

#[test]
fn the_network_detail_gives_the_adapter_and_session_volume() {
    let model = rich_model();
    let info = detail_of(&model, Part::NetUp, "eth0");
    assert_eq!(cell(rows_of(&info, "Carte réseau"), "Nom"), "eth0");
    let volume = rows_of(&info, "Volume depuis le début de la session");
    assert_eq!((cell(volume, "Reçu"), cell(volume, "Émis")), ("5,9 Ko", "300 o"));
    assert!(info.explain.starts_with("Réseau eth0 · émission : 100 o/s en ce moment"), "{}", info.explain);
}

#[test]
fn the_detail_follows_the_language() {
    let model = rich_model();
    with_lang(Lang::En, || {
        let info = detail_of(&model, Part::Cpu, "");
        assert_eq!(info.explain, "The processor is 23 % busy (average 22 %, peak 23 %).");
        assert_eq!(cell(rows_of(&info, "Session measurements"), "Now"), "23 %");
        assert_eq!(cell(rows_of(&info, "Processor"), "Logical cores"), "2");
        assert_eq!(info.chart.unwrap().since.as_deref(), Some("3 s ago"));
        let disk = detail_of(&model, Part::DiskRead, "vda");
        assert_eq!(cell(rows_of(&disk, "Volume since the session began"), "Read"), "2.9 KB");
    });
}

#[test]
fn unknown_rows_have_no_detail() {
    let model = rich_model();
    assert!(detail::detail(&model, 0).is_none());
    assert!(detail::detail(&model, (model.series.len() + 1) as u64).is_none());
    assert!(detail::detail(&Model::new(1.0), 1).is_none());
}

#[test]
fn the_csv_has_one_line_per_measure_and_aligns_late_curves() {
    let mut late = base();
    late.nets = vec![net("eth0", 100, 100)];
    let mut later = base();
    later.nets = vec![net("eth0", 300, 150)];
    let mut model = Model::new(1.0);
    model.feed(base(), 0.0, "10:00:00");
    model.feed(late.clone(), 1.0, "10:00:01");
    model.feed(later, 2.0, "10:00:02");
    let text = detail::csv(&model);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "Heure,Processeur (%),Mémoire (%),Réseau eth0 · réception (o/s),Réseau eth0 · émission (o/s)");
    // La carte n'a une courbe qu'à partir du deuxième relevé réel : la première ligne est vide pour elle.
    assert_eq!(lines[1], "10:00:01,10.00,50.00,,");
    assert_eq!(lines[2], "10:00:02,10.00,50.00,200,50");
    assert_eq!(lines.len(), 3);
}

#[test]
fn the_csv_quotes_awkward_names_and_leaves_gaps_empty() {
    let mut a = base();
    a.disks = vec![DiskReading { id: "x".into(), name: "Données, \"sauvegarde\"".into(), mounts: vec!["D:".into()], ..disk("x", 0, 0) }];
    let mut b = a.clone();
    b.disks[0].read_total = 50;
    let mut c = a.clone();
    c.disks[0].read_total = 10; // en arrière : trou
    let model = model_of(vec![a, b, c]);
    let text = detail::csv(&model);
    let head = text.lines().next().unwrap();
    assert!(head.contains("\"Disque Données, \"\"sauvegarde\"\" (D:) · lecture (o/s)\""), "{head}");
    let last = text.lines().last().unwrap();
    assert!(last.starts_with("12:00:02,") && last.contains(",,"), "{last}");
    with_lang(Lang::En, || {
        assert!(detail::csv(&model).starts_with("Time,Processor (%),Memory (%),\"Disk Données"));
        assert!(detail::csv(&model).lines().next().unwrap().contains("(B/s)"));
    });
}

#[test]
fn the_summary_lists_each_curve() {
    let model = rich_model();
    let rows = detail::summary_rows(&model);
    assert_eq!(rows.len(), model.series.len());
    assert_eq!(rows[0], ("Processeur".to_string(), "maintenant 23 % · moyenne 22 % · pic 23 %".to_string()));
}

// ---------- session en direct ----------

/// Relevés d'une machine qui s'active : le processeur passe de 10 à 10 + n %, un disque lit 1000 o à chaque relevé.
fn script(count: usize) -> Vec<Reading> {
    (0..count as u64)
        .map(|i| {
            let mut r = base();
            r.cpu = 10.0 + i as f64;
            r.disks = vec![disk("sda", 1000 * i, 0)];
            r
        })
        .collect()
}

fn start(count: usize, interval_ms: u64) -> Arc<Session> {
    Session::start(Box::new(Scripted::new(script(count))), Duration::from_millis(interval_ms), 10.0, Limits::default())
}

fn wait_for(session: &Session, samples: u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while session.samples() < samples {
        assert!(Instant::now() < deadline, "la session n'a pas produit {samples} mesures à temps");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_session_collects_measures_and_hands_the_table_over_whole() {
    let session = start(50, 10);
    wait_for(&session, 3);
    let poll = session.poll(0, "").unwrap();
    assert!(poll.snapshot, "le tableau est remplacé en bloc à chaque lecture");
    assert!(poll.running);
    assert!(poll.alerts.is_empty());
    assert_eq!(poll.total as usize, poll.rows.len());
    assert!(poll.rows.len() >= 4, "{:?}", poll.rows);
    assert_eq!(poll.rows[0][1], "Processeur");
    assert_eq!(poll.rows[0].len(), session.columns().len());
    assert!(poll.status.contains("mesure(s)"), "{}", poll.status);
    session.stop();
}

#[test]
fn stopping_keeps_the_data_and_ends_the_thread() {
    let session = start(50, 10);
    wait_for(&session, 2);
    session.stop();
    let first = session.poll(0, "").unwrap();
    let after = session.samples();
    assert!(!first.running);
    assert!(first.status.ends_with("arrêté"), "{}", first.status);
    std::thread::sleep(Duration::from_millis(80));
    let second = session.poll(0, "").unwrap();
    assert_eq!((first.status, session.samples()), (second.status, after), "plus aucune mesure après l'arrêt");
    assert!(session.detail(1).is_some(), "les données restent consultables");
    session.stop(); // arrêter deux fois ne pose pas de problème
}

struct Flagged {
    inner: Scripted,
    dropped: Arc<AtomicBool>,
}

impl Probe for Flagged {
    fn read(&mut self) -> Reading {
        self.inner.read()
    }
}

impl Drop for Flagged {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

#[test]
fn a_dropped_session_does_not_leave_its_thread_behind() {
    let dropped = Arc::new(AtomicBool::new(false));
    let probe = Flagged { inner: Scripted::new(script(100)), dropped: Arc::clone(&dropped) };
    let session = Session::start(Box::new(probe), Duration::from_millis(10), 10.0, Limits::default());
    wait_for(&session, 1);
    drop(session);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !dropped.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "le fil de mesure tourne encore après la fermeture de la session");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn clearing_a_session_starts_the_history_over() {
    let session = start(500, 20);
    wait_for(&session, 25);
    let before = session.samples();
    session.clear();
    let (now, poll) = (session.samples(), session.poll(0, "").unwrap());
    // Le compteur repart de zéro : même sur un ordinateur lent, il reste très en dessous de ce qu'il valait.
    assert!(now < before / 2, "après « Vider » le compteur de mesures repart de zéro : {now} (avant : {before})");
    assert!(!poll.rows.is_empty(), "les lignes restent affichées");
    session.stop();
}

#[test]
fn the_session_offers_the_right_buttons() {
    let session = start(10, 50);
    let features = session.features();
    assert!(features.select_first);
    assert!(features.detail && features.clear);
    assert!(!features.follow && !features.summary);
    assert_eq!(features.filter_hint, None);
    assert_eq!(features.exports.len(), 1);
    assert_eq!((features.exports[0].format.as_str(), features.exports[0].extension.as_str()), ("csv", "csv"));
    session.stop();
}

#[test]
fn a_session_exports_its_history_as_csv() {
    let session = start(50, 10);
    wait_for(&session, 3);
    session.stop();
    let dir = std::env::temp_dir().join(format!("mt-perf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mesures.csv");
    let written = session.export("csv", "", path.to_str().unwrap()).unwrap();
    assert_eq!(written, path.to_str().unwrap());
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("Heure,Processeur (%),Mémoire (%),"), "{text}");
    assert!(text.lines().count() >= 4);
    assert!(session.export("pcap", "", path.to_str().unwrap()).unwrap_err().contains("Format inconnu"));
    let bad = dir.join("absent").join("x.csv");
    assert!(session.export("csv", "", bad.to_str().unwrap()).unwrap_err().contains("Écriture impossible"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_session_summary_has_one_row_per_curve() {
    let session = start(50, 10);
    wait_for(&session, 2);
    session.stop();
    let output = session.summary("");
    let grid = output.grid.expect("tableau");
    assert_eq!(grid.rows.len(), output.table.len());
    assert!(output.table.iter().any(|e| e.label == "Processeur"));
}

// ---------- outil et système réel ----------

#[test]
fn the_tool_is_described_for_the_registry() {
    let info = PerformanceMonitor.info();
    assert_eq!((info.id.as_str(), info.category.as_str(), info.order), ("performance_monitor", "Système", 45));
    assert!(info.live);
    let fields = PerformanceMonitor.fields();
    let ids: Vec<&str> = fields.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["interval", "history", "alert_cpu", "alert_memory", "alert_disk", "alert_network", "alert_hold"]);
    assert_eq!(fields[0].id, "interval");
    assert_eq!(fields[0].default, Some(json!(1)));
}

#[test]
fn the_command_line_explains_that_the_tool_is_live() {
    let error = PerformanceMonitor.run(&Input::default()).unwrap_err().to_string();
    assert!(error.contains("en direct"), "{error}");
}

#[test]
fn the_interval_is_kept_within_its_bounds() {
    // Un intervalle absurde est ramené entre 0,5 et 10 s ; la ligne d'état l'annonce dès la deuxième mesure.
    let started = |value: f64| PerformanceMonitor.start_live(&Input::new().with("interval", value)).unwrap();
    let fast = started(0.01);
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        let status = fast.poll(0, "").unwrap().status;
        if status.contains("mesure(s)") {
            break status;
        }
        assert!(Instant::now() < deadline, "pas de mesure : {status}");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.contains("toutes les 0,5 s"), "{status}");
    fast.stop();
    let slow = started(99.0);
    assert!(slow.poll(0, "").unwrap().running);
    slow.stop();
}

#[test]
fn loopback_interfaces_are_recognised() {
    for name in ["lo", "lo0", "LO", "Loopback Pseudo-Interface 1"] {
        assert!(is_loopback(name), "{name}");
    }
    for name in ["eth0", "wlan0", "Ethernet", "Wi-Fi", "docker0", "vlo0"] {
        assert!(!is_loopback(name), "{name}");
    }
}

#[test]
fn the_real_system_gives_plausible_readings() {
    let mut probe = SysProbe::new();
    std::thread::sleep(Duration::from_millis(300));
    let first = probe.read();
    std::thread::sleep(Duration::from_millis(300));
    let second = probe.read();
    for r in [&first, &second] {
        assert!((0.0..=100.0).contains(&r.cpu), "{}", r.cpu);
        assert!(!r.cores.is_empty());
        assert!(r.cores.iter().all(|c| (0.0..=100.0).contains(c)));
        assert!(r.memory_total > 0 && r.memory_used <= r.memory_total, "{} / {}", r.memory_used, r.memory_total);
        assert!(r.swap_used <= r.swap_total);
        assert!(r.nets.iter().all(|n| !is_loopback(&n.id)));
        let ids: Vec<&String> = r.disks.iter().map(|d| &d.id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids, sorted, "disques triés et sans doublon");
        assert!(r.disks.iter().all(|d| d.total > 0 && d.available <= d.total && !d.mounts.is_empty()));
    }
    // Les compteurs cumulés ne reculent pas entre deux relevés rapprochés.
    for d in &second.disks {
        if let Some(before) = first.disks.iter().find(|x| x.id == d.id) {
            assert!(d.read_total >= before.read_total && d.written_total >= before.written_total, "{}", d.id);
        }
    }
    for n in &second.nets {
        if let Some(before) = first.nets.iter().find(|x| x.id == n.id) {
            assert!(n.received_total >= before.received_total && n.sent_total >= before.sent_total, "{}", n.id);
        }
    }
}

fn raw(name: &str, mount: &str, fs: &str, total: u64) -> RawDisk {
    RawDisk { name: name.into(), mount: mount.into(), file_system: fs.into(), total, available: total / 2, read_total: 7, written_total: 9 }
}

#[test]
fn disks_are_filtered_merged_and_sorted() {
    let list = merge_disks(
        vec![
            raw("/dev/vdb", "/data", "ext4", 100),
            raw("/dev/vda", "/", "ext4", 100),
            raw("tmpfs", "/dev/shm", "tmpfs", 100),
            raw("overlay", "/var/lib/x", "overlay", 100),
            raw("/dev/loop0", "/snap/a", "squashfs", 100),
            raw("/dev/sdz", "/vide", "ext4", 0),
            raw("/dev/vda", "/boot-bind", "ext4", 100),
        ],
        false,
    );
    let ids: Vec<&str> = list.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, ["/dev/vda", "/dev/vdb"]);
    assert_eq!(list[0].mounts, ["/", "/boot-bind"]);
    assert_eq!((list[0].total, list[0].available, list[0].read_total, list[0].written_total), (100, 50, 7, 9));
    assert_eq!(list[0].file_system, "ext4");
}

#[test]
fn on_windows_the_mount_point_identifies_the_volume_and_empty_names_fall_back_to_it() {
    // Deux lecteurs de même étiquette restent deux lignes ; l'identifiant est la lettre du lecteur.
    let list = merge_disks(vec![raw("Données", "D:\\", "ntfs", 10), raw("Données", "E:\\", "ntfs", 10), raw("", "C:\\", "ntfs", 10)], true);
    let ids: Vec<&str> = list.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, ["C:\\", "D:\\", "E:\\"]);
    assert_eq!(list[1].name, "Données");
    // Ailleurs, un périphérique sans nom est identifié par son point de montage.
    let list = merge_disks(vec![raw("", "/mnt/usb", "vfat", 10)], false);
    assert_eq!(list[0].id, "/mnt/usb");
}

#[test]
fn adapters_are_sorted_and_the_loopback_is_left_out() {
    let list = sorted_nets(vec![net("wlan0", 1, 1), net("lo", 5, 5), net("eth0", 2, 2), net("Loopback Pseudo-Interface 1", 3, 3), net("docker0", 0, 0)]);
    let ids: Vec<&str> = list.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids, ["docker0", "eth0", "wlan0"]);
}

#[test]
fn the_interval_is_read_and_clamped() {
    let of = |value: serde_json::Value| interval_of(&Input::new().with("interval", value));
    assert_eq!(of(json!(2)), 2.0);
    assert_eq!(of(json!("0,7")), 0.7);
    assert_eq!(of(json!(0.01)), MIN_INTERVAL);
    assert_eq!(of(json!(99)), MAX_INTERVAL);
    assert_eq!(of(json!(-3)), MIN_INTERVAL);
    assert_eq!(interval_of(&Input::new()), 1.0);
    assert_eq!(of(json!("n'importe quoi")), 1.0);
    // Du texte comme « nan » ou « inf » se lit comme un nombre en Rust : il ne doit pas arriver jusqu'à la durée du minuteur.
    assert_eq!(of(json!("nan")), 1.0);
    assert_eq!(of(json!("inf")), 1.0);
    assert_eq!(of(json!("-inf")), 1.0);
    assert_eq!((MIN_INTERVAL, MAX_INTERVAL), (0.5, 10.0));
    match &PerformanceMonitor.fields()[0].kind {
        multitool_core::FieldKind::Number { min, max } => assert_eq!((*min, *max), (Some(0.5), Some(10.0))),
        other => panic!("champ numérique attendu : {other:?}"),
    }
}

struct Timed {
    inner: Scripted,
    at: Arc<std::sync::Mutex<Vec<Instant>>>,
    pause_on: usize,
}

impl Probe for Timed {
    fn read(&mut self) -> Reading {
        let count = {
            let mut at = self.at.lock().unwrap();
            at.push(Instant::now());
            at.len()
        };
        if count == self.pause_on {
            std::thread::sleep(Duration::from_millis(300)); // le système s'est endormi un instant
        }
        self.inner.read()
    }
}

#[test]
fn a_long_pause_does_not_trigger_a_burst_of_catch_up_readings() {
    let at = Arc::new(std::sync::Mutex::new(Vec::new()));
    let probe = Timed { inner: Scripted::new(script(100)), at: Arc::clone(&at), pause_on: 3 };
    let session = Session::start(Box::new(probe), Duration::from_millis(30), 10.0, Limits::default());
    let deadline = Instant::now() + Duration::from_secs(10);
    while at.lock().unwrap().len() < 14 {
        assert!(Instant::now() < deadline, "pas assez de relevés");
        std::thread::sleep(Duration::from_millis(10));
    }
    session.stop();
    let times = at.lock().unwrap().clone();
    let gaps: Vec<u128> = times.windows(2).map(|w| w[1].duration_since(w[0]).as_millis()).collect();
    // Après la pause (3e relevé), les relevés reprennent à rythme normal. Sans la règle de non-rattrapage, la dizaine de
    // relevés « en retard » (300 ms pour 30 ms) arriveraient presque collés ; on tolère deux écarts courts pour qu'un
    // ordinateur lent ou chargé ne fasse pas échouer le test.
    let close = gaps[3..].iter().filter(|g| **g < 15).count();
    assert!(close <= 2, "rafale de rattrapage : {gaps:?}");
}

#[test]
fn the_next_reading_keeps_the_pace_and_never_catches_up_or_repeats() {
    use super::session::after;
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let interval = Duration::from_millis(100);
    // À l'heure, ou un peu en retard : la cadence fixe est gardée (pas de dérive).
    assert_eq!(after(at(1000), interval, at(1000)), at(1100));
    assert_eq!(after(at(1000), interval, at(1040)), at(1100));
    assert_eq!(after(at(1000), interval, at(1099)), at(1100));
    // En retard de plus d'un intervalle (veille, forte charge) : pas de rattrapage, pas de relevé aussitôt après :
    // le suivant est à un intervalle d'ici.
    assert_eq!(after(at(1000), interval, at(1100)), at(1200));
    assert_eq!(after(at(1000), interval, at(1450)), at(1550));
}

#[test]
fn stopping_returns_only_once_the_thread_has_ended() {
    let dropped = Arc::new(AtomicBool::new(false));
    let probe = Flagged { inner: Scripted::new(script(100)), dropped: Arc::clone(&dropped) };
    let session = Session::start(Box::new(probe), Duration::from_millis(10), 10.0, Limits::default());
    wait_for(&session, 1);
    session.stop();
    assert!(dropped.load(Ordering::SeqCst), "stop() doit attendre la fin du fil de mesure");
}

// ----------------------------------------------------------------------------------------------- alertes et long historique

use super::detail::condense;
use super::model::capacity;

/// Un relevé où seul le processeur compte.
fn cpu(value: f64) -> Reading {
    Reading { cpu: value, memory_used: 1, memory_total: 2, ..Reading::default() }
}

/// Suivi d'une suite de valeurs du processeur, une par seconde, seuil à 80 % ; renvoie le modèle et les alertes.
fn watched(values: &[f64], hold: f64) -> (Model, Vec<String>) {
    let mut model = Model::new(1.0).with(10.0, Limits { cpu: Some(80.0), hold, ..Limits::default() });
    model.feed(cpu(0.0), 0.0, "start");
    for (i, v) in values.iter().enumerate() {
        model.feed(cpu(*v), i as f64 + 1.0, &format!("t{}", i + 1));
    }
    let lines = model.alarm.log.lines();
    (model, lines)
}

#[test]
fn an_alert_needs_a_lasting_excess_and_fires_once() {
    let (model, lines) = watched(&[50.0, 95.0, 95.0, 95.0, 96.0, 97.0, 98.0], 3.0);
    assert_eq!(lines, ["t5  ⚠ Processeur : au-dessus de 80 % depuis 3 s (maintenant 96 %)."]);
    assert_eq!(model.alarm.active(), 1);
    assert_eq!(super::view::rows(&model)[0][2], "⚠ 98 %");
    assert!(super::view::status(&model, true).ends_with("⚠ 1 alerte(s) en cours"));
    let (model, lines) = watched(&[95.0, 95.0, 95.0, 50.0, 95.0, 95.0, 95.0, 50.0], 3.0);
    assert!(lines.is_empty() && model.alarm.active() == 0, "aucun dépassement n'a duré : {lines:?}");
    assert!(watched(&[80.0; 20], 3.0).1.is_empty(), "le seuil lui-même n'est pas un dépassement");
}

#[test]
fn an_alert_ends_only_after_a_lasting_return() {
    let mut values = vec![95.0; 4];
    values.extend([10.0, 95.0, 10.0, 95.0, 10.0, 10.0, 10.0, 10.0]);
    let (model, lines) = watched(&values, 3.0);
    assert_eq!(lines, ["t4  ⚠ Processeur : au-dessus de 80 % depuis 3 s (maintenant 95 %).", "t12  ✔ Processeur : revenu sous 80 % (maintenant 10 %)."]);
    assert_eq!(model.alarm.active(), 0);
}

#[test]
fn each_disk_has_its_own_alert_and_a_removed_one_does_not_stay_stuck() {
    let mib = 1024 * 1024;
    let disk = |id: &str, total: u64| DiskReading { id: id.into(), name: id.into(), mounts: vec![format!("/{id}")], read_total: 1, written_total: total, ..DiskReading::default() };
    let mut model = Model::new(1.0).with(10.0, Limits { disk: Some(50.0 * mib as f64), hold: 2.0, ..Limits::default() });
    for i in 0..5u64 {
        model.feed(Reading { disks: vec![disk("a", i * 90 * mib), disk("b", i * mib)], ..cpu(99.0) }, i as f64, &format!("t{i}"));
    }
    assert_eq!(model.alarm.log.lines(), ["t3  ⚠ Disque a (/a) · écriture : au-dessus de 50 Mo/s depuis 2 s (maintenant 90 Mo/s)."], "ni le processeur (sans seuil) ni l'autre disque");
    for i in 5..9u64 {
        model.feed(Reading { disks: vec![disk("b", i * mib)], ..cpu(99.0) }, i as f64, &format!("t{i}"));
    }
    assert_eq!(model.alarm.active(), 0);
    let index = model.series.iter().position(|s| s.key == "b" && s.part == Part::DiskWrite).unwrap();
    let info = detail::detail(&model, index as u64 + 1).unwrap();
    let chart = info.chart.unwrap();
    assert_eq!((chart.threshold, chart.unit.as_str()), (Some(50.0), "Mo/s"), "l'unité tient compte du seuil");
    assert!(info.sections.iter().any(|s| s.title == "Alerte" && s.rows[0].1 == "50 Mo/s pendant 2 s"));
}

#[test]
fn the_session_hands_each_alert_once_and_clearing_forgets_them() {
    let script: Vec<Reading> = (0..200).map(|_| cpu(99.0)).collect();
    let session = Session::start(Box::new(Scripted::new(script)), Duration::from_millis(20), 10.0, Limits { cpu: Some(50.0), hold: 0.1, ..Limits::default() });
    wait_for(&session, 12);
    let first = session.poll(0, "").unwrap();
    assert_eq!((first.alerts.len(), first.cursor), (1, 1), "{:?}", first.alerts);
    assert!(session.poll(first.cursor, "").unwrap().alerts.is_empty());
    assert!(session.features().summary);
    let summary = session.summary("");
    assert!(summary.text.contains("⚠ Processeur") && summary.table.iter().any(|e| e.label == "Seuil du processeur" && e.value == "50 % pendant 0,1 s"), "{summary:?}");
    session.stop();
    session.clear();
    let poll = session.poll(0, "").unwrap();
    assert!(poll.alerts.is_empty() && poll.cursor == 0);
}

#[test]
fn alerts_are_translated() {
    with_lang(Lang::En, || {
        let (model, lines) = watched(&[95.0; 5], 2.0);
        assert_eq!(lines, ["t3  ⚠ Processor: above 80 % for 2 s (now 95 %)."]);
        assert!(super::view::status(&model, true).ends_with("⚠ 1 alert(s) ongoing"));
    });
}

#[test]
fn the_form_gives_the_limits_and_the_history() {
    let input = Input::new().with("alert_cpu", 90.0).with("alert_memory", "").with("alert_disk", "1,5").with("alert_network", 0.0).with("history", "240");
    let limits = super::limits_of(&input);
    assert_eq!((limits.cpu, limits.memory, limits.disk, limits.net, limits.hold), (Some(90.0), None, Some(1.5 * 1024.0 * 1024.0), None, 10.0));
    assert_eq!((super::minutes_of(&input), super::minutes_of(&Input::new())), (240.0, 10.0));
    assert_eq!(super::minutes_of(&Input::new().with("history", "99999")), 720.0);
    assert_eq!([capacity(10.0, 1.0), capacity(10.0, 0.5), capacity(10.0, 10.0), capacity(720.0, 0.5), capacity(60.0, 1.0)], [600, 1200, 600, 86_400, 3600]);
}

#[test]
fn a_longer_history_is_kept_and_no_more() {
    let mut model = Model::new(1.0).with(30.0, Limits::default());
    for i in 0..2000 {
        model.feed(cpu(i as f64 % 100.0), i as f64, "t");
    }
    assert_eq!((model.series[0].points.len(), model.stamps.len(), model.samples), (1800, 1800, 1999));
    let chart = detail::chart(&model, &model.series[0]);
    assert!(chart.points.len() <= 602, "{}", chart.points.len());
    assert_eq!(chart.since.as_deref(), Some("il y a 30 min"));
    assert_eq!(chart.title, "Processeur : les 1800 dernières mesures (minimum et maximum par tranche de 6)");
    assert_eq!(detail::csv(&model).lines().count(), 1801, "l'export garde toutes les mesures");
    assert_eq!([super::view::ago(7200, 1.0), super::view::ago(43200, 1.0), super::view::ago(9000, 1.0)], ["il y a 2 h", "il y a 12 h", "il y a 2 h 30"]);
}

#[test]
fn a_condensed_curve_keeps_every_peak_and_does_not_shake() {
    let mut points: Vec<Option<f64>> = (0..5000).map(|i| Some(10.0 + (i % 7) as f64)).collect();
    points[3210] = Some(99.0);
    points[1234] = Some(0.5);
    for p in &mut points[2000..2100] {
        *p = None;
    }
    let (short, size) = condense(&points, 0);
    assert_eq!((size, short.len()), (17, 590));
    let values = || short.iter().flatten().copied();
    assert_eq!((values().fold(f64::MIN, f64::max), values().fold(f64::MAX, f64::min)), (99.0, 0.5));
    assert!(short.iter().filter(|p| p.is_none()).count() >= 8, "le trou reste visible");
    // Une mesure de plus : les tranches pleines, au milieu, sont exactement les mêmes.
    let mut next = points.clone();
    next.remove(0);
    next.push(Some(12.0));
    let (later, _) = condense(&next, 1);
    assert_eq!(short[2..short.len() - 2], later[2..short.len() - 2]);
    // Une montée puis une descente dans la même tranche : l'ordre d'arrivée est respecté.
    let ramp: Vec<Option<f64>> = (0..1200).rev().map(|i| Some(i as f64)).collect();
    assert!(condense(&ramp, 0).0.windows(2).all(|w| w[0] > w[1]));
    assert_eq!(condense(&points[..600], 0), (points[..600].to_vec(), 1));
}
