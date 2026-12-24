//! Essais de la reprise, des nouvelles tentatives et de la file d'attente contre un faux serveur
//! qui coupe des connexions et gère `Range` / `If-Range` (voir `testserver.rs`).

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use multitool_core::{Input, Output, ProgressUpdate, UtilityError};

use super::partial::{Meta, Partial};
use super::testserver::{self, clip, Server};
use super::{direct, execute, execute_with_delay, queue};

fn dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mt-resume-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn options(resume: bool, retries: u32) -> direct::Options {
    direct::Options { resume, retries, retry_delay: Duration::from_millis(5) }
}

/// Télécharge en direct et renvoie le fichier enregistré.
fn fetch(server: &Server, path: &str, dir: &Path, options: direct::Options) -> Result<direct::Saved, UtilityError> {
    match direct::download(&format!("{}{path}", server.url), dir, options, &|_| {})? {
        direct::Outcome::Saved(saved) => Ok(saved),
        direct::Outcome::NotAFile(reason) => panic!("pas un fichier : {reason}"),
    }
}

fn run(urls: &str, dir: &Path, resume: &str, retries: u32) -> Result<Output, UtilityError> {
    let input = Input::new()
        .with("url", urls)
        .with("folder", dir.to_str().unwrap())
        .with("quality", "best")
        .with("resume", resume)
        .with("retries", retries);
    // Attente minuscule entre deux tentatives : les essais n'ont pas à patienter.
    execute_with_delay(&input, &|_| {}, &|| None, Duration::from_millis(5))
}

fn row(output: &Output, label: &str) -> String {
    output.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default()
}

#[test]
fn a_cut_download_resumes_where_it_stopped_in_the_same_run() {
    let server = testserver::start();
    let dir = dir("same-run");
    let saved = fetch(&server, "/flaky.mp4", &dir, options(true, 2)).unwrap();
    assert_eq!(saved.retries, 1);
    assert_eq!(saved.resumed_from, 200 * 1024);
    assert_eq!(saved.bytes, testserver::SIZE as u64);
    assert_eq!(fs::read(dir.join("flaky.mp4")).unwrap(), clip(1));
    assert_eq!(entries(&dir), ["flaky.mp4"], "ni .part ni fiche ne restent");
    // La deuxième requête demande la suite, avec le validateur reçu la première fois.
    let requests = server.requests("/flaky.mp4");
    assert_eq!(requests, ["/flaky.mp4|-|-", "/flaky.mp4|bytes=204800-|\"a1\""]);
}

#[test]
fn when_retries_run_out_the_partial_is_kept_and_the_next_run_finishes_it() {
    let server = testserver::start();
    let dir = dir("next-run");
    let error = fetch(&server, "/flaky2.mp4", &dir, options(true, 1)).err().unwrap().to_string();
    assert!(error.contains("conservés") && error.contains("relancez"), "{error}");
    assert_eq!(entries(&dir), ["flaky2.mp4.part", "flaky2.mp4.part.json"]);
    assert_eq!(fs::metadata(dir.join("flaky2.mp4.part")).unwrap().len(), 200 * 1024);

    let saved = fetch(&server, "/flaky2.mp4", &dir, options(true, 0)).unwrap();
    assert_eq!(saved.resumed_from, 200 * 1024);
    assert_eq!(fs::read(dir.join("flaky2.mp4")).unwrap(), clip(1));
    assert_eq!(entries(&dir), ["flaky2.mp4"]);
}

#[test]
fn without_resume_an_interrupted_download_leaves_nothing_and_restarts_from_zero() {
    let server = testserver::start();
    let dir = dir("no-resume");
    assert!(fetch(&server, "/flaky.mp4", &dir, options(false, 0)).is_err());
    assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));
    let saved = fetch(&server, "/flaky.mp4", &dir, options(false, 0)).unwrap();
    assert_eq!(saved.resumed_from, 0);
    assert_eq!(fs::read(dir.join("flaky.mp4")).unwrap(), clip(1));
    assert!(server.requests("/flaky.mp4").iter().all(|r| r.ends_with("|-|-")), "aucune requête Range");
}

#[test]
fn refusing_to_resume_discards_an_old_partial() {
    let server = testserver::start();
    let dir = dir("discard-old");
    assert!(fetch(&server, "/flaky2.mp4", &dir, options(true, 0)).is_err());
    assert!(dir.join("flaky2.mp4.part").exists());
    let saved = fetch(&server, "/flaky2.mp4", &dir, options(false, 0)).unwrap_err();
    // le début a été jeté : la 2e requête repart de zéro (et est coupée à son tour, le serveur coupe 2 fois)
    assert!(saved.to_string().contains("interrompu") || saved.to_string().contains("incomplet"));
    assert!(server.requests("/flaky2.mp4").iter().skip(1).all(|r| r.ends_with("|-|-")));
    assert!(entries(&dir).is_empty());
}

#[test]
fn a_file_that_changed_on_the_server_restarts_from_zero() {
    let server = testserver::start();
    let dir = dir("changed");
    assert!(fetch(&server, "/changes.mp4", &dir, options(true, 0)).is_err());
    let saved = fetch(&server, "/changes.mp4", &dir, options(true, 0)).unwrap();
    assert_eq!(saved.resumed_from, 0, "le serveur a répondu 200 : la reprise n'a pas eu lieu");
    assert_eq!(fs::read(dir.join("changes.mp4")).unwrap(), clip(2), "jamais deux versions collées");
    assert_eq!(server.requests("/changes.mp4")[1], "/changes.mp4|bytes=204800-|\"c1\"");
    assert_eq!(entries(&dir), ["changes.mp4"]);
}

#[test]
fn a_server_that_ignores_ranges_restarts_cleanly() {
    let server = testserver::start();
    let dir = dir("norange");
    let saved = fetch(&server, "/norange.mp4", &dir, options(true, 2)).unwrap();
    assert_eq!(saved.retries, 1);
    assert_eq!(saved.resumed_from, 0);
    assert_eq!(fs::read(dir.join("norange.mp4")).unwrap(), clip(1));
    assert_eq!(entries(&dir), ["norange.mp4"]);
}

#[test]
fn without_a_strong_validator_nothing_is_kept_and_nothing_is_retried() {
    let server = testserver::start();
    for path in ["/weak.mp4", "/noetag.mp4"] {
        let dir = dir(&path[1..5]);
        let error = fetch(&server, path, &dir, options(true, 3)).err().unwrap().to_string();
        assert!(error.contains("interrompu") || error.contains("incomplet"), "{path} : {error}");
        assert!(!error.contains("conservés"), "{error}");
        assert!(entries(&dir).is_empty(), "{path} : {:?}", entries(&dir));
        assert_eq!(server.requests(path).len(), 1, "{path} : pas de nouvelle tentative possible");
    }
}

#[test]
fn a_last_modified_date_alone_is_enough_to_resume() {
    // « /flaky.mp4 » annonce aussi Last-Modified : on retire l'ETag de la fiche pour ne garder que la date.
    let server = testserver::start();
    let dir = dir("date");
    assert!(fetch(&server, "/flaky.mp4", &dir, options(true, 0)).is_err());
    let found = super::partial::find(&dir, &format!("{}/flaky.mp4", server.url)).unwrap();
    let mut meta = found.meta.clone();
    meta.validator = "Wed, 01 Jan 2031 00:00:00 GMT".into();
    Partial { meta, ..found }.save();
    let saved = fetch(&server, "/flaky.mp4", &dir, options(true, 0)).unwrap();
    assert_eq!(saved.resumed_from, 200 * 1024);
    assert_eq!(fs::read(dir.join("flaky.mp4")).unwrap(), clip(1));
    assert_eq!(server.requests("/flaky.mp4")[1], "/flaky.mp4|bytes=204800-|Wed, 01 Jan 2031 00:00:00 GMT");
}

fn plant(dir: &Path, server: &Server, path: &str, name: &str, bytes: &[u8], total: Option<u64>) {
    let partial = Partial::new(
        dir.join(name),
        Meta { url: format!("{}{path}", server.url), name: name.into(), validator: "\"a1\"".into(), total },
    );
    fs::write(&partial.part, bytes).unwrap();
    partial.save();
}

#[test]
fn a_complete_partial_is_finished_after_a_416() {
    let server = testserver::start();
    let dir = dir("416-done");
    plant(&dir, &server, "/ok.mp4", "ok.mp4", &clip(1), Some(testserver::SIZE as u64));
    let saved = fetch(&server, "/ok.mp4", &dir, options(true, 0)).unwrap();
    assert_eq!(saved.resumed_from, testserver::SIZE as u64);
    assert_eq!(fs::read(dir.join("ok.mp4")).unwrap(), clip(1));
    assert_eq!(entries(&dir), ["ok.mp4"]);
    assert_eq!(server.requests("/ok.mp4").len(), 1);
}

#[test]
fn a_partial_longer_than_the_file_restarts_after_a_416() {
    let server = testserver::start();
    let dir = dir("416-restart");
    let mut longer = clip(1);
    longer.extend_from_slice(&[9; 10]);
    plant(&dir, &server, "/ok.mp4", "ok.mp4", &longer, None);
    let saved = fetch(&server, "/ok.mp4", &dir, options(true, 0)).unwrap();
    assert_eq!(saved.resumed_from, 0);
    assert_eq!(fs::read(dir.join("ok.mp4")).unwrap(), clip(1));
    assert_eq!(entries(&dir), ["ok.mp4"]);
}

#[test]
fn resuming_never_overwrites_a_file_that_appeared_meanwhile() {
    let server = testserver::start();
    let dir = dir("no-overwrite");
    plant(&dir, &server, "/ok.mp4", "ok.mp4", &clip(1)[..1000], Some(testserver::SIZE as u64));
    fs::write(dir.join("ok.mp4"), b"mon fichier").unwrap();
    let saved = fetch(&server, "/ok.mp4", &dir, options(true, 0)).unwrap();
    assert_eq!(saved.path, dir.join("ok (1).mp4"));
    assert_eq!(fs::read(dir.join("ok.mp4")).unwrap(), b"mon fichier");
    assert_eq!(fs::read(dir.join("ok (1).mp4")).unwrap(), clip(1));
    assert_eq!(entries(&dir), ["ok (1).mp4", "ok.mp4"]);
}

#[test]
fn a_single_link_reports_the_resume_and_writes_no_journal() {
    let server = testserver::start();
    let dir = dir("single");
    let output = run(&format!("{}/flaky.mp4", server.url), &dir, "yes", 2).unwrap();
    assert_eq!(row(&output, "Fichier"), "flaky.mp4");
    assert!(row(&output, "Reprise").starts_with("à 200,0 Ko"), "{}", row(&output, "Reprise"));
    assert_eq!(row(&output, "Nouvelles tentatives"), "1");
    assert_eq!(entries(&dir), ["flaky.mp4"], "pas de journal pour un lien seul");
    assert!(output.grid.is_none());
}

#[test]
fn a_queue_continues_after_a_failure_and_reports_each_link() {
    let server = testserver::start();
    let dir = dir("queue");
    let list = format!(
        "# ma liste\n{u}/ok.mp4\n{u}/absent.mp4\nhttps://exemple.fr/a b.mp4\n{u}/ok.mp4\n{u}/page\n{u}/second.mp4\n",
        u = server.url
    );
    let output = run(&list, &dir, "yes", 0).unwrap();
    assert_eq!(row(&output, "Liens"), "5");
    assert_eq!(row(&output, "Téléchargés"), "2 sur 5");
    assert_eq!(row(&output, "En échec"), "3");
    assert_eq!(row(&output, "Doublons ignorés"), "1");
    assert_eq!(row(&output, "Taille téléchargée"), "1,2 Mo");
    let grid = output.grid.as_ref().unwrap();
    assert_eq!(grid.columns, ["Lien", "État", "Fichier", "Taille", "Détail"]);
    let states: Vec<&str> = grid.rows.iter().map(|r| r[1].as_str()).collect();
    assert_eq!(states, ["Téléchargé", "Échec", "Échec", "Échec", "Téléchargé"]);
    assert!(grid.rows[1][4].contains("introuvable"), "{:?}", grid.rows[1]);
    assert!(grid.rows[2][4].contains("espaces"), "{:?}", grid.rows[2]);
    assert!(grid.rows[3][4].contains("yt-dlp"), "{:?}", grid.rows[3]);
    assert_eq!(grid.rows[0][2], "ok.mp4");
    assert_eq!(grid.rows[0][4], "lien direct");
    assert!(output.text.contains("relancez la même liste") && output.text.contains(queue::JOURNAL_NAME));
    assert_eq!(entries(&dir), [queue::JOURNAL_NAME, "ok.mp4", "second.mp4"]);
}

#[test]
fn running_the_same_queue_again_only_does_what_is_left() {
    let server = testserver::start();
    let dir = dir("rerun");
    let list = format!("{u}/ok.mp4\n{u}/late.mp4\n", u = server.url);
    let first = run(&list, &dir, "yes", 0).unwrap();
    assert_eq!(row(&first, "Téléchargés"), "1 sur 2");
    assert_eq!(row(&first, "En échec"), "1");

    let second = run(&list, &dir, "yes", 0).unwrap();
    assert_eq!(row(&second, "Téléchargés"), "1 sur 2");
    assert_eq!(row(&second, "Déjà téléchargés (ignorés)"), "1");
    assert_eq!(row(&second, "En échec"), "");
    assert_eq!(server.requests("/ok.mp4").len(), 1, "la vidéo terminée n'est pas redemandée");
    assert_eq!(entries(&dir), [queue::JOURNAL_NAME, "late.mp4", "ok.mp4"]);
    let grid = second.grid.as_ref().unwrap();
    assert_eq!(grid.rows[0][1], "Déjà téléchargé");
    assert_eq!(grid.rows[1][1], "Téléchargé");

    // « Tout retélécharger » : rien n'est sauté, rien n'est écrasé
    let third = run(&list, &dir, "no", 0).unwrap();
    assert_eq!(row(&third, "Téléchargés"), "2 sur 2");
    assert_eq!(entries(&dir), [queue::JOURNAL_NAME, "late (1).mp4", "late.mp4", "ok (1).mp4", "ok.mp4"]);
}

#[test]
fn an_interrupted_queue_resumes_where_it_stopped() {
    let server = testserver::start();
    let dir = dir("interrupted");
    let list = format!("{u}/flaky.mp4\n{u}/second.mp4\n", u = server.url);
    // 0 nouvelle tentative : la première vidéo est coupée, la seconde passe.
    let first = run(&list, &dir, "yes", 0).unwrap();
    let grid = first.grid.as_ref().unwrap();
    assert_eq!(grid.rows[0][1], "Interrompu");
    assert!(grid.rows[0][4].contains("conservés"), "{:?}", grid.rows[0]);
    assert_eq!(grid.rows[1][1], "Téléchargé");
    assert_eq!(row(&first, "Interrompus (début conservé)"), "1");
    assert_eq!(row(&first, "En échec"), "");
    assert!(dir.join("flaky.mp4.part").exists() && !dir.join("flaky.mp4").exists());

    let second = run(&list, &dir, "yes", 0).unwrap();
    let grid = second.grid.as_ref().unwrap();
    assert_eq!(grid.rows[0][1], "Repris puis terminé");
    assert!(grid.rows[0][4].contains("repris à 200,0 Ko"), "{:?}", grid.rows[0]);
    assert_eq!(grid.rows[1][1], "Déjà téléchargé");
    assert_eq!(row(&second, "Repris après une interruption"), "1");
    assert_eq!(fs::read(dir.join("flaky.mp4")).unwrap(), clip(1));
    assert_eq!(entries(&dir), [queue::JOURNAL_NAME, "flaky.mp4", "second.mp4"]);
}

#[test]
fn queue_progress_is_numbered_and_never_goes_back() {
    let server = testserver::start();
    let dir = dir("progress");
    let updates = RefCell::new(Vec::<ProgressUpdate>::new());
    let input = Input::new()
        .with("url", format!("{u}/ok.mp4\n{u}/second.mp4", u = server.url))
        .with("folder", dir.to_str().unwrap())
        .with("quality", "best");
    execute(&input, &|u| updates.borrow_mut().push(u), &|| None).unwrap();
    let updates = updates.into_inner();
    assert!(updates.iter().any(|u| u.message.starts_with("Vidéo 1 sur 2 : ")));
    assert!(updates.iter().any(|u| u.message.starts_with("Vidéo 2 sur 2 : ")));
    let fractions: Vec<f64> = updates.iter().filter_map(|u| u.fraction).collect();
    assert!(fractions.windows(2).all(|p| p[0] <= p[1]), "{fractions:?}");
    assert_eq!(*fractions.last().unwrap(), 1.0);
}

#[test]
fn queue_limits_and_input_checks() {
    let dir = dir("limits");
    let many: String = (0..queue::MAX_LINKS + 1).map(|n| format!("http://127.0.0.1:1/{n}.mp4\n")).collect();
    let message = run(&many, &dir, "yes", 0).unwrap_err().to_string();
    assert!(message.contains("50 liens au plus"), "{message}");
    let message = run("# rien\n\n", &dir, "yes", 0).unwrap_err().to_string();
    assert!(message.contains("Saisissez le lien"), "{message}");
    // plusieurs liens dont un seul invalide : pas d'erreur globale, un échec dans le tableau
    let output = run("ftp://x/a.mp4\nhttp://127.0.0.1:1/x.mp4", &dir, "yes", 0).unwrap();
    assert_eq!(row(&output, "En échec"), "2");
    let grid = output.grid.unwrap();
    assert!(grid.rows[0][4].contains("http://"), "{:?}", grid.rows[0]);
    assert!(grid.rows[1][4].contains("Connexion impossible"), "{:?}", grid.rows[1]);
}

#[test]
fn the_form_declares_the_queue_and_resume_fields() {
    use multitool_core::{FieldKind, Utility};
    let fields = super::VideoDownloader.fields();
    let ids: Vec<_> = fields.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["url", "folder", "quality", "resume", "retries"]);
    assert_eq!(fields[0].kind, FieldKind::TextArea);
    assert_eq!(fields[3].default, Some(serde_json::json!("yes")));
    assert_eq!(fields[4].default, Some(serde_json::json!(2)));
}
