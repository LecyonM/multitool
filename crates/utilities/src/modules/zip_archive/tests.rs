//! Tests de l'outil « Archives zip » : archives piégées fabriquées à la main, extraction, création, aperçus.

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use super::archive::{self, PathProblem, Problem, Wanted};
use super::create::{self, Level};
use super::*;
use crate::modules::disk_tools::walk::testing::{put, scratch};
use multitool_core::{with_lang, Lang};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn no_progress(_: ProgressUpdate) {}

/// Une entrée à écrire dans une archive de test.
enum Item<'a> {
    File(&'a str, &'a [u8]),
    Dir(&'a str),
    Link(&'a str, &'a str),
}

fn zip_bytes(items: &[Item]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for item in items {
        match item {
            Item::File(name, content) => {
                writer.start_file(*name, stored).unwrap();
                writer.write_all(content).unwrap();
            }
            Item::Dir(name) => writer.add_directory(*name, stored).unwrap(),
            Item::Link(name, target) => writer.add_symlink(*name, *target, stored).unwrap(),
        }
    }
    writer.finish().unwrap().into_inner()
}

/// Dossier de travail propre à un test, avec l'archive `test.zip` déjà écrite dedans.
fn workspace(test: &str, bytes: &[u8]) -> (PathBuf, PathBuf) {
    let base = scratch(&format!("zip-{test}"));
    let archive = base.join("test.zip");
    fs::write(&archive, bytes).unwrap();
    (base, archive)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Positions des en-têtes du répertoire central (signature 0x02014b50).
fn central_headers(bytes: &[u8]) -> Vec<usize> {
    (0..bytes.len().saturating_sub(4)).filter(|&i| u32_at(bytes, i) == 0x0201_4b50).collect()
}

/// Positions des en-têtes locaux (signature 0x04034b50).
fn local_headers(bytes: &[u8]) -> Vec<usize> {
    (0..bytes.len().saturating_sub(4)).filter(|&i| u32_at(bytes, i) == 0x0403_4b50).collect()
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn extract_all(archive_path: &Path, root: &Path, overwrite: bool) -> Result<archive::Report, String> {
    let inspection = archive::inspect(archive_path)?;
    let keys: Vec<String> = inspection.entries.iter().map(|e| format!("f:{}", e.name)).collect();
    archive::extract(archive_path, root, &Wanted::from_keys(&keys), overwrite, &no_progress)
}

// ---------------------------------------------------------------------------------------------------------------------------
// Noms d'éléments

#[test]
fn ordinary_paths_are_accepted_and_cleaned() {
    assert_eq!(archive::safe_relative("a/b/c.txt", false).unwrap(), Path::new("a").join("b").join("c.txt"));
    assert_eq!(archive::safe_relative("a//b/./c", false).unwrap(), Path::new("a").join("b").join("c"));
    assert_eq!(archive::safe_relative("dossier/", false).unwrap(), Path::new("dossier"));
    assert_eq!(archive::safe_relative("é/ü.txt", false).unwrap(), Path::new("é").join("ü.txt"));
    assert_eq!(archive::safe_relative("a\\b.txt", false).unwrap(), Path::new("a").join("b.txt"), "les « \\ » valent des « / »");
    assert_eq!(archive::safe_relative("..a/b..", false).unwrap(), Path::new("..a").join("b.."), "des points dans un nom ne sont pas un « .. »");
}

#[test]
fn paths_that_leave_the_destination_are_refused() {
    for name in ["../evil.txt", "a/../../evil.txt", "a/b/../../../x", "..\\evil.txt", "a\\..\\..\\x", "..", "a/.."] {
        assert_eq!(archive::safe_relative(name, false), Err(PathProblem::Parent), "{name}");
    }
    for name in ["/etc/passwd", "\\windows\\system32", "C:/x.txt", "c:\\x.txt", "D:"] {
        assert_eq!(archive::safe_relative(name, false), Err(PathProblem::Absolute), "{name}");
    }
    for name in ["", "./", ".", ".//."] {
        assert_eq!(archive::safe_relative(name, false), Err(PathProblem::Empty), "{name:?}");
    }
    for name in ["/", "//"] {
        assert_eq!(archive::safe_relative(name, false), Err(PathProblem::Absolute), "{name:?}");
    }
    assert_eq!(archive::safe_relative("a\u{0}b", false), Err(PathProblem::Control));
    assert_eq!(archive::safe_relative("a\nb", false), Err(PathProblem::Control));
}

#[test]
fn windows_rules_apply_only_when_asked() {
    for name in ["con", "CON.txt", "dir/NUL", "aux.tar.gz", "com1", "LPT9.log", "a:b", "x<y", "q?", "star*", "point.", "espace ", "pipe|"] {
        assert_eq!(archive::safe_relative(name, true), Err(PathProblem::WindowsName), "{name}");
        assert!(archive::safe_relative(name, false).is_ok() || name.contains('\\'), "{name} passe hors Windows");
    }
    for name in ["com0", "lpt10", "console.txt", "auxiliaire", "nulle", "a.b.c", "COM"] {
        assert!(archive::safe_relative(name, true).is_ok(), "{name} reste permis");
    }
}

#[test]
fn the_first_folder_of_a_path_is_found() {
    assert_eq!(archive::top_of("a/b/c.txt"), "a");
    assert_eq!(archive::top_of("./a/b"), "a");
    assert_eq!(archive::top_of("a\\b"), "a");
    assert_eq!(archive::top_of("seul.txt"), "seul.txt");
    assert_eq!(archive::top_of(""), "");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lecture

#[test]
fn inspection_lists_entries_without_extracting() {
    let bytes = zip_bytes(&[Item::Dir("d/"), Item::File("d/a.txt", b"bonjour"), Item::File("b.txt", b"")]);
    let (base, archive_path) = workspace("inspect", &bytes);
    let inspection = archive::inspect(&archive_path).unwrap();
    assert_eq!(inspection.entries.len(), 3);
    assert!(inspection.entries[0].dir);
    assert_eq!(inspection.entries[1].name, "d/a.txt");
    assert_eq!(inspection.entries[1].size, 7);
    assert!(inspection.entries.iter().all(|e| e.problem.is_none()));
    assert!(!base.join("d").exists(), "rien n'est extrait");
    assert_eq!(inspection.archive_size, bytes.len() as u64);
}

#[test]
fn unreadable_inputs_get_clear_messages() {
    let base = scratch("zip-unreadable");
    assert!(archive::inspect(&base.join("absent.zip")).unwrap_err().contains("introuvable"));
    assert!(archive::inspect(&base).unwrap_err().contains("dossier"));
    put(&base.join("texte.zip"), b"ceci n'est pas une archive");
    let message = archive::inspect(&base.join("texte.zip")).unwrap_err();
    assert!(message.contains("pas une archive zip") && message.contains(".rar"), "{message}");
    put(&base.join("vide.zip"), b"");
    assert!(archive::inspect(&base.join("vide.zip")).is_err());
}

#[test]
fn trapped_entries_are_flagged_in_the_listing() {
    let bytes = zip_bytes(&[Item::File("ok.txt", b"1"), Item::File("../evil.txt", b"2"), Item::File("/abs.txt", b"3"), Item::Link("lien", "/etc"), Item::File("a\\..\\b", b"4")]);
    let (_, archive_path) = workspace("flagged", &bytes);
    let entries = archive::inspect(&archive_path).unwrap().entries;
    let problems: Vec<Option<Problem>> = entries.iter().map(|e| e.problem).collect();
    assert_eq!(problems[0], None);
    assert_eq!(problems[1], Some(Problem::Path(PathProblem::Parent)));
    assert_eq!(problems[2], Some(Problem::Path(PathProblem::Absolute)));
    assert_eq!(problems[3], Some(Problem::Symlink));
    assert_eq!(problems[4], Some(Problem::Path(PathProblem::Parent)));
    assert!(problems[1..].iter().all(|p| p.unwrap().is_trap()));
}

#[test]
fn encryption_and_unknown_compression_are_flagged() {
    let mut bytes = zip_bytes(&[Item::File("secret.txt", b"abc"), Item::File("rare.txt", b"def"), Item::File("normal.txt", b"ghi")]);
    let headers = central_headers(&bytes);
    put_u16(&mut bytes, headers[0] + 8, 0x0001); // bit 0 : chiffré
    put_u16(&mut bytes, headers[1] + 10, 12); // méthode 12 : bzip2
    let (base, archive_path) = workspace("encrypted", &bytes);
    let entries = archive::inspect(&archive_path).unwrap().entries;
    assert_eq!(entries[0].problem, Some(Problem::Encrypted));
    assert_eq!(entries[1].problem, Some(Problem::Method(12)));
    assert_eq!(entries[2].problem, None);
    assert!(entries[1].problem.unwrap().label().contains("bzip2"));
    assert!(!entries[0].problem.unwrap().is_trap(), "chiffré n'est pas piégé, seulement non pris en charge");
    let report = extract_all(&archive_path, &base.join("out"), false).unwrap();
    assert_eq!((report.files, report.skipped.len()), (1, 2));
    assert!(base.join("out").join("normal.txt").is_file());
    assert!(!base.join("out").join("secret.txt").exists());
}

#[test]
fn problem_labels_are_translated_without_accents() {
    with_lang(Lang::En, || {
        for problem in [Problem::Path(PathProblem::Parent), Problem::Path(PathProblem::Absolute), Problem::Path(PathProblem::Empty), Problem::Path(PathProblem::Control), Problem::Path(PathProblem::WindowsName), Problem::Symlink, Problem::Encrypted, Problem::Method(14), Problem::Method(1234)] {
            let label = problem.label();
            assert!(label.is_ascii() || label.contains('“'), "{label}");
            assert!(!label.contains("refusé") && !label.contains("chiffré"), "{label}");
        }
        assert!(Problem::Method(93).label().contains("Zstandard"));
    });
}

// ---------------------------------------------------------------------------------------------------------------------------
// Extraction

#[test]
fn a_clean_archive_is_extracted_with_its_folders() {
    let bytes = zip_bytes(&[Item::Dir("d/"), Item::Dir("vide/"), Item::File("d/a.txt", "été".as_bytes()), Item::File("d/sous/b.bin", &[0, 1, 2, 255]), Item::File("racine.txt", b"r")]);
    let (base, archive_path) = workspace("clean", &bytes);
    let report = extract_all(&archive_path, &base.join("out"), false).unwrap();
    assert_eq!((report.files, report.skipped.len()), (3, 0));
    assert!(report.folders >= 2);
    assert_eq!(fs::read(base.join("out/d/a.txt")).unwrap(), "été".as_bytes());
    assert_eq!(fs::read(base.join("out/d/sous/b.bin")).unwrap(), vec![0, 1, 2, 255]);
    assert!(base.join("out/vide").is_dir());
    assert_eq!(report.bytes, "été".len() as u64 + 4 + 1);
}

#[test]
fn zip_slip_entries_write_nothing_outside_the_destination() {
    let bytes = zip_bytes(&[
        Item::File("ok.txt", b"ok"),
        Item::File("../evil1.txt", b"x"),
        Item::File("a/../../evil2.txt", b"x"),
        Item::File("..\\evil3.txt", b"x"),
        Item::File("/tmp/mt-zip-evil-abs.txt", b"x"),
        Item::File("C:\\evil4.txt", b"x"),
    ]);
    let (base, archive_path) = workspace("slip", &bytes);
    let out = base.join("sortie").join("profond");
    let report = extract_all(&archive_path, &out, false).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.skipped.len(), 5);
    assert!(out.join("ok.txt").is_file());
    for escaped in [base.join("sortie").join("evil1.txt"), base.join("sortie").join("evil2.txt"), base.join("sortie").join("evil3.txt"), base.join("evil1.txt"), base.join("evil2.txt"), PathBuf::from("/tmp/mt-zip-evil-abs.txt")] {
        assert!(!escaped.exists(), "{} ne devrait pas exister", escaped.display());
    }
    assert_eq!(fs::read_dir(&out).unwrap().count(), 1, "seul ok.txt est dans la destination");
    assert!(report.skipped.iter().all(|(_, reason)| reason.contains("chemin refusé")), "{:?}", report.skipped);
}

#[test]
fn a_symbolic_link_entry_is_never_recreated() {
    let bytes = zip_bytes(&[Item::Link("lien", "/etc"), Item::File("lien/passwd", b"pas le vrai"), Item::File("normal.txt", b"n")]);
    let (base, archive_path) = workspace("symlink", &bytes);
    let out = base.join("out");
    let report = extract_all(&archive_path, &out, false).unwrap();
    assert!(report.skipped.iter().any(|(name, reason)| name == "lien" && reason.contains("lien symbolique")), "{:?}", report.skipped);
    let meta = fs::symlink_metadata(out.join("lien")).unwrap();
    assert!(meta.is_dir() && !meta.file_type().is_symlink(), "« lien » n'existe que comme vrai dossier, créé pour le fichier qu'il contient");
    assert_eq!(fs::read(out.join("lien/passwd")).unwrap(), b"pas le vrai");
}

#[cfg(unix)]
#[test]
fn a_destination_folder_replaced_by_a_link_is_not_followed() {
    use std::os::unix::fs::symlink;
    let bytes = zip_bytes(&[Item::File("sub/piege.txt", b"x"), Item::File("sain.txt", b"s")]);
    let (base, archive_path) = workspace("redirect", &bytes);
    let (out, elsewhere) = (base.join("out"), base.join("ailleurs"));
    fs::create_dir_all(&out).unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    symlink(&elsewhere, out.join("sub")).unwrap();
    let report = extract_all(&archive_path, &out, true).unwrap();
    assert!(!elsewhere.join("piege.txt").exists(), "rien ne doit passer par le lien");
    assert_eq!(report.files, 1);
    assert!(report.skipped.iter().any(|(name, reason)| name == "sub/piege.txt" && reason.contains("lien")), "{:?}", report.skipped);
    assert!(out.join("sain.txt").is_file());
}

#[cfg(unix)]
#[test]
fn an_existing_link_at_the_target_is_not_written_through() {
    use std::os::unix::fs::symlink;
    let bytes = zip_bytes(&[Item::File("cible.txt", b"nouveau")]);
    let (base, archive_path) = workspace("linktarget", &bytes);
    let (out, victim) = (base.join("out"), base.join("victime.txt"));
    fs::create_dir_all(&out).unwrap();
    fs::write(&victim, b"intact").unwrap();
    symlink(&victim, out.join("cible.txt")).unwrap();
    for overwrite in [false, true] {
        let report = extract_all(&archive_path, &out, overwrite).unwrap();
        assert_eq!(report.files, 0, "overwrite = {overwrite}");
        assert_eq!(fs::read(&victim).unwrap(), b"intact");
    }
}

#[test]
fn existing_files_are_kept_unless_replacing_is_asked() {
    let bytes = zip_bytes(&[Item::File("a.txt", b"nouveau"), Item::File("b.txt", b"b")]);
    let (base, archive_path) = workspace("overwrite", &bytes);
    let out = base.join("out");
    put(&out.join("a.txt"), b"ancien");
    let report = extract_all(&archive_path, &out, false).unwrap();
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"ancien");
    assert_eq!((report.files, report.skipped.len()), (1, 1));
    assert!(report.skipped[0].1.contains("existe déjà"));
    let report = extract_all(&archive_path, &out, true).unwrap();
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"nouveau");
    assert_eq!(report.files, 2);
}

#[test]
fn a_file_named_like_a_folder_is_reported() {
    let bytes = zip_bytes(&[Item::File("d/x.txt", b"x")]);
    let (base, archive_path) = workspace("filefolder", &bytes);
    let out = base.join("out");
    put(&out.join("d"), b"je suis un fichier");
    let report = extract_all(&archive_path, &out, true).unwrap();
    assert_eq!(report.files, 0);
    assert!(report.skipped[0].1.contains("porte le nom d'un dossier"), "{:?}", report.skipped);
    assert_eq!(fs::read(out.join("d")).unwrap(), b"je suis un fichier");
}

#[test]
fn a_file_that_lies_about_its_size_is_refused_and_removed() {
    // 1 Mio de zéros compressé : on annonce 10 octets dans les deux en-têtes.
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("gros.bin", SimpleFileOptions::default().compression_method(CompressionMethod::Deflated)).unwrap();
    writer.write_all(&vec![0u8; 1 << 20]).unwrap();
    writer.start_file("vrai.txt", SimpleFileOptions::default().compression_method(CompressionMethod::Stored)).unwrap();
    writer.write_all(b"vrai").unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();
    let (central, local) = (central_headers(&bytes), local_headers(&bytes));
    assert_eq!(u32_at(&bytes, central[0] + 24), 1 << 20, "taille d'origine avant la fraude");
    put_u32(&mut bytes, central[0] + 24, 10);
    put_u32(&mut bytes, local[0] + 22, 10);
    let (base, archive_path) = workspace("lie", &bytes);
    let out = base.join("out");
    let report = extract_all(&archive_path, &out, false).unwrap();
    assert_eq!(report.files, 1, "le fichier honnête passe");
    assert!(report.skipped.iter().any(|(name, reason)| name == "gros.bin" && reason.contains("taille")), "{:?}", report.skipped);
    assert!(!out.join("gros.bin").exists(), "le fichier partiel est supprimé");
    assert_eq!(fs::read(out.join("vrai.txt")).unwrap(), b"vrai");
}

#[test]
fn a_file_shorter_than_declared_is_refused_too() {
    let bytes = zip_bytes(&[Item::File("court.txt", b"0123456789")]);
    let mut bytes = bytes;
    let central = central_headers(&bytes);
    put_u32(&mut bytes, central[0] + 24, 500); // annonce 500 octets, il y en a 10
    let (base, archive_path) = workspace("short", &bytes);
    let report = extract_all(&archive_path, &base.join("out"), false).unwrap();
    assert_eq!(report.files, 0);
    assert!(!base.join("out/court.txt").exists());
    assert_eq!(report.skipped.len(), 1);
}

#[test]
fn a_corrupted_content_is_detected_by_its_checksum() {
    let mut bytes = zip_bytes(&[Item::File("a.txt", b"contenu intact")]);
    let local = local_headers(&bytes);
    let data_at = local[0] + 30 + "a.txt".len();
    bytes[data_at] ^= 0xFF;
    let (base, archive_path) = workspace("crc", &bytes);
    let report = extract_all(&archive_path, &base.join("out"), false).unwrap();
    assert_eq!(report.files, 0);
    assert!(!base.join("out/a.txt").exists(), "un fichier corrompu n'est pas conservé");
}

#[test]
fn only_the_wanted_items_are_extracted() {
    let bytes = zip_bytes(&[Item::File("a.txt", b"a"), Item::File("dossier/b.txt", b"b"), Item::File("dossier/c/d.txt", b"d"), Item::File("autre/e.txt", b"e")]);
    let (base, archive_path) = workspace("wanted", &bytes);
    let out = base.join("out");
    let keys = vec!["f:a.txt".to_string(), "g:dossier".to_string(), "x:inconnu".to_string()];
    let report = archive::extract(&archive_path, &out, &Wanted::from_keys(&keys), false, &no_progress).unwrap();
    assert_eq!(report.files, 3);
    assert!(out.join("a.txt").is_file() && out.join("dossier/b.txt").is_file() && out.join("dossier/c/d.txt").is_file());
    assert!(!out.join("autre").exists());
    let none = archive::extract(&archive_path, &out, &Wanted::from_keys(&["f:rien.txt".into()]), false, &no_progress);
    assert!(none.unwrap_err().contains("Aucun"));
}

#[cfg(unix)]
#[test]
fn unix_permissions_are_restored_without_special_bits() {
    use std::os::unix::fs::PermissionsExt;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file("script.sh", options.unix_permissions(0o755)).unwrap();
    writer.write_all(b"#!/bin/sh\n").unwrap();
    writer.start_file("prive.txt", options.unix_permissions(0o400)).unwrap();
    writer.write_all(b"p").unwrap();
    writer.start_file("suid", options.unix_permissions(0o644)).unwrap();
    writer.write_all(b"s").unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();
    let central = central_headers(&bytes);
    // Attributs externes (octets 38 à 41) : le mode Unix est dans les 16 bits de poids fort ; on y glisse setuid + setgid.
    put_u32(&mut bytes, central[2] + 38, (0o100000 | 0o6755) << 16);
    let (base, archive_path) = workspace("modes", &bytes);
    let out = base.join("out");
    assert_eq!(extract_all(&archive_path, &out, false).unwrap().files, 3);
    let mode = |name: &str| fs::metadata(out.join(name)).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode("script.sh"), 0o755);
    assert_eq!(mode("prive.txt"), 0o600, "lisible et modifiable par son propriétaire au minimum");
    assert_eq!(mode("suid"), 0o755, "setuid et setgid sont écartés");
}

#[test]
fn file_dates_are_kept() {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let date = zip::DateTime::from_date_and_time(2020, 5, 17, 10, 20, 30).unwrap();
    writer.start_file("daté.txt", SimpleFileOptions::default().compression_method(CompressionMethod::Stored).last_modified_time(date)).unwrap();
    writer.write_all(b"d").unwrap();
    let bytes = writer.finish().unwrap().into_inner();
    let (base, archive_path) = workspace("dates", &bytes);
    assert_eq!(extract_all(&archive_path, &base.join("out"), false).unwrap().files, 1);
    let modified = fs::metadata(base.join("out/daté.txt")).unwrap().modified().unwrap();
    let zoned = jiff::Timestamp::try_from(modified).unwrap().to_zoned(jiff::tz::TimeZone::system());
    assert_eq!((zoned.year(), zoned.month(), zoned.day(), zoned.hour(), zoned.minute(), zoned.second()), (2020, 5, 17, 10, 20, 30));
    assert!(archive::system_time(zip::DateTime::default()).is_some(), "1980-01-01, la date « inconnue » des outils zip, reste valide");
}

#[test]
fn progress_is_reported_while_extracting() {
    let bytes = zip_bytes(&[Item::File("a.bin", &vec![7u8; 300_000]), Item::File("b.bin", &vec![8u8; 300_000])]);
    let (base, archive_path) = workspace("progress", &bytes);
    let seen = std::cell::RefCell::new(Vec::new());
    let inspection = archive::inspect(&archive_path).unwrap();
    let keys: Vec<String> = inspection.entries.iter().map(|e| format!("f:{}", e.name)).collect();
    archive::extract(&archive_path, &base.join("out"), &Wanted::from_keys(&keys), false, &|update| seen.borrow_mut().push(update.fraction.unwrap_or(-1.0))).unwrap();
    let seen = seen.into_inner();
    assert!(seen.len() >= 2 && seen.iter().all(|f| (0.0..=1.0).contains(f)), "{seen:?}");
}

#[test]
fn missing_room_is_refused_before_writing() {
    assert!(archive::ensure_space(10, Some(100)).is_ok());
    assert!(archive::ensure_space(100, Some(100)).is_ok());
    assert!(archive::ensure_space(1 << 40, None).is_ok(), "espace inconnu : on laisse faire");
    let message = archive::ensure_space(5 << 30, Some(1 << 20)).unwrap_err();
    assert!(message.contains("Espace insuffisant") && message.contains("5"), "{message}");
    with_lang(Lang::En, || assert!(archive::ensure_space(5 << 30, Some(1 << 20)).unwrap_err().starts_with("Not enough space")));
    let temp = std::env::temp_dir();
    if let Some(free) = archive::free_space(&temp.join("dossier").join("qui").join("n-existe-pas")) {
        assert!(free > 0 || temp.exists());
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Création

fn sample_tree(test: &str) -> PathBuf {
    let base = scratch(&format!("zip-{test}"));
    let src = base.join("projet");
    put(&src.join("lisez-moi.txt"), "Bonjour é".as_bytes());
    put(&src.join("src/main.rs"), b"fn main() {}\n");
    put(&src.join("src/profond/données.bin"), &vec![42u8; 50_000]);
    put(&src.join(".cache/index"), b"cache");
    put(&src.join(".env"), b"SECRET=1");
    fs::create_dir_all(src.join("vide")).unwrap();
    src
}

fn names(path: &Path) -> Vec<String> {
    archive::inspect(path).unwrap().entries.into_iter().map(|e| e.name).collect()
}

#[test]
fn an_archive_is_created_listed_and_extracted_back_identically() {
    let src = sample_tree("roundtrip");
    let dest = src.parent().unwrap().join("sortie");
    let items: Vec<String> = ["lisez-moi.txt", "src", "vide", ".cache", ".env"].iter().map(|s| s.to_string()).collect();
    let created = create::create(&src, &items, &dest, "projet", Level::Normal, true, &no_progress).unwrap();
    assert_eq!(created.path, dest.join("projet.zip"));
    assert!(!dest.join("projet.zip.part").exists(), "le fichier provisoire est renommé");
    assert_eq!(created.files, 5);
    assert!(created.packed > 0 && created.packed < created.original, "le contenu compressible diminue");
    let listed = names(&created.path);
    for expected in ["lisez-moi.txt", "src/", "src/main.rs", "src/profond/", "src/profond/données.bin", "vide/", ".cache/", ".cache/index", ".env"] {
        assert!(listed.contains(&expected.to_string()), "{expected} manque dans {listed:?}");
    }
    assert!(listed.iter().all(|n| !n.contains('\\')), "noms séparés par des « / » : {listed:?}");
    let dated = archive::inspect(&created.path).unwrap().entries;
    assert!(dated.iter().all(|e| !e.modified.starts_with("1980")), "fichiers et dossiers gardent leur date : {:?}", dated.iter().map(|e| (&e.name, &e.modified)).collect::<Vec<_>>());
    let out = dest.join("extrait");
    let report = extract_all(&created.path, &out, false).unwrap();
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    for file in ["lisez-moi.txt", "src/main.rs", "src/profond/données.bin", ".cache/index", ".env"] {
        assert_eq!(fs::read(out.join(file)).unwrap(), fs::read(src.join(file)).unwrap(), "{file}");
    }
    assert!(out.join("vide").is_dir());
}

#[test]
fn creation_is_deterministic_and_sorted() {
    let src = sample_tree("determinism");
    let items = vec!["src".to_string(), "lisez-moi.txt".to_string()];
    let first = create::gather(&src, &items, true, &[]);
    let second = create::gather(&src, &items, true, &[]);
    let order = |g: &create::Gathered| g.files.iter().map(|f| f.name.clone()).collect::<Vec<_>>();
    assert_eq!(order(&first), order(&second));
    assert_eq!(order(&first), vec!["src/main.rs", "src/profond/données.bin", "lisez-moi.txt"], "dans l'ordre demandé, puis alphabétique");
}

#[test]
fn hidden_files_can_be_left_out() {
    let src = sample_tree("hidden");
    let dest = src.parent().unwrap().join("sortie");
    let (items, _) = top_level(&src, false).unwrap();
    assert!(!items.iter().any(|n| n.starts_with('.')), "{items:?}");
    let created = create::create(&src, &items, &dest, "sans-caches", Level::Fast, false, &no_progress).unwrap();
    assert!(names(&created.path).iter().all(|n| !n.starts_with('.') && !n.contains("/.")), "{:?}", names(&created.path));
    // Un dossier caché plus profond est écarté aussi.
    put(&src.join("src/.git/config"), b"c");
    let again = create::gather(&src, &["src".to_string()], false, &[]);
    assert!(again.files.iter().all(|f| !f.name.contains(".git")));
    let with = create::gather(&src, &["src".to_string()], true, &[]);
    assert!(with.files.iter().any(|f| f.name.contains(".git")));
}

#[test]
fn an_existing_archive_is_never_replaced() {
    let src = sample_tree("nooverwrite");
    let dest = src.parent().unwrap().join("sortie");
    let items = vec!["lisez-moi.txt".to_string()];
    let first = create::create(&src, &items, &dest, "a", Level::Store, true, &no_progress).unwrap();
    let before = fs::read(&first.path).unwrap();
    let second = create::create(&src, &items, &dest, "a", Level::Store, true, &no_progress).unwrap();
    let third = create::create(&src, &items, &dest, "a", Level::Store, true, &no_progress).unwrap();
    assert_eq!(second.path, dest.join("a (2).zip"));
    assert_eq!(third.path, dest.join("a (3).zip"));
    assert_eq!(fs::read(&first.path).unwrap(), before);
}

#[test]
fn an_archive_written_in_the_folder_it_compresses_does_not_contain_itself() {
    let src = sample_tree("self");
    let first = create::create(&src, &["lisez-moi.txt".to_string()], &src, "projet", Level::Normal, true, &no_progress).unwrap();
    assert_eq!(first.path, src.join("projet.zip"));
    // Deuxième archive, dans le même dossier, avec tous les éléments : la première y est rangée, pas celle qu'on écrit.
    let (everything, _) = top_level(&src, true).unwrap();
    assert!(everything.contains(&"projet.zip".to_string()));
    let second = create::create(&src, &everything, &src, "projet", Level::Normal, true, &no_progress).unwrap();
    assert_eq!(second.path, src.join("projet (2).zip"));
    let listed = names(&second.path);
    assert!(listed.contains(&"projet.zip".to_string()), "{listed:?}");
    assert!(!listed.iter().any(|n| n.contains("projet (2)") || n.ends_with(".part")), "{listed:?}");
    assert!(!src.join("projet (2).zip.part").exists());
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_when_creating() {
    use std::os::unix::fs::symlink;
    let src = sample_tree("links");
    let outside = src.parent().unwrap().join("hors-dossier");
    put(&outside.join("secret.txt"), b"secret");
    symlink(&outside, src.join("raccourci")).unwrap();
    symlink(src.join("lisez-moi.txt"), src.join("copie.txt")).unwrap();
    let (items, links) = top_level(&src, true).unwrap();
    assert_eq!(links, 2);
    assert!(!items.contains(&"raccourci".to_string()));
    let found = create::gather(&src, &["src".to_string(), "raccourci".to_string(), "copie.txt".to_string()], true, &[]);
    assert_eq!(found.links, 2);
    assert!(found.files.iter().all(|f| !f.name.contains("secret")));
}

#[test]
fn empty_selections_and_bad_inputs_fail_cleanly() {
    let src = sample_tree("failures");
    let dest = src.parent().unwrap().join("sortie");
    let empty_dir = src.join("vide");
    let message = create::create(&empty_dir, &[], &dest, "x", Level::Normal, true, &no_progress).unwrap_err();
    assert!(message.contains("Rien à ranger"), "{message}");
    assert!(!dest.join("x.zip").exists() && !dest.join("x.zip.part").exists());
    assert!(Level::from_id("n'importe quoi").is_none());
    assert_eq!(Level::from_id("").unwrap(), Level::Normal);
}

#[test]
fn archive_names_are_cleaned() {
    assert_eq!(create::clean_stem("mon archive.zip", "x"), "mon archive");
    assert_eq!(create::clean_stem("MON.ZIP", "x"), "MON");
    assert_eq!(create::clean_stem("a/b\\c:d", "x"), "a_b_c_d");
    assert_eq!(create::clean_stem("  ...  ", "défaut"), "défaut");
    assert_eq!(create::clean_stem("", "défaut"), "défaut");
    assert_eq!(create::clean_stem("nom.", "x"), "nom");
    let escaped = create::clean_stem("../../évasion", "x");
    assert!(!escaped.contains('/') && !escaped.contains('\\'), "les séparateurs sont neutralisés : {escaped}");
    assert_eq!(create::clean_stem("..", "x"), "x");
}

// ---------------------------------------------------------------------------------------------------------------------------
// L'outil, de bout en bout

fn input(pairs: &[(&str, &str)]) -> Input {
    pairs.iter().fold(Input::new(), |input, (key, value)| input.with(key, *value))
}

fn value(out: &Output, label: &str) -> String {
    out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_else(|| panic!("ligne « {label} » absente de {:?}", out.table))
}

fn error_text(result: Result<Output, UtilityError>) -> String {
    match result {
        Err(UtilityError::InvalidInput(message)) | Err(UtilityError::Failed(message)) => message,
        other => panic!("erreur attendue, obtenu {other:?}"),
    }
}

fn selection(out: &Output) -> &Selection {
    out.selection.as_ref().expect("un tableau à cocher")
}

fn checked(out: &Output) -> Vec<String> {
    selection(out).rows.iter().filter(|r| r.checked).map(|r| r.key.clone()).collect()
}

fn trapped_archive(test: &str) -> (PathBuf, PathBuf) {
    let bytes = zip_bytes(&[Item::File("doc/a.txt", b"a"), Item::File("doc/b.txt", b"bb"), Item::File("../evil.txt", b"x"), Item::Link("raccourci", "/etc"), Item::File("lisez.txt", b"l")]);
    workspace(test, &bytes)
}

#[test]
fn the_tool_is_registered_with_french_and_english_texts() {
    let info = ZipTool.info();
    assert_eq!((info.id.as_str(), info.category.as_str()), ("zip_archive", "Fichiers"));
    assert_eq!(ZipTool.fields().len(), 9);
    with_lang(Lang::En, || {
        let info = ZipTool.info();
        assert_eq!(info.name, "Zip archives");
        for field in ZipTool.fields() {
            assert!(field.label.is_ascii(), "{}", field.label);
        }
    });
}

#[test]
fn list_mode_gives_a_verdict_and_the_table() {
    let (_, archive_path) = trapped_archive("tool-list");
    let out = ZipTool.run(&input(&[("mode", "list"), ("archive", archive_path.to_str().unwrap())])).unwrap();
    assert!(value(&out, "Verdict").starts_with("ATTENTION : 2 élément(s) piégé(s)"), "{}", value(&out, "Verdict"));
    assert!(value(&out, "Éléments").starts_with("5 (5 fichier(s), 0 dossier(s))"));
    assert_eq!(value(&out, "Éléments piégés"), "2");
    let grid = out.grid.as_ref().unwrap();
    assert_eq!(grid.rows.len(), 5);
    assert_eq!(grid.rows[2][0], "../evil.txt");
    assert!(grid.rows[2][4].contains("chemin refusé"));
    assert!(out.text.contains("Rien n'a été extrait"));
    let clean = workspace("tool-list-clean", &zip_bytes(&[Item::File("a.txt", b"a")]));
    let ok = ZipTool.run(&input(&[("mode", "list"), ("archive", clean.1.to_str().unwrap())])).unwrap();
    assert!(value(&ok, "Verdict").starts_with("Rien d'anormal"), "{}", value(&ok, "Verdict"));
    assert!(ok.table.iter().all(|e| e.label != "Éléments piégés"));
}

#[test]
fn list_mode_in_english_has_no_french_leftovers() {
    let (_, archive_path) = trapped_archive("tool-list-en");
    with_lang(Lang::En, || {
        let out = ZipTool.run(&input(&[("mode", "list"), ("archive", archive_path.to_str().unwrap())])).unwrap();
        assert!(value(&out, "Verdict").starts_with("WARNING: 2 trapped item(s)"));
        let mut all = out.table.iter().flat_map(|e| [e.label.clone(), e.value.clone()]).collect::<Vec<_>>();
        all.extend(out.grid.unwrap().rows.concat());
        all.push(out.text);
        for text in all {
            assert!(!text.chars().any(|c| "éèêàâùûôîç".contains(c)), "texte français dans la vue anglaise : {text}");
        }
    });
}

#[test]
fn bad_inputs_are_explained() {
    assert!(error_text(ZipTool.run(&input(&[("mode", "list")]))).contains("Choisissez l'archive"));
    assert!(error_text(ZipTool.run(&input(&[("mode", "extract"), ("archive", "/chemin/absent.zip")]))).contains("introuvable"));
    assert!(error_text(ZipTool.run(&input(&[("mode", "create")]))).contains("Choisissez le dossier"));
    assert!(error_text(ZipTool.run(&input(&[("mode", "danse")]))).contains("Mode inconnu"));
    let (base, archive_path) = trapped_archive("tool-bad");
    assert!(error_text(ZipTool.run(&input(&[("mode", "extract"), ("archive", archive_path.to_str().unwrap())]))).contains("dossier de destination"));
    assert!(error_text(ZipTool.run(&input(&[("mode", "create"), ("folder", base.to_str().unwrap())]))).contains("dossier de destination"));
    let wrong_level = input(&[("mode", "create"), ("folder", base.to_str().unwrap()), ("destination", base.to_str().unwrap()), ("level", "fou")]);
    assert!(error_text(ZipTool.run(&wrong_level)).contains("Niveau de compression"));
    let root = if cfg!(windows) { "C:\\" } else { "/" };
    let at_root = input(&[("mode", "create"), ("folder", root), ("destination", base.to_str().unwrap())]);
    assert!(error_text(ZipTool.run(&at_root)).contains("racine"));
    assert!(error_text(ZipTool.result_action("extract", &[], "{}", &Input::new(), &no_progress)).contains("Cochez"));
    assert!(error_text(ZipTool.result_action("extract", &["f:a".into()], "pas du json", &Input::new(), &no_progress)).contains("contexte"));
    assert!(matches!(ZipTool.result_action("inconnue", &["f:a".into()], "{}", &Input::new(), &no_progress), Err(UtilityError::NotFound(_))));
}

#[test]
fn extract_preview_then_action_extracts_only_what_is_safe() {
    let (base, archive_path) = trapped_archive("tool-extract");
    let dest = base.join("destination");
    put(&dest.join("test").join("doc/b.txt"), b"deja la");
    let params = input(&[("mode", "extract"), ("archive", archive_path.to_str().unwrap()), ("destination", dest.to_str().unwrap())]).with("subfolder", true);
    let out = ZipTool.run(&params).unwrap();
    let sel = selection(&out);
    assert!(sel.title.contains("test"), "le sous-dossier porte le nom de l'archive : {}", sel.title);
    assert_eq!(sel.rows.len(), 5);
    let by_key = |key: &str| sel.rows.iter().find(|r| r.key == key).unwrap_or_else(|| panic!("{key}"));
    assert!(by_key("f:doc/a.txt").checked && by_key("f:lisez.txt").checked);
    assert!(!by_key("f:doc/b.txt").checked && by_key("f:doc/b.txt").cells[3].contains("existe déjà"), "le fichier présent n'est pas coché");
    assert!(!by_key("f:../evil.txt").checked && by_key("f:../evil.txt").cells[3].contains("chemin refusé"));
    assert!(!by_key("f:raccourci").checked && by_key("f:raccourci").cells[3].contains("lien symbolique"));
    assert!(value(&out, "Verdict").starts_with("ATTENTION"));
    assert!(value(&out, "Destination").ends_with("test"));
    assert!(!dest.join("test/doc/a.txt").exists(), "l'aperçu n'écrit rien");
    assert_eq!(sel.actions.len(), 1);
    assert!(sel.actions[0].confirm.as_deref().unwrap_or("").contains("{n}"), "la confirmation reprend le nombre d'éléments");

    // Le clic : on coche aussi les éléments refusés, ils doivent rester refusés.
    let all_keys: Vec<String> = sel.rows.iter().map(|r| r.key.clone()).collect();
    let done = ZipTool.result_action("extract", &all_keys, &sel.context, &Input::new(), &no_progress).unwrap();
    assert_eq!(value(&done, "Fichiers extraits"), "2");
    assert_eq!(value(&done, "Non extraits"), "3");
    assert!(dest.join("test/doc/a.txt").is_file() && dest.join("test/lisez.txt").is_file());
    assert_eq!(fs::read(dest.join("test/doc/b.txt")).unwrap(), b"deja la", "non remplacé");
    assert!(!dest.join("evil.txt").exists() && !base.join("evil.txt").exists() && !dest.join("test/evil.txt").exists());
    assert!(!dest.join("test/raccourci").exists());
    assert_eq!(done.grid.as_ref().unwrap().rows.len(), 3);
}

#[test]
fn replacing_is_only_proposed_when_asked() {
    let bytes = zip_bytes(&[Item::File("a.txt", b"nouveau")]);
    let (base, archive_path) = workspace("tool-replace", &bytes);
    let dest = base.join("destination");
    put(&dest.join("a.txt"), b"ancien");
    let make = |overwrite: bool| ZipTool.run(&input(&[("mode", "extract"), ("archive", archive_path.to_str().unwrap()), ("destination", dest.to_str().unwrap())]).with("overwrite", overwrite)).unwrap();
    let without = make(false);
    assert!(checked(&without).is_empty());
    let with = make(true);
    assert_eq!(checked(&with), vec!["f:a.txt"]);
    assert!(!selection(&with).rows[0].warning.is_empty(), "un avertissement prévient du remplacement");
    ZipTool.result_action("extract", &checked(&with), &selection(&with).context, &Input::new(), &no_progress).unwrap();
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"nouveau");
}

#[test]
fn a_changed_archive_is_refused_at_click_time() {
    let (base, archive_path) = trapped_archive("tool-changed");
    let dest = base.join("destination");
    let out = ZipTool.run(&input(&[("mode", "extract"), ("archive", archive_path.to_str().unwrap()), ("destination", dest.to_str().unwrap())])).unwrap();
    let context = selection(&out).context.clone();
    let mut grown = fs::read(&archive_path).unwrap();
    grown.extend_from_slice(b"ajout");
    fs::write(&archive_path, grown).unwrap();
    let message = error_text(ZipTool.result_action("extract", &checked(&out), &context, &Input::new(), &no_progress));
    assert!(message.contains("a changé"), "{message}");
    assert!(!dest.exists());
}

#[test]
fn a_forged_context_cannot_escape_through_keys() {
    let (base, archive_path) = trapped_archive("tool-forged");
    let dest = base.join("destination");
    let out = ZipTool.run(&input(&[("mode", "extract"), ("archive", archive_path.to_str().unwrap()), ("destination", dest.to_str().unwrap())])).unwrap();
    let keys = vec!["f:../evil.txt".to_string(), "g:..".to_string(), "f:/etc/passwd".to_string()];
    let result = ZipTool.result_action("extract", &keys, &selection(&out).context, &Input::new(), &no_progress);
    assert!(result.is_err() || value(&result.unwrap(), "Fichiers extraits") == "0");
    assert!(!base.join("evil.txt").exists() && !dest.join("evil.txt").exists());
}

#[test]
fn a_big_archive_is_grouped_by_first_folder() {
    let mut items = Vec::new();
    let names: Vec<String> = (0..5100).map(|i| format!("lot{}/f{i}.txt", i % 3)).collect();
    for name in &names {
        items.push(Item::File(name, b"x"));
    }
    items.push(Item::File("../evil.txt", b"x"));
    let (base, archive_path) = workspace("tool-grouped", &zip_bytes(&items));
    let dest = base.join("destination");
    let out = ZipTool.run(&input(&[("mode", "extract"), ("archive", archive_path.to_str().unwrap()), ("destination", dest.to_str().unwrap())])).unwrap();
    let sel = selection(&out);
    let keys: Vec<&str> = sel.rows.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(keys, vec!["g:..", "g:lot0", "g:lot1", "g:lot2"]);
    assert!(!sel.rows[0].checked, "un groupe entièrement refusé n'est pas coché");
    assert!(out.text.contains("regroupés"));
    let done = ZipTool.result_action("extract", &checked(&out), &sel.context, &Input::new(), &no_progress).unwrap();
    assert_eq!(value(&done, "Fichiers extraits"), "5100");
    assert!(dest.join("lot2/f5099.txt").is_file());
    let listed = ZipTool.run(&input(&[("mode", "list"), ("archive", archive_path.to_str().unwrap())])).unwrap();
    assert_eq!(listed.grid.unwrap().rows.len(), 5000, "la liste est limitée");
    assert!(listed.text.contains("5000 premiers éléments sur 5101"), "{}", listed.text);
}

#[test]
fn bombs_are_announced() {
    let entry = |size: u64| archive::EntryInfo { name: "gros".into(), dir: false, size, packed: 1000, modified: String::new(), problem: None };
    let sample = |size: u64, archive_size: u64| archive::Inspection { entries: vec![entry(size)], comment: String::new(), archive_size };
    assert!(bomb_warning(&sample(500 << 30, 1 << 20)).unwrap().contains("bombe de décompression"));
    assert!(bomb_warning(&sample(5 << 30, 2 << 30)).is_none(), "taux normal");
    assert!(bomb_warning(&sample(10 << 20, 1000)).is_none(), "petite en taille absolue");
    with_lang(Lang::En, || assert!(bomb_warning(&sample(500 << 30, 1 << 20)).unwrap().contains("decompression bomb")));
}

#[test]
fn create_preview_then_action_builds_an_archive_from_the_ticked_items() {
    let src = sample_tree("tool-create");
    let dest = src.parent().unwrap().join("sortie");
    let params = input(&[("mode", "create"), ("folder", src.to_str().unwrap()), ("destination", dest.to_str().unwrap()), ("level", "best")]).with("hidden", false);
    let out = ZipTool.run(&params).unwrap();
    assert!(!dest.exists(), "l'aperçu n'écrit rien");
    let sel = selection(&out);
    let keys: Vec<&str> = sel.rows.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(keys, vec!["lisez-moi.txt", "src", "vide"], "fichiers cachés exclus, tri par nom");
    assert!(sel.rows.iter().all(|r| r.checked));
    assert_eq!(sel.rows[1].cells[1], "Dossier");
    assert_eq!(sel.rows[1].cells[2], "2");
    assert!(value(&out, "Archive qui sera créée").ends_with("projet.zip"));
    // On décoche « vide ».
    let done = ZipTool.result_action("create", &["lisez-moi.txt".into(), "src".into()], &sel.context, &Input::new(), &no_progress).unwrap();
    assert_eq!(value(&done, "Fichiers"), "3");
    assert!(value(&done, "Contrôle").starts_with("relue"));
    let listed = names(&dest.join("projet.zip"));
    assert!(listed.contains(&"src/main.rs".to_string()) && !listed.iter().any(|n| n.starts_with("vide") || n.starts_with('.')), "{listed:?}");
    // Un nom choisi par l'utilisateur.
    let named = ZipTool.run(&params.clone().with("name", "Mon export.zip")).unwrap();
    assert!(value(&named, "Archive qui sera créée").ends_with("Mon export.zip"));
}

#[test]
fn create_action_refuses_keys_that_are_paths() {
    let src = sample_tree("tool-create-keys");
    let dest = src.parent().unwrap().join("sortie");
    let out = ZipTool.run(&input(&[("mode", "create"), ("folder", src.to_str().unwrap()), ("destination", dest.to_str().unwrap())])).unwrap();
    for bad in ["../projet", "src/main.rs", "..", "src\\main.rs"] {
        let message = error_text(ZipTool.result_action("create", &[bad.to_string()], &selection(&out).context, &Input::new(), &no_progress));
        assert!(message.contains("refusé"), "{bad} : {message}");
    }
    assert!(!dest.join("projet.zip").exists());
}

#[test]
fn create_mode_in_english_is_translated() {
    let src = sample_tree("tool-create-en");
    let dest = src.parent().unwrap().join("sortie");
    with_lang(Lang::En, || {
        let out = ZipTool.run(&input(&[("mode", "create"), ("folder", src.to_str().unwrap()), ("destination", dest.to_str().unwrap())])).unwrap();
        assert_eq!(selection(&out).columns, vec!["Item", "Type", "Files", "Size"]);
        assert!(out.text.starts_with("Nothing is written before you click"));
        let done = ZipTool.result_action("create", &["lisez-moi.txt".into()], &selection(&out).context, &Input::new(), &no_progress).unwrap();
        assert!(value(&done, "Check").starts_with("read back"));
        assert_eq!(value(&done, "Files"), "1");
    });
}
