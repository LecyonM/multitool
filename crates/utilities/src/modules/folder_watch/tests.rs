//! Tests de « Surveillance d'un dossier » : relevé, référence, comparaison, protections et résultat de l'outil.

use std::fs;
use std::path::{Path, PathBuf};

use super::diff::{self, Status};
use super::reference::{self, Reference};
use super::scan::{self, FileState, Method, Options};
use super::*;
use crate::modules::disk_tools::walk::testing::{put, scratch};
use multitool_core::{with_lang, Lang};

fn no_progress(_: ProgressUpdate) {}

fn options(method: Method) -> Options {
    Options { method, hidden: true, exclude: Vec::new() }
}

/// Dossier de travail : `base/dossier` est le dossier surveillé, `base/donnees` le dossier de données de l'essai.
fn workspace(test: &str) -> (PathBuf, PathBuf, PathBuf) {
    let base = scratch(&format!("folder-watch-{test}"));
    let folder = base.join("dossier");
    fs::create_dir_all(&folder).unwrap();
    (base.clone(), folder, base.join("donnees"))
}

fn sample(folder: &Path) {
    put(&folder.join("a.txt"), b"alpha");
    put(&folder.join("sous/b.txt"), b"bravo");
    put(&folder.join("sous/profond/c.bin"), &[1, 2, 3, 4, 5, 6, 7, 8]);
    put(&folder.join(".cache"), b"cache");
}

fn params(folder: &Path, method: &str) -> Params {
    Params { folder: folder.display().to_string(), method: method.into(), hidden: true, exclude: String::new(), reference: String::new() }.validated().unwrap()
}

fn record(p: &Params, store: &Path) -> Output {
    save_view(p, store, &no_progress).unwrap()
}

fn compare(p: &Params, store: &Path) -> Output {
    compare_view(p, store, &no_progress).unwrap()
}

fn value(out: &Output, label: &str) -> String {
    out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_else(|| panic!("ligne « {label} » absente de {:?}", out.table))
}

fn changes(out: &Output) -> Vec<(String, String)> {
    out.grid.as_ref().map(|g| g.rows.iter().map(|r| (r[0].clone(), r[1].clone())).collect()).unwrap_or_default()
}

fn error_text(result: Result<Output, UtilityError>) -> String {
    match result {
        Err(UtilityError::InvalidInput(message)) | Err(UtilityError::Failed(message)) => message,
        other => panic!("erreur attendue, obtenu {other:?}"),
    }
}

/// Fait changer la date d'un fichier sans toucher à son contenu.
fn touch_date(path: &Path, secs: u64) {
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)).unwrap();
}

// ---------------------------------------------------------------------------------------------------------------------------
// Relevé

#[test]
fn a_scan_lists_files_with_size_date_and_fingerprint() {
    let (_, folder, _) = workspace("scan");
    sample(&folder);
    let found = scan::scan(&folder, &options(Method::Content), None, &no_progress);
    let names: Vec<&String> = found.files.keys().collect();
    assert_eq!(names, vec![".cache", "a.txt", "sous/b.txt", "sous/profond/c.bin"]);
    let a = &found.files["a.txt"];
    assert_eq!(a.size, 5);
    assert_eq!(a.hash.as_deref(), Some("8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8"), "SHA-256 de « alpha »");
    assert!(a.mtime > 1_600_000_000);
    assert_eq!(found.total_size(), 5 + 5 + 8 + 5);
    let quick = scan::scan(&folder, &options(Method::Quick), None, &no_progress);
    assert!(quick.files.values().all(|f| f.hash.is_none()));
    assert!(!found.truncated && found.unreadable.is_empty());
}

#[test]
fn hidden_and_ignored_names_are_left_out() {
    let (_, folder, _) = workspace("exclude");
    sample(&folder);
    put(&folder.join("node_modules/x/lib.js"), b"x");
    put(&folder.join("rapport.TMP"), b"t");
    put(&folder.join("sous/notes.tmp"), b"t");
    let opts = Options { method: Method::Quick, hidden: false, exclude: scan::parse_exclude("Node_Modules/ ; *.tmp,\n  ") };
    let found = scan::scan(&folder, &opts, None, &no_progress);
    let names: Vec<&str> = found.files.keys().map(String::as_str).collect();
    assert_eq!(names, vec!["a.txt", "sous/b.txt", "sous/profond/c.bin"]);
    assert_eq!(found.skipped, 4, "le fichier caché, node_modules (sans le parcourir) et les deux .tmp");
}

#[test]
fn exclusion_patterns_are_parsed() {
    assert_eq!(scan::parse_exclude(".git, node_modules ,*.TMP;logs/\n\n"), vec![".git", "node_modules", "*.tmp", "logs"]);
    assert!(scan::parse_exclude("  , ;\n").is_empty());
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_and_the_reference_file_is_not_counted() {
    use std::os::unix::fs::symlink;
    let (base, folder, _) = workspace("links");
    sample(&folder);
    put(&base.join("dehors/secret.txt"), b"s");
    symlink(base.join("dehors"), folder.join("raccourci")).unwrap();
    symlink(folder.join("a.txt"), folder.join("copie.txt")).unwrap();
    put(&folder.join("reference.json"), b"{}");
    let found = scan::scan(&folder, &options(Method::Quick), Some(&folder.join("reference.json")), &no_progress);
    let names: Vec<&str> = found.files.keys().map(String::as_str).collect();
    assert_eq!(names, vec![".cache", "a.txt", "sous/b.txt", "sous/profond/c.bin"]);
    assert_eq!(found.skipped, 2, "les deux liens");
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_is_reported_not_called_deleted() {
    use std::os::unix::fs::PermissionsExt;
    let (_, folder, store) = workspace("unreadable");
    sample(&folder);
    let p = params(&folder, "content");
    record(&p, &store);
    let locked = folder.join("sous/b.txt");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    // Le superutilisateur lit tout : on ne vérifie ce cas que si le fichier est réellement illisible.
    if fs::File::open(&locked).is_ok() {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
        return;
    }
    let out = compare(&p, &store);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(changes(&out), vec![("Illisible".to_string(), "sous/b.txt".to_string())]);
    assert!(value(&out, "Verdict").contains("1 illisible(s)"));
}

#[test]
fn an_unreadable_file_is_never_counted_as_deleted() {
    // Comparaison pure : une référence et un relevé fabriqués, sans passer par les droits du système.
    let state = |hash: &str| FileState { size: 1, mtime: 10, hash: Some(hash.into()) };
    let reference = Reference {
        folder: "/x".into(),
        created: 5,
        method: Method::Content,
        hidden: true,
        exclude: vec![],
        files: [("a".to_string(), state("h1")), ("b".to_string(), state("h2")), ("c".to_string(), state("h3"))].into_iter().collect(),
    };
    let mut current = scan::Scan::default();
    current.files.insert("a".into(), state("h1"));
    current.unreadable.insert("b".into());
    current.unreadable.insert("nouveau-illisible".into());
    let found = diff::compare(&reference, &current, Method::Content).unwrap();
    let summary: Vec<(Status, &str)> = found.changes.iter().map(|c| (c.status, c.path.as_str())).collect();
    assert_eq!(summary, vec![(Status::Deleted, "c"), (Status::Unreadable, "b"), (Status::Unreadable, "nouveau-illisible")]);
    assert_eq!(found.unchanged, 1);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Référence

#[test]
fn a_reference_is_written_and_read_back_identically() {
    let (_, folder, store) = workspace("roundtrip");
    sample(&folder);
    let found = scan::scan(&folder, &options(Method::Content), None, &no_progress);
    let files = found.files.clone();
    let saved = Reference::from_scan(&folder, 1_700_000_000, Method::Content, true, vec!["*.tmp".into()], found);
    let path = store.join("sous-dossier").join("ref.json");
    reference::write(&path, &saved).unwrap();
    assert!(!PathBuf::from(format!("{}.tmp", path.display())).exists(), "pas de fichier provisoire oublié");
    let read = reference::read(&path).unwrap().unwrap();
    assert_eq!((read.created, read.method, read.hidden, read.exclude.clone()), (1_700_000_000, Method::Content, true, vec!["*.tmp".to_string()]));
    assert_eq!(read.files, files);
    assert_eq!(read.folder, folder.display().to_string());
    assert!(reference::read(&store.join("absente.json")).unwrap().is_none());
}

#[test]
fn damaged_or_foreign_files_are_handled_safely() {
    let (_, folder, store) = workspace("foreign");
    let path = store.join("r.json");
    put(&path, b"{ ceci n'est pas du json");
    assert!(reference::read(&path).unwrap_err().contains("illisible ou abîmée"));
    put(&path, br#"{"format":"autre-chose","version":1,"folder":"","created":0,"method":"content","hidden":true,"exclude":[],"files":[]}"#);
    assert!(reference::read(&path).unwrap_err().contains("pas une référence"));
    put(&path, br#"{"format":"multitool-folder-reference","version":99,"folder":"","created":0,"method":"content","hidden":true,"exclude":[],"files":[]}"#);
    assert!(reference::read(&path).unwrap_err().contains("autre version"));
    let found = scan::scan(&folder, &options(Method::Quick), None, &no_progress);
    let fresh = Reference::from_scan(&folder, 1, Method::Quick, true, vec![], found);
    // Un fichier qui n'est pas une référence n'est jamais écrasé, une référence abîmée ou d'une autre version peut l'être.
    let precious = store.join("important.txt");
    put(&precious, b"mon travail");
    assert!(reference::write(&precious, &fresh).unwrap_err().contains("ne sera pas écrasé"));
    assert_eq!(fs::read(&precious).unwrap(), b"mon travail");
    put(&precious, &[0xff, 0xfe, 0x00, 0x01]);
    assert!(reference::write(&precious, &fresh).is_err(), "un fichier binaire non plus");
    reference::write(&path, &fresh).unwrap();
    assert!(reference::read(&path).unwrap().is_some());
    put(&path, br#"{"format":"multitool-folder-reference","version":1,"files":"casse"#);
    reference::write(&path, &fresh).unwrap();
    assert!(reference::write(&store, &fresh).unwrap_err().contains("dossier"));
}

#[test]
fn the_default_reference_name_depends_on_the_folder() {
    let one = reference::default_file_name(Path::new("/données/Projet A"));
    let two = reference::default_file_name(Path::new("/données/Projet B"));
    let same = reference::default_file_name(Path::new("/données/Projet A"));
    assert_eq!(one, same);
    assert_ne!(one, two);
    assert!(one.starts_with("Projet_A-") && one.ends_with(".json") && one.len() < 70, "{one}");
    assert!(reference::default_file_name(Path::new("/")).starts_with("dossier-"));
    let store = Path::new("/x");
    assert_eq!(reference::location(Path::new("/d"), "  ", store), store.join("folder-references").join(reference::default_file_name(Path::new("/d"))));
    assert_eq!(reference::location(Path::new("/d"), "\"/cle/ref.json\"", store), PathBuf::from("/cle/ref.json"));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Comparaison

#[test]
fn nothing_changed_means_no_change() {
    let (_, folder, store) = workspace("nochange");
    sample(&folder);
    let p = params(&folder, "content");
    record(&p, &store);
    let out = compare(&p, &store);
    assert!(value(&out, "Verdict").starts_with("Aucun changement depuis la référence du"), "{}", value(&out, "Verdict"));
    assert_eq!(value(&out, "Inchangés"), "4");
    assert!(out.grid.is_none());
    assert!(out.selection.is_some(), "le bouton de remplacement reste proposé");
}

#[test]
fn modified_deleted_added_and_moved_files_are_told_apart() {
    let (_, folder, store) = workspace("changes");
    sample(&folder);
    put(&folder.join("a-supprimer.txt"), b"bye");
    put(&folder.join("vieux/nom.txt"), b"contenu unique pour le deplacement");
    let p = params(&folder, "content");
    record(&p, &store);
    put(&folder.join("a.txt"), b"alpha modifie");
    fs::remove_file(folder.join("a-supprimer.txt")).unwrap();
    put(&folder.join("nouveau.txt"), b"tout neuf");
    fs::create_dir_all(folder.join("neuf")).unwrap();
    fs::rename(folder.join("vieux/nom.txt"), folder.join("neuf/autre-nom.txt")).unwrap();
    let out = compare(&p, &store);
    assert_eq!(
        changes(&out),
        vec![
            ("Modifié".to_string(), "a.txt".to_string()),
            ("Supprimé".to_string(), "a-supprimer.txt".to_string()),
            ("Ajouté".to_string(), "nouveau.txt".to_string()),
            ("Déplacé".to_string(), "neuf/autre-nom.txt".to_string()),
        ]
    );
    let grid = out.grid.as_ref().unwrap();
    assert!(grid.rows[3][4].contains("vieux/nom.txt"), "le déplacement dit d'où vient le fichier : {:?}", grid.rows[3]);
    assert_eq!(grid.rows[0][4], "contenu différent");
    assert!(grid.rows[0][2].contains("5 o") && grid.rows[0][3].contains("13 o"), "tailles avant et après : {:?}", grid.rows[0]);
    assert_eq!(value(&out, "Verdict").split(" : ").last().unwrap(), "1 modifié(s), 1 supprimé(s), 1 ajouté(s), 1 déplacé(s).");
    assert!(value(&out, "Verdict").starts_with("4 changement(s)"));
}

#[test]
fn a_change_of_content_with_the_same_size_and_date_is_caught_by_the_content_method_only() {
    let (_, folder, store) = workspace("sneaky");
    put(&folder.join("coffre.txt"), b"montant : 100");
    touch_date(&folder.join("coffre.txt"), 1_600_000_000);
    let content = params(&folder, "content");
    let quick = params(&folder, "quick");
    record(&content, &store);
    // Même taille, même date, contenu différent : un fichier trafiqué qui remet l'ancienne date.
    put(&folder.join("coffre.txt"), b"montant : 900");
    touch_date(&folder.join("coffre.txt"), 1_600_000_000);
    assert_eq!(changes(&compare(&content, &store)), vec![("Modifié".to_string(), "coffre.txt".to_string())]);
    let blind = compare(&quick, &store);
    assert!(changes(&blind).is_empty(), "la méthode rapide ne voit rien : c'est sa limite, dite dans l'aide");
    assert!(value(&blind, "Verdict").starts_with("Aucun changement"));
}

#[test]
fn a_new_date_with_the_same_content_is_not_a_change() {
    let (_, folder, store) = workspace("dateonly");
    sample(&folder);
    let p = params(&folder, "content");
    record(&p, &store);
    touch_date(&folder.join("a.txt"), 1_500_000_000);
    let out = compare(&p, &store);
    assert!(changes(&out).is_empty());
    assert_eq!(value(&out, "Inchangés"), "4 (dont 1 avec une autre date mais le même contenu)");
    // La méthode rapide, elle, voit la date.
    let quick = compare(&params(&folder, "quick"), &store);
    assert_eq!(changes(&quick), vec![("Modifié".to_string(), "a.txt".to_string())]);
    assert_eq!(quick.grid.as_ref().unwrap().rows[0][4], "taille ou date différente");
}

#[test]
fn a_quick_reference_cannot_be_compared_by_content() {
    let (_, folder, store) = workspace("quickref");
    sample(&folder);
    record(&params(&folder, "quick"), &store);
    let out = compare(&params(&folder, "content"), &store);
    assert!(value(&out, "Verdict").contains("sans empreintes"), "{}", value(&out, "Verdict"));
    assert_eq!(out.selection.as_ref().unwrap().actions[0].id, "save", "on peut enregistrer une nouvelle référence");
    assert!(out.grid.is_none());
    assert!(compare(&params(&folder, "quick"), &store).grid.is_none(), "la méthode rapide, elle, fonctionne");
}

#[test]
fn identical_duplicates_are_paired_with_their_moves_in_order() {
    let (_, folder, store) = workspace("duplicates");
    put(&folder.join("a/copie.txt"), b"meme contenu");
    put(&folder.join("b/copie.txt"), b"meme contenu");
    let p = params(&folder, "content");
    record(&p, &store);
    fs::create_dir_all(folder.join("c")).unwrap();
    fs::rename(folder.join("a/copie.txt"), folder.join("c/un.txt")).unwrap();
    fs::rename(folder.join("b/copie.txt"), folder.join("c/deux.txt")).unwrap();
    let out = compare(&p, &store);
    assert_eq!(changes(&out), vec![("Déplacé".to_string(), "c/deux.txt".to_string()), ("Déplacé".to_string(), "c/un.txt".to_string())]);
    // Une copie déplacée, l'autre supprimée : les deux fichiers étaient identiques, on ne peut pas dire laquelle est devenue
    // « trois.txt », mais il y a exactement un déplacement et une suppression.
    record(&p, &store);
    fs::rename(folder.join("c/un.txt"), folder.join("c/trois.txt")).unwrap();
    fs::remove_file(folder.join("c/deux.txt")).unwrap();
    let out = compare(&p, &store);
    let statuses: Vec<String> = changes(&out).into_iter().map(|(status, _)| status).collect();
    assert_eq!(statuses, vec!["Supprimé", "Déplacé"]);
}

#[test]
fn changes_use_the_settings_recorded_with_the_reference() {
    let (_, folder, store) = workspace("settings");
    sample(&folder);
    put(&folder.join("temp.tmp"), b"t");
    let mut p = params(&folder, "content");
    p.hidden = false;
    p.exclude = "*.tmp".into();
    let saved = record(&p, &store);
    assert_eq!(value(&saved, "Fichiers"), "3 (18 o)");
    assert!(value(&saved, "Réglages").contains("fichiers cachés ignorés ; ignorés : *.tmp"), "{}", value(&saved, "Réglages"));
    // Au moment de comparer, les cases du formulaire ne comptent pas : ce sont les réglages de la référence.
    let mut other = params(&folder, "content");
    other.hidden = true;
    other.exclude = String::new();
    let out = compare(&other, &store);
    assert!(changes(&out).is_empty(), "{:?}", changes(&out));
    put(&folder.join("autre.tmp"), b"t");
    put(&folder.join(".encore-cache"), b"t");
    assert!(changes(&compare(&other, &store)).is_empty());
}

#[test]
fn a_reference_is_replaced_only_by_the_save_action() {
    let (_, folder, store) = workspace("replace");
    sample(&folder);
    let p = params(&folder, "content");
    let first = compare(&p, &store);
    assert!(value(&first, "Verdict").starts_with("Pas encore de référence"));
    let sel = first.selection.as_ref().unwrap();
    assert_eq!((sel.actions.len(), sel.actions[0].id.as_str(), sel.actions[0].confirm.is_none(), sel.actions[0].min), (1, "save", true, 0));
    assert!(!store.exists(), "comparer ne crée aucun fichier");
    let context: Params = serde_json::from_str(&sel.context).unwrap();
    assert_eq!((context.folder.as_str(), context.method.as_str()), (p.folder.as_str(), "content"), "le bouton garde les réglages du formulaire");
    let saved = record(&p, &store);
    assert!(saved.table.iter().any(|e| e.label == "Référence enregistrée"));
    put(&folder.join("a.txt"), b"alpha change");
    let second = compare(&p, &store);
    assert_eq!(changes(&second).len(), 1);
    let action = &second.selection.as_ref().unwrap().actions[0];
    assert!(action.confirm.as_deref().unwrap().contains("Les 1 changement(s) affichés deviendront la nouvelle normale"), "{:?}", action.confirm);
    let again = record(&p, &store);
    assert!(again.table.iter().any(|e| e.label == "Remplace la référence du"));
    assert!(changes(&compare(&p, &store)).is_empty(), "la nouvelle référence reflète l'état actuel");
}

#[test]
fn the_reference_file_inside_the_folder_is_not_one_of_its_files() {
    let (_, folder, store) = workspace("inside");
    sample(&folder);
    let mut p = params(&folder, "content");
    p.reference = folder.join("empreinte.json").display().to_string();
    record(&p, &store);
    assert!(folder.join("empreinte.json").is_file());
    assert!(!store.exists(), "avec un fichier choisi, rien n'est écrit dans les données de l'application");
    let out = compare(&p, &store);
    assert!(changes(&out).is_empty(), "{:?}", changes(&out));
    assert_eq!(value(&out, "Inchangés"), "4");
    record(&p, &store);
    assert!(changes(&compare(&p, &store)).is_empty(), "même après avoir réécrit la référence");
}

#[test]
fn a_reference_made_for_another_location_still_compares() {
    let (base, folder, store) = workspace("moved");
    sample(&folder);
    let p = params(&folder, "content");
    record(&p, &store);
    let reference = base.join("ref-copiee.json");
    fs::copy(p.reference_path(&store), &reference).unwrap();
    let elsewhere = base.join("copie-du-dossier");
    fs::create_dir_all(&elsewhere).unwrap();
    sample(&elsewhere);
    let mut q = params(&elsewhere, "content");
    q.reference = reference.display().to_string();
    let out = compare(&q, &store);
    assert!(changes(&out).is_empty());
    assert!(value(&out, "Dossier de la référence").contains("autre emplacement"));
}

#[test]
fn a_damaged_reference_is_explained_and_can_be_replaced() {
    let (_, folder, store) = workspace("damaged");
    sample(&folder);
    let mut p = params(&folder, "content");
    p.reference = store.join("ref.json").display().to_string();
    put(&store.join("ref.json"), br#"{"format":"multitool-folder-reference","version":1,"files":"casse"#);
    let out = compare(&p, &store);
    assert!(value(&out, "Verdict").contains("illisible ou abîmée"));
    let sel = out.selection.as_ref().unwrap();
    assert_eq!(sel.actions[0].label, "Enregistrer une nouvelle référence");
    record(&p, &store);
    assert!(changes(&compare(&p, &store)).is_empty());
    // Un fichier qui n'est pas une référence : le bouton propose, mais l'écriture refuse.
    put(&store.join("doc.txt"), b"mon travail");
    p.reference = store.join("doc.txt").display().to_string();
    assert!(compare(&p, &store).selection.is_some());
    assert!(error_text(save_view(&p, &store, &no_progress)).contains("ne sera pas écrasé"));
    assert_eq!(fs::read(store.join("doc.txt")).unwrap(), b"mon travail");
}

#[test]
fn too_many_files_make_the_scan_fail_instead_of_lying() {
    let (_, folder, store) = workspace("toomany");
    sample(&folder);
    let p = params(&folder, "quick");
    record(&p, &store);
    scan::TEST_LIMIT.with(|limit| limit.set(3));
    let found = scan::scan(&folder, &options(Method::Quick), None, &no_progress);
    assert!(found.truncated, "le relevé dit qu'il est incomplet");
    let message = error_text(compare_view(&p, &store, &no_progress));
    assert!(message.contains("Trop de fichiers"), "{message}");
    assert!(error_text(save_view(&p, &store, &no_progress)).contains("Trop de fichiers"));
    // Aucune « suppression » n'a été inventée : la référence est intacte une fois le plafond relevé.
    scan::TEST_LIMIT.with(|limit| limit.set(scan::MAX_FILES));
    assert!(changes(&compare(&p, &store)).is_empty());
}

// ---------------------------------------------------------------------------------------------------------------------------
// L'outil

fn input(pairs: &[(&str, &str)]) -> Input {
    pairs.iter().fold(Input::new(), |input, (key, value)| input.with(key, *value))
}

#[test]
fn the_tool_is_registered_watchable_and_translated() {
    let info = FolderWatch.info();
    assert_eq!((info.id.as_str(), info.category.as_str()), ("folder_watch", "Fichiers"));
    assert!(info.watchable && !info.live, "surveillable en arrière-plan, mais pas « en direct »");
    assert_eq!(FolderWatch.fields().len(), 5);
    assert!(FolderWatch.fields().iter().all(|f| !matches!(f.kind, multitool_core::FieldKind::Secret)));
    with_lang(Lang::En, || {
        assert_eq!(FolderWatch.info().name, "Folder monitoring");
        for field in FolderWatch.fields() {
            assert!(field.label.is_ascii(), "{}", field.label);
        }
    });
}

#[test]
fn bad_inputs_are_explained() {
    let (base, folder, store) = workspace("inputs");
    assert!(error_text(FolderWatch.run(&input(&[("folder", "")]))).contains("Choisissez le dossier"));
    assert!(error_text(FolderWatch.run(&input(&[("folder", "/chemin/qui/n-existe/pas")]))).contains("introuvable"));
    put(&base.join("fichier.txt"), b"x");
    assert!(error_text(FolderWatch.run(&input(&[("folder", base.join("fichier.txt").to_str().unwrap())]))).contains("pas un dossier"));
    let root = if cfg!(windows) { "C:\\" } else { "/" };
    assert!(error_text(FolderWatch.run(&input(&[("folder", root)]))).contains("racine"));
    assert!(error_text(FolderWatch.run(&input(&[("folder", folder.to_str().unwrap()), ("method", "magie")]))).contains("Méthode inconnue"));
    assert!(error_text(FolderWatch.result_action("save", &[], "pas du json", &Input::new(), &no_progress)).contains("contexte"));
    assert!(matches!(FolderWatch.result_action("autre", &[], "{}", &Input::new(), &no_progress), Err(UtilityError::NotFound(_))));
    assert!(!store.exists());
}

#[test]
fn the_tool_works_end_to_end_with_an_explicit_reference_file() {
    let (base, folder, _) = workspace("tool");
    sample(&folder);
    let reference = base.join("ma-reference.json");
    let form = |method: &str| input(&[("folder", folder.to_str().unwrap()), ("method", method), ("reference", reference.to_str().unwrap())]).with("hidden", true);
    let first = FolderWatch.run(&form("content")).unwrap();
    assert!(value(&first, "Verdict").starts_with("Pas encore de référence"));
    let context = first.selection.as_ref().unwrap().context.clone();
    let saved = FolderWatch.result_action("save", &[], &context, &Input::new(), &no_progress).unwrap();
    assert_eq!(value(&saved, "Fichiers"), "4 (23 o)");
    assert!(reference.is_file());
    put(&folder.join("sous/b.txt"), b"bravo, change");
    let out = FolderWatch.run(&form("content")).unwrap();
    assert_eq!(changes(&out), vec![("Modifié".to_string(), "sous/b.txt".to_string())]);
    with_lang(Lang::En, || {
        let out = FolderWatch.run(&form("content")).unwrap();
        assert!(value(&out, "Verdict").starts_with("1 change(s) since the reference of"), "{}", value(&out, "Verdict"));
        assert_eq!(out.grid.as_ref().unwrap().columns, vec!["Status", "File", "Before", "After", "Remark"]);
        assert_eq!(out.grid.as_ref().unwrap().rows[0][0], "Modified");
        let all: Vec<String> = out.table.iter().flat_map(|e| [e.label.clone(), e.value.clone()]).chain([out.text.clone()]).collect();
        for text in all {
            assert!(!text.chars().any(|c| "éèêàâùûôîç".contains(c)), "texte français dans la vue anglaise : {text}");
        }
    });
}

#[test]
fn the_comparison_changes_nothing_so_it_can_be_watched() {
    let (base, folder, _) = workspace("readonly");
    sample(&folder);
    let reference = base.join("ref.json");
    let form = input(&[("folder", folder.to_str().unwrap()), ("method", "content"), ("reference", reference.to_str().unwrap())]);
    let first = FolderWatch.run(&form).unwrap();
    FolderWatch.result_action("save", &[], &first.selection.as_ref().unwrap().context, &Input::new(), &no_progress).unwrap();
    let (before_ref, before_dir) = (fs::read(&reference).unwrap(), fs::read_dir(&base).unwrap().count());
    put(&folder.join("a.txt"), b"autre");
    for _ in 0..3 {
        FolderWatch.run(&form).unwrap();
    }
    assert_eq!(fs::read(&reference).unwrap(), before_ref, "la référence n'a pas bougé");
    assert_eq!(fs::read_dir(&base).unwrap().count(), before_dir);
    // Le moteur d'alertes voit apparaître un changement dans le tableau.
    let before = multitool_core::watch::Snapshot::take(&Ok(first), None);
    let after = multitool_core::watch::Snapshot::take(&FolderWatch.run(&form).map_err(|e| e.to_string()), None);
    assert!(multitool_core::watch::evaluate(&multitool_core::watch::Rule::Rows, &before, &after).is_some());
}

#[test]
fn big_change_lists_are_capped() {
    let (_, folder, store) = workspace("big");
    let p = params(&folder, "quick");
    put(&folder.join("seul.txt"), b"x");
    record(&p, &store);
    for i in 0..(MAX_ROWS + 25) {
        fs::write(folder.join(format!("n{i:05}.txt")), b"x").unwrap();
    }
    let out = compare(&p, &store);
    assert_eq!(out.grid.as_ref().unwrap().rows.len(), MAX_ROWS);
    assert!(out.text.contains(&format!("{MAX_ROWS} premiers changements sur {}", MAX_ROWS + 25)), "{}", out.text);
    assert!(value(&out, "Verdict").starts_with(&format!("{} changement(s)", MAX_ROWS + 25)));
}

#[test]
fn progress_is_reported_while_fingerprinting() {
    let (_, folder, _) = workspace("progress");
    for i in 0..4 {
        put(&folder.join(format!("gros{i}.bin")), &vec![i as u8; 1_500_000]);
    }
    let seen = std::cell::RefCell::new(Vec::new());
    scan::scan(&folder, &options(Method::Content), None, &|update| seen.borrow_mut().push(update.fraction));
    let fractions: Vec<f64> = seen.into_inner().into_iter().flatten().collect();
    assert!(!fractions.is_empty() && fractions.iter().all(|f| (0.0..=1.0).contains(f)), "{fractions:?}");
}

#[test]
fn dates_are_shown_in_local_time() {
    assert_eq!(when(0).len(), 16);
    assert!(when(1_800_000_000).starts_with("2027-"));
    assert_eq!(when(i64::MAX), "?");
}

#[test]
fn status_order_puts_the_worrying_changes_first() {
    assert!(Status::Modified < Status::Deleted && Status::Deleted < Status::Added && Status::Added < Status::Moved && Status::Moved < Status::Unreadable);
}
