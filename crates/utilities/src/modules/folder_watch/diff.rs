//! Comparaison d'un relevé avec la référence : fichiers modifiés, supprimés, ajoutés, déplacés (ou renommés), illisibles.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::reference::Reference;
use super::scan::{FileState, Method, Scan};
use multitool_core::i18n::tr;

/// Nature d'un changement ; l'ordre est celui de l'affichage (du plus inquiétant au plus anodin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Modified,
    Deleted,
    Added,
    Moved,
    Unreadable,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Modified => tr("Modifié", "Modified"),
            Self::Deleted => tr("Supprimé", "Deleted"),
            Self::Added => tr("Ajouté", "Added"),
            Self::Moved => tr("Déplacé", "Moved"),
            Self::Unreadable => tr("Illisible", "Unreadable"),
        }
    }
}

/// Un fichier qui n'est plus comme dans la référence.
#[derive(Debug, Clone)]
pub struct Change {
    pub status: Status,
    pub path: String,
    /// Ancien chemin d'un fichier déplacé.
    pub from: Option<String>,
    pub before: Option<FileState>,
    pub after: Option<FileState>,
}

/// Résultat de la comparaison.
#[derive(Debug, Default)]
pub struct Diff {
    pub changes: Vec<Change>,
    /// Fichiers identiques à la référence.
    pub unchanged: usize,
    /// Parmi eux, ceux dont seule la date de modification diffère (même contenu) : méthode « contenu » seulement.
    pub date_only: usize,
}

impl Diff {
    pub fn count(&self, status: Status) -> usize {
        self.changes.iter().filter(|c| c.status == status).count()
    }
}

/// Compare `scan` à `reference` avec la méthode `method`.
pub fn compare(reference: &Reference, scan: &Scan, method: Method) -> Result<Diff, String> {
    if method == Method::Content && reference.method == Method::Quick {
        return Err(tr(
            "La référence a été enregistrée avec la méthode « taille et date », sans empreintes : choisissez cette méthode pour comparer, ou enregistrez une nouvelle référence avec la méthode « contenu ».",
            "The reference was recorded with the “size and date” method, without fingerprints: choose that method to compare, or record a new reference with the “content” method.",
        )
        .into());
    }
    let mut diff = Diff::default();
    let mut deleted: BTreeMap<&String, &FileState> = BTreeMap::new();
    let mut added: BTreeMap<&String, &FileState> = BTreeMap::new();
    for (path, before) in &reference.files {
        match scan.files.get(path) {
            Some(after) if same(before, after, method) => {
                diff.unchanged += 1;
                if method == Method::Content && (before.size != after.size || before.mtime != after.mtime) {
                    diff.date_only += 1;
                }
            }
            Some(after) => diff.changes.push(Change { status: Status::Modified, path: path.clone(), from: None, before: Some(before.clone()), after: Some(after.clone()) }),
            None if scan.unreadable.contains(path) => diff.changes.push(Change { status: Status::Unreadable, path: path.clone(), from: None, before: Some(before.clone()), after: None }),
            None => {
                deleted.insert(path, before);
            }
        }
    }
    for (path, after) in &scan.files {
        if !reference.files.contains_key(path) {
            added.insert(path, after);
        }
    }
    // Un fichier supprimé et un fichier ajouté qui ont le même contenu : c'est un déplacement ou un renommage.
    let mut by_hash: HashMap<&str, Vec<&String>> = HashMap::new();
    if method == Method::Content {
        for (path, state) in &deleted {
            if let Some(hash) = state.hash.as_deref() {
                by_hash.entry(hash).or_default().push(path);
            }
        }
    }
    let mut moved_from: BTreeSet<&String> = BTreeSet::new();
    for (path, after) in &added {
        let from = after.hash.as_deref().and_then(|hash| by_hash.get_mut(hash)).and_then(|sources| (!sources.is_empty()).then(|| sources.remove(0)));
        match from {
            Some(from) => {
                moved_from.insert(from);
                diff.changes.push(Change { status: Status::Moved, path: (*path).clone(), from: Some(from.clone()), before: deleted.get(from).map(|s| (*s).clone()), after: Some((*after).clone()) });
            }
            None => diff.changes.push(Change { status: Status::Added, path: (*path).clone(), from: None, before: None, after: Some((*after).clone()) }),
        }
    }
    for (path, before) in &deleted {
        if !moved_from.contains(path) {
            diff.changes.push(Change { status: Status::Deleted, path: (*path).clone(), from: None, before: Some((*before).clone()), after: None });
        }
    }
    for path in scan.unreadable.iter().filter(|p| !reference.files.contains_key(*p)) {
        diff.changes.push(Change { status: Status::Unreadable, path: path.clone(), from: None, before: None, after: None });
    }
    diff.changes.sort_by(|a, b| a.status.cmp(&b.status).then_with(|| a.path.cmp(&b.path)));
    Ok(diff)
}

/// Deux états sont-ils le même fichier selon la méthode ?
fn same(before: &FileState, after: &FileState, method: Method) -> bool {
    match method {
        Method::Quick => before.size == after.size && before.mtime == after.mtime,
        Method::Content => before.hash.is_some() && before.hash == after.hash,
    }
}
