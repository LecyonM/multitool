//! Collection des utilitaires de Multitool.
//!
//! Pour ajouter un utilitaire, créez un fichier dans `src/modules/` qui
//! expose `pub fn register(registry: &mut Registry)`. Il est découvert
//! automatiquement à la compilation (voir `build.rs` et le README).

use multitool_core::Registry;

mod status;
mod util;
pub use status::{DiskStatus, MachineStatus, StatusMonitor};

mod modules {
    include!(concat!(env!("OUT_DIR"), "/modules_generated.rs"));
}

/// Construit le registre contenant tous les utilitaires.
pub fn registry() -> Registry {
    let mut registry = Registry::new();
    modules::register_all(&mut registry);
    registry
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn at_least_one_utility_is_registered() {
        assert!(!registry().is_empty());
    }

    /// Chaque outil doit avoir sa documentation (`ui/help/<id>.json`) et sa capture (`ui/help/img/<id>.png`),
    /// sinon le bouton « ? » n'afficherait rien d'utile.
    #[test]
    fn every_utility_has_help_and_screenshot() {
        let help = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/help");
        for descriptor in registry().descriptors() {
            let id = &descriptor.info.id;
            let json = help.join(format!("{id}.json"));
            let text = std::fs::read_to_string(&json)
                .unwrap_or_else(|_| panic!("{id} : documentation manquante ({})", json.display()));
            let doc: serde_json::Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("{id} : JSON invalide : {e}"));
            assert!(
                doc["intro"].as_str().is_some_and(|s| !s.trim().is_empty()),
                "{id} : « intro » manquante"
            );
            assert!(
                doc["steps"].as_array().is_some_and(|a| !a.is_empty()),
                "{id} : « steps » manquantes"
            );
            assert!(
                help.join("img").join(format!("{id}.png")).is_file(),
                "{id} : capture ui/help/img/{id}.png manquante"
            );
        }
    }

    /// Un outil « surveillable » est relancé tout seul, parfois toutes les minutes : il ne doit rien modifier, ne pas être
    /// un flux en direct, et ne pas dépendre d'un champ confidentiel (jamais enregistré avec la surveillance).
    #[test]
    fn watchable_utilities_are_read_only_and_not_live() {
        let mut watchable = Vec::new();
        for descriptor in registry().descriptors() {
            if !descriptor.info.watchable {
                continue;
            }
            let id = &descriptor.info.id;
            assert!(
                !descriptor.info.live,
                "{id} : un outil en direct ne se surveille pas"
            );
            assert!(
                !descriptor
                    .fields
                    .iter()
                    .any(|f| matches!(f.kind, multitool_core::FieldKind::Secret)),
                "{id} : un champ confidentiel ne peut pas être enregistré avec une surveillance"
            );
            watchable.push(id.clone());
        }
        // Les outils qui écrivent ou téléchargent ne doivent jamais être relancés seuls.
        for never in [
            "video_downloader",
            "translator",
            "secure_eraser",
            "bulk_rename",
            "folder_tidy",
            "temp_cleaner",
            "hosts_editor",
            "wake_on_lan",
            "file_hash",
        ] {
            assert!(
                !watchable.iter().any(|id| id == never),
                "{never} ne doit pas être surveillable"
            );
        }
        assert!(watchable.len() >= 20, "{watchable:?}");
    }

    #[test]
    fn every_utility_declares_valid_metadata() {
        for descriptor in registry().descriptors() {
            let id = &descriptor.info.id;
            assert!(
                !id.is_empty()
                    && id
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "identifiant invalide : « {id} » (minuscules, chiffres et _)"
            );
            assert!(!descriptor.info.name.trim().is_empty(), "{id} : nom vide");
            assert!(
                !descriptor.info.category.trim().is_empty(),
                "{id} : catégorie vide"
            );

            let mut seen = HashSet::new();
            for field in &descriptor.fields {
                assert!(
                    seen.insert(field.id.clone()),
                    "{id} : champ « {} » déclaré deux fois",
                    field.id
                );
            }
        }
    }
}
