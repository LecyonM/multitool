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

    /// Chaque outil doit avoir sa documentation (`ui/help/<id>.json`) et ses captures, française et anglaise
    /// (`ui/help/shot/<id>.json` et `ui/help/shot/en/<id>.json`),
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
            for shots in ["shot", "shot/en"] {
                assert!(
                    help.join(shots).join(format!("{id}.json")).is_file(),
                    "{id} : capture ui/help/{shots}/{id}.json manquante"
                );
            }
        }
    }

    /// Chaque outil a aussi sa fiche d'aide anglaise (`ui/help/en/<id>.json`), au même format que la fiche française
    /// et sans texte français resté dedans. La liste de référence est celle des fiches françaises : `program_uninstaller`
    /// y figure même quand l'outil n'est pas enregistré (Linux, macOS).
    /// L'ordre du menu ne dépend pas de la langue : une catégorie est donnée par sa clé française, jamais traduite par l'outil.
    /// (Deux outils de même rang se suivent par ordre alphabétique : là, la langue compte.)
    #[test]
    fn the_menu_order_is_the_same_in_both_languages() {
        let ranks = |lang| {
            multitool_core::with_lang(lang, || {
                registry()
                    .descriptors()
                    .into_iter()
                    .map(|d| d.info.order)
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            ranks(multitool_core::Lang::Fr),
            ranks(multitool_core::Lang::En)
        );
        multitool_core::with_lang(multitool_core::Lang::En, || {
            let mut families: Vec<String> = registry()
                .descriptors()
                .into_iter()
                .map(|d| d.info.category)
                .collect();
            families.dedup();
            assert_eq!(
                families,
                ["Network", "Internet", "Security", "System", "Files", "Text"]
            );
        });
    }

    /// L'aide d'un outil en direct cite le vrai nom de son bouton de démarrage, dans les deux langues.
    #[test]
    fn live_help_names_the_real_start_button() {
        let help = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/help");
        for (lang, dir) in [
            (multitool_core::Lang::Fr, help.to_string()),
            (multitool_core::Lang::En, format!("{help}/en")),
        ] {
            multitool_core::with_lang(lang, || {
                let mut seen = 0;
                for info in registry().descriptors().into_iter().map(|d| d.info) {
                    let Some(words) = info.live_words else {
                        continue;
                    };
                    let text = std::fs::read_to_string(format!("{dir}/{}.json", info.id)).unwrap();
                    assert!(
                        text.contains(&words.start),
                        "{} : l'aide ne cite pas « {} »",
                        info.id,
                        words.start
                    );
                    seen += 1;
                }
                assert!(seen >= 4);
            });
        }
    }

    #[test]
    fn english_help_sheets_are_well_formed() {
        let help = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/help");
        let json_ids = |dir: &std::path::Path| -> Vec<String> {
            let mut ids: Vec<String> = std::fs::read_dir(dir)
                .unwrap_or_else(|_| panic!("dossier {} introuvable", dir.display()))
                .filter_map(|entry| {
                    let path = entry.unwrap().path();
                    (path.extension().and_then(|e| e.to_str()) == Some("json"))
                        .then(|| path.file_stem().unwrap().to_string_lossy().to_string())
                })
                .collect();
            ids.sort();
            ids
        };
        let french_ids = json_ids(&help);
        assert_eq!(
            json_ids(&help.join("en")),
            french_ids,
            "chaque fiche française doit avoir sa fiche anglaise dans ui/help/en (et inversement)"
        );
        let registered: HashSet<String> = registry()
            .descriptors()
            .iter()
            .map(|d| d.info.id.clone())
            .collect();
        for id in &registered {
            assert!(french_ids.contains(id), "{id} : fiche d'aide manquante");
        }
        let accents = "àâäçéèêëîïôöùûüÿœÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŒ";
        let mut seen = 0;
        for id in &french_ids {
            let path = help.join("en").join(format!("{id}.json"));
            let text = std::fs::read_to_string(&path).unwrap();
            let english: serde_json::Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("{id} (en) : JSON invalide : {e}"));
            let french: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(help.join(format!("{id}.json"))).unwrap(),
            )
            .unwrap();
            assert!(
                english["intro"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()),
                "{id} (en) : « intro » manquante"
            );
            assert!(
                english["steps"].as_array().is_some_and(|a| !a.is_empty()),
                "{id} (en) : « steps » manquantes"
            );
            for key in ["example", "tips"] {
                assert_eq!(
                    english.get(key).is_some(),
                    french.get(key).is_some(),
                    "{id} (en) : « {key} » ne correspond pas à la fiche française"
                );
            }
            let keys = |doc: &serde_json::Value| -> Vec<String> {
                doc["example"]["values"]
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default()
            };
            assert_eq!(
                keys(&english),
                keys(&french),
                "{id} (en) : les champs de l'exemple diffèrent de la fiche française"
            );
            for key in ["steps", "tips"] {
                let count = |doc: &serde_json::Value| doc[key].as_array().map_or(0, Vec::len);
                assert_eq!(
                    count(&english),
                    count(&french),
                    "{id} (en) : le nombre de « {key} » diffère de la fiche française"
                );
            }
            if french.get("example").is_some() {
                for key in ["title", "caption", "alt"] {
                    assert!(
                        english["example"][key]
                            .as_str()
                            .is_some_and(|s| !s.trim().is_empty()),
                        "{id} (en) : « example.{key} » manquant"
                    );
                }
            }
            assert!(
                !text.contains(|c| accents.contains(c)),
                "{id} (en) : lettre accentuée (texte français ?)"
            );
            assert!(
                !text.contains(['«', '»']),
                "{id} (en) : guillemets français « » (utiliser “ ”)"
            );
            seen += 1;
        }
        assert!(seen > 0, "aucune fiche anglaise trouvée");
    }

    /// En anglais, aucun texte d'un outil (nom, description, catégorie, champs, options, aide à la saisie) ne doit
    /// contenir de lettre accentuée : c'est le signe d'un texte français oublié.
    #[test]
    fn english_descriptors_contain_no_french() {
        let descriptors =
            multitool_core::with_lang(multitool_core::Lang::En, || registry().descriptors());
        let accents = "àâäçéèêëîïôöùûüÿœÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŒ";
        let mut found = Vec::new();
        for descriptor in &descriptors {
            let id = descriptor.info.id.as_str();
            let json = serde_json::to_string(descriptor).unwrap();
            if let Some(position) = json.find(|c| accents.contains(c)) {
                let start = json[..position]
                    .char_indices()
                    .rev()
                    .nth(30)
                    .map_or(0, |(i, _)| i);
                let end = json[position..]
                    .char_indices()
                    .nth(30)
                    .map_or(json.len(), |(i, _)| position + i);
                found.push(format!("{id} : …{}…", &json[start..end]));
            }
        }
        assert!(
            found.is_empty(),
            "textes français restés dans la version anglaise :\n{}",
            found.join("\n")
        );
    }

    /// Un outil « surveillable » est relancé tout seul, parfois toutes les minutes : il ne doit rien modifier, ne pas être
    /// un flux en direct, et ne pas dépendre d'un champ confidentiel (jamais enregistré avec la surveillance).
    #[test]
    fn every_live_utility_has_its_own_button_words() {
        let mut starts = std::collections::HashSet::new();
        for (lang, foreign) in [
            (multitool_core::Lang::Fr, "Start"),
            (multitool_core::Lang::En, "Démarrer"),
        ] {
            multitool_core::with_lang(lang, || {
                for descriptor in super::registry().descriptors() {
                    let info = descriptor.info;
                    assert_eq!(
                        info.live,
                        info.live_words.is_some(),
                        "{} : mots du direct absents ou inutiles",
                        info.id
                    );
                    let Some(w) = info.live_words else { continue };
                    let all = [
                        &w.start, &w.close, &w.title, &w.table, &w.stopped, &w.closed, &w.gone,
                        &w.file,
                    ];
                    assert!(
                        all.iter().all(|x| !x.trim().is_empty()),
                        "{} : texte vide",
                        info.id
                    );
                    assert!(!w.start.starts_with(foreign), "{} : {}", info.id, w.start);
                    assert!(
                        w.file.chars().all(|c| c.is_ascii_lowercase()),
                        "{} : {}",
                        info.id,
                        w.file
                    );
                    assert!(
                        starts.insert(w.start.clone()),
                        "{} : bouton déjà utilisé ailleurs « {} »",
                        info.id,
                        w.start
                    );
                    // « capture » ne se dit que de la capture de paquets.
                    assert!(
                        info.id == "packet_capture"
                            || !format!("{all:?}").to_lowercase().contains("captur"),
                        "{}",
                        info.id
                    );
                }
            });
        }
        assert_eq!(starts.len(), 8, "quatre outils en direct, deux langues");
    }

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
                // Une option rangée dans le bloc replié ne doit jamais être indispensable.
                let path = matches!(
                    field.kind,
                    multitool_core::FieldKind::File | multitool_core::FieldKind::Folder
                );
                assert!(
                    !field.advanced || (!field.required && !path),
                    "{id} : « {} » ne peut pas être replié",
                    field.id
                );
            }
        }
    }
}
