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

    /// Les fiches d'aide anglaises (`ui/help/en/<id>.json`) sont facultatives tant que le chantier B9 n'est pas fini
    /// (l'interface retombe sur la fiche française), mais celles qui existent doivent être complètes, au même format
    /// que la fiche française et sans texte français resté dedans.
    #[test]
    fn english_help_sheets_are_well_formed() {
        let help = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/help");
        let ids: HashSet<String> = registry()
            .descriptors()
            .iter()
            .map(|d| d.info.id.clone())
            .collect();
        let accents = "àâäçéèêëîïôöùûüÿœÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŒ";
        let mut seen = 0;
        for entry in std::fs::read_dir(help.join("en")).expect("dossier ui/help/en") {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let id = path.file_stem().unwrap().to_string_lossy().to_string();
            assert!(ids.contains(&id), "ui/help/en/{id}.json : outil inconnu");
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
            assert!(
                !text.contains(|c| accents.contains(c)),
                "{id} (en) : lettre accentuée (texte français ?)"
            );
            seen += 1;
        }
        assert!(seen > 0, "aucune fiche anglaise trouvée");
    }

    /// Outils dont les textes anglais ne sont pas encore écrits (chantier B9) : la liste ne fait que rétrécir, et doit
    /// être vide à la fin. Un outil retiré d'ici est contrôlé par `english_descriptors_contain_no_french`.
    const NOT_YET_TRANSLATED: &[&str] = &[
        "program_uninstaller",
        "connection_info",
        "network_diagnosis",
        "dns_test",
        "latency_test",
        "ping_monitor",
        "traceroute",
        "network_scanner",
        "port_scanner",
        "dns_lookup",
        "mail_tester",
        "service_discovery",
        "snmp_client",
        "wake_on_lan",
        "packet_capture",
        "syslog_receiver",
        "encoding_toolbox",
        "http_headers",
        "whois_rdap",
        "ip_geolocation",
        "leak_test",
        "video_downloader",
        "security_audit",
        "file_scanner",
        "tls_cert",
        "pwned_password",
        "link_analyzer",
        "machine_info",
        "startup_manager",
        "process_monitor",
        "event_viewer",
        "disk_usage",
        "duplicates",
        "folder_compare",
        "temp_cleaner",
        "bulk_rename",
        "file_hash",
        "folder_tidy",
        "secure_eraser",
        "translator",
        "regex_tester",
        "text_diff",
        "qr_generator",
        "format_converter",
    ];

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
            if NOT_YET_TRANSLATED.contains(&id) {
                continue;
            }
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

    /// La liste « pas encore traduits » ne doit citer que des outils qui existent (sinon elle ne rétrécirait jamais).
    /// Contrôle fait sous Linux seulement : certains outils (gestionnaire de démarrage…) n'existent pas partout.
    #[cfg(target_os = "linux")]
    #[test]
    fn untranslated_list_only_names_existing_tools() {
        let ids: HashSet<String> = registry()
            .descriptors()
            .iter()
            .map(|d| d.info.id.clone())
            .collect();
        // Outils qui n'existent que sur certains systèmes (désinstalleur : Windows).
        const OTHER_SYSTEMS_ONLY: &[&str] = &["program_uninstaller"];
        for id in NOT_YET_TRANSLATED {
            assert!(
                ids.contains(*id) || OTHER_SYSTEMS_ONLY.contains(id),
                "{id} : outil inconnu dans NOT_YET_TRANSLATED"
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
