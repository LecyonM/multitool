//! Disponibilité mensuelle (SLA) des cibles surveillées : mesures et réponses comptées par mois (UTC) et par cible,
//! conservées dans un fichier `ping_sla.json` du dossier choisi pour que les mois s'additionnent d'une session à l'autre.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde::{Deserialize, Serialize};

use super::OUTAGE_AFTER;

/// Nom du fichier dans le dossier choisi.
pub const FILE_NAME: &str = "ping_sla.json";
/// Délai minimal entre deux enregistrements du fichier pendant la surveillance.
const SAVE_EVERY: Duration = Duration::from_secs(30);

/// Compteurs d'une cible pendant un mois.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Counters {
    pub sent: u64,
    pub received: u64,
    /// Séries d'au moins 3 pertes de suite (comme la colonne « Pannes »).
    pub outages: u64,
    /// Somme des latences reçues, en millisecondes.
    pub latency_sum: f64,
}

impl Counters {
    /// Pourcentage de mesures qui ont reçu une réponse.
    pub fn availability(&self) -> f64 {
        if self.sent == 0 { 100.0 } else { self.received as f64 * 100.0 / self.sent as f64 }
    }
}

#[derive(Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    /// Mois (`2026-12`) → cible → compteurs.
    months: BTreeMap<String, BTreeMap<String, Counters>>,
}

/// Mois en cours, en UTC, au format `AAAA-MM`.
pub fn current_month() -> String {
    jiff::Timestamp::now().strftime("%Y-%m").to_string()
}

pub struct Sla {
    months: BTreeMap<String, BTreeMap<String, Counters>>,
    /// Pertes consécutives en cours par cible (non conservées dans le fichier).
    streaks: BTreeMap<String, u64>,
    file: Option<PathBuf>,
    last_save: Instant,
    dirty: bool,
    error: Option<String>,
}

impl Sla {
    /// Ouvre le suivi : lit `ping_sla.json` du dossier s'il existe. Un fichier illisible est refusé plutôt qu'écrasé.
    pub fn open(dir: Option<&Path>) -> Result<Sla, String> {
        let mut sla = Sla { months: BTreeMap::new(), streaks: BTreeMap::new(), file: None, last_save: Instant::now(), dirty: false, error: None };
        if let Some(dir) = dir {
            fs::create_dir_all(dir).map_err(|e| tf!("Dossier du SLA « {} » inutilisable : {e}", "SLA folder “{}” unusable: {e}", dir.display()))?;
            let file = dir.join(FILE_NAME);
            if file.exists() {
                let text = fs::read_to_string(&file).map_err(|e| tf!("Lecture de « {} » impossible : {e}", "Cannot read “{}”: {e}", file.display()))?;
                let parsed: FileFormat = serde_json::from_str(&text).map_err(|e| tf!("« {} » n'est pas un fichier de SLA lisible ({e}). Déplacez-le ou supprimez-le pour repartir de zéro.", "“{}” is not a readable SLA file ({e}). Move or delete it to start from scratch.", file.display()))?;
                if parsed.version != 1 {
                    return Err(tf!("« {} » vient d'une version plus récente de Multitool (format {}).", "“{}” comes from a more recent version of Multitool (format {}).", file.display(), parsed.version));
                }
                sla.months = parsed.months;
            } else {
                // Vérifie tout de suite que le dossier accepte l'écriture, plutôt qu'au bout de 30 secondes.
                fs::write(&file, "").map_err(|e| tf!("Écriture dans « {} » impossible : {e}", "Cannot write to “{}”: {e}", dir.display()))?;
                fs::remove_file(&file).ok();
            }
            sla.file = Some(file);
        }
        Ok(sla)
    }

    /// Compte une mesure (`None` = perdue) de la cible `key` pour le mois `month`, et enregistre le fichier s'il est temps.
    pub fn record(&mut self, key: &str, month: &str, sample: Option<f64>) {
        let counters = self.months.entry(month.to_string()).or_default().entry(key.to_string()).or_default();
        counters.sent += 1;
        let streak = self.streaks.entry(key.to_string()).or_default();
        match sample {
            Some(ms) => {
                counters.received += 1;
                counters.latency_sum += ms;
                *streak = 0;
            }
            None => {
                *streak += 1;
                if *streak == OUTAGE_AFTER {
                    counters.outages += 1;
                }
            }
        }
        self.dirty = true;
        if self.last_save.elapsed() >= SAVE_EVERY {
            self.save();
        }
    }

    /// Écrit le fichier (écriture dans un fichier voisin puis remplacement, pour ne jamais en laisser un à moitié écrit).
    /// Sans dossier choisi ou sans changement, ne fait rien. Une erreur est gardée pour la ligne d'état.
    pub fn save(&mut self) {
        self.last_save = Instant::now();
        let Some(file) = self.file.clone() else { return };
        if !self.dirty {
            return;
        }
        let body = match serde_json::to_string_pretty(&FileFormat { version: 1, months: self.months.clone() }) {
            Ok(body) => body,
            Err(e) => {
                self.error = Some(tf!("SLA : {e}", "SLA: {e}"));
                return;
            }
        };
        let temp = file.with_extension("json.tmp");
        match fs::write(&temp, body).and_then(|_| fs::rename(&temp, &file)) {
            Ok(()) => {
                self.dirty = false;
                self.error = None;
            }
            Err(e) => self.error = Some(tf!("SLA non enregistré : {e}", "SLA not saved: {e}")),
        }
    }

    /// Dernier problème d'écriture du fichier, s'il y en a un.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Fichier utilisé, ou `None` si le SLA reste en mémoire.
    pub fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    /// Compteurs d'une cible pour chaque mois, du plus ancien au plus récent.
    pub fn months_of(&self, key: &str) -> Vec<(String, Counters)> {
        self.months.iter().filter_map(|(month, targets)| targets.get(key).map(|c| (month.clone(), *c))).collect()
    }

    /// Titres des colonnes du tableau et de l'export.
    pub fn columns() -> [&'static str; 7] {
        [tr("Mois (UTC)", "Month (UTC)"), tr("Cible", "Target"), tr("Mesures", "Measurements"), tr("Réponses", "Replies"), tr("Disponibilité (%)", "Availability (%)"), tr("Pannes", "Outages"), tr("Latence moyenne (ms)", "Mean latency (ms)")]
    }

    /// Une ligne par mois puis par cible : disponibilité à trois décimales (99,900 % = 43 minutes d'arrêt par mois), pannes, latence moyenne.
    pub fn rows(&self) -> Vec<Vec<String>> {
        let mut rows = Vec::new();
        for (month, targets) in &self.months {
            for (key, c) in targets {
                rows.push(vec![
                    month.clone(),
                    key.clone(),
                    c.sent.to_string(),
                    c.received.to_string(),
                    format!("{:.3}", c.availability()),
                    c.outages.to_string(),
                    if c.received > 0 { format!("{:.1}", c.latency_sum / c.received as f64) } else { "—".into() },
                ]);
            }
        }
        rows
    }

    /// Contenu du fichier `.csv` du SLA mensuel.
    pub fn csv(&self) -> String {
        let field = |s: &str| if s.contains([',', '"', '\n', ';']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() };
        let mut text = Self::columns().iter().map(|c| field(c)).collect::<Vec<_>>().join(",") + "\n";
        for row in self.rows() {
            text.push_str(&row.iter().map(|c| field(c)).collect::<Vec<_>>().join(","));
            text.push('\n');
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-sla-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn counters_are_kept_per_month_and_per_target() {
        let mut sla = Sla::open(None).unwrap();
        for s in [Some(10.0), Some(20.0), None, None, None, Some(30.0)] {
            sla.record("a", "2026-11", s);
        }
        sla.record("a", "2026-12", Some(5.0));
        sla.record("b", "2026-12", None);
        let november = sla.months_of("a");
        assert_eq!(november[0].0, "2026-11");
        assert_eq!((november[0].1.sent, november[0].1.received, november[0].1.outages), (6, 3, 1));
        assert!((november[0].1.availability() - 50.0).abs() < 1e-9);
        assert_eq!(november[1].1.sent, 1);
        let rows = sla.rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], ["2026-11", "a", "6", "3", "50.000", "1", "20.0"]);
        assert_eq!(rows[2], ["2026-12", "b", "1", "0", "0.000", "0", "—"]);
        assert!(sla.months_of("zzz").is_empty());
    }

    #[test]
    fn an_outage_spanning_two_months_counts_once_where_it_reaches_three_losses() {
        let mut sla = Sla::open(None).unwrap();
        sla.record("a", "2026-11", None);
        sla.record("a", "2026-11", None);
        sla.record("a", "2026-12", None);
        sla.record("a", "2026-12", None);
        let total: u64 = sla.months_of("a").iter().map(|(_, c)| c.outages).sum();
        assert_eq!(total, 1);
    }

    #[test]
    fn csv_has_titles_and_quotes_fields() {
        let mut sla = Sla::open(None).unwrap();
        sla.record("a, \"b\"", "2026-12", Some(12.0));
        let csv = sla.csv();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "Mois (UTC),Cible,Mesures,Réponses,Disponibilité (%),Pannes,Latence moyenne (ms)");
        assert_eq!(lines[1], "2026-12,\"a, \"\"b\"\"\",1,1,100.000,0,12.0");
        assert_eq!(Sla::open(None).unwrap().csv().lines().count(), 1, "sans mesure : seulement les titres");
    }

    #[test]
    fn months_add_up_across_sessions_through_the_file() {
        let dir = temp_dir("persist");
        {
            let mut first = Sla::open(Some(&dir)).unwrap();
            assert_eq!(first.file(), Some(dir.join(FILE_NAME).as_path()));
            assert!(!dir.join(FILE_NAME).exists(), "rien n'est écrit tant qu'il n'y a pas de mesure");
            first.record("a", "2026-12", Some(10.0));
            first.record("a", "2026-12", None);
            first.save();
            assert!(first.error().is_none());
        }
        let mut second = Sla::open(Some(&dir)).unwrap();
        assert_eq!(second.months_of("a")[0].1.sent, 2, "le mois repris depuis le fichier");
        second.record("a", "2026-12", Some(30.0));
        second.save();
        let third = Sla::open(Some(&dir)).unwrap();
        let (month, c) = third.months_of("a").remove(0);
        assert_eq!((month.as_str(), c.sent, c.received), ("2026-12", 3, 2));
        assert!((c.latency_sum - 40.0).abs() < 1e-9);
        assert!(!dir.join("ping_sla.json.tmp").exists(), "pas de fichier temporaire oublié");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_file_is_refused_not_overwritten() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(FILE_NAME), "{pas du json").unwrap();
        let error = Sla::open(Some(&dir)).err().expect("refusé");
        assert!(error.contains("n'est pas un fichier de SLA lisible") && error.contains("Déplacez-le"), "{error}");
        assert_eq!(fs::read_to_string(dir.join(FILE_NAME)).unwrap(), "{pas du json", "le fichier d'origine est intact");
        fs::write(dir.join(FILE_NAME), r#"{"version": 2, "months": {}}"#).unwrap();
        assert!(Sla::open(Some(&dir)).err().unwrap().contains("version plus récente"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_that_cannot_be_written_is_explained_at_once() {
        let dir = temp_dir("blocked");
        fs::write(&dir, "un fichier").unwrap();
        let error = Sla::open(Some(&dir.join("sous"))).err().expect("refusé");
        assert!(error.starts_with("Dossier du SLA"), "{error}");
        let _ = fs::remove_file(&dir);
    }

    #[test]
    fn a_write_failure_is_reported_without_losing_the_counters() {
        let dir = temp_dir("lost");
        let mut sla = Sla::open(Some(&dir)).unwrap();
        sla.record("a", "2026-12", Some(1.0));
        fs::remove_dir_all(&dir).unwrap();
        sla.save();
        assert!(sla.error().unwrap().starts_with("SLA non enregistré"), "{:?}", sla.error());
        assert_eq!(sla.months_of("a")[0].1.sent, 1);
        fs::create_dir_all(&dir).unwrap();
        sla.save();
        assert!(sla.error().is_none(), "reprise automatique quand le dossier revient");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_month_looks_like_year_dash_month() {
        let m = current_month();
        assert_eq!(m.len(), 7);
        assert_eq!(m.as_bytes()[4], b'-');
        assert!(m[..4].parse::<u32>().unwrap() >= 2026);
        assert!((1..=12).contains(&m[5..].parse::<u32>().unwrap()));
    }
}
