//! « Analyseur de journaux » : lit un journal d'accès web (Apache, nginx) ou d'authentification SSH (`sshd`), même compressé en gzip,
//! et en tire un résumé : adresses les plus actives, pages, codes de réponse, tentatives de connexion échouées, requêtes de
//! sonde, adresses à surveiller. Le fichier est seulement lu, sur cette machine ; rien n'est envoyé ni modifié.

mod analysis;
mod counter;
mod reader;
mod ssh;
mod timefmt;
mod view;
mod web;

#[cfg(test)]
mod tests;

use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use analysis::Kind;
use view::Limits;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(LogAnalyzer));
}

pub struct LogAnalyzer;

/// Lignes lues au plus, par défaut : au-delà, la lecture s'arrête (réglable).
const DEFAULT_MAX_LINES: u64 = 5_000_000;

impl Utility for LogAnalyzer {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "log_analyzer",
            tr("Analyseur de journaux", "Log analyzer"),
            tr(
                "Résume un journal d'accès web (Apache, nginx) ou d'authentification SSH, même compressé (.gz) : adresses les plus actives, pages, codes de réponse, échecs de connexion, requêtes de sonde, adresses à surveiller. Le fichier est seulement lu.",
                "Summarises a web access log (Apache, nginx) or an SSH authentication log, even compressed (.gz): most active addresses, pages, response codes, login failures, probe-like requests, addresses to watch. The file is only read.",
            ),
            tr("Texte", "Text"),
        )
        .order(60)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::file("file", tr("Journal à analyser (texte ou .gz)", "Log to analyse (text or .gz)")),
            Field::select(
                "log_type",
                tr("Type de journal", "Log type"),
                &[
                    ("auto", tr("Reconnaître automatiquement", "Detect automatically")),
                    ("web", tr("Accès web (Apache, nginx : format common ou combined)", "Web access (Apache, nginx: common or combined format)")),
                    ("ssh", tr("Authentification SSH (auth.log, secure)", "SSH authentication (auth.log, secure)")),
                ],
            )
            .default_value(json!("auto")),
            Field::number("top", tr("Lignes par palmarès (1 à 100)", "Rows per ranking (1 to 100)")).range(1.0, 100.0).default_value(json!(10)),
            Field::number("threshold", tr("Seuil de signalement : échecs, refus ou pages introuvables d'une même adresse (1 à 100000)", "Reporting threshold: failures, denials or missing pages from one address (1 to 100000)")).range(1.0, 100_000.0).default_value(json!(10)),
            Field::number("max_lines", tr("Lignes lues au plus (1000 à 100000000)", "Lines read at most (1000 to 100000000)")).range(1000.0, 100_000_000.0).default_value(json!(DEFAULT_MAX_LINES)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let bad = |m: String| UtilityError::InvalidInput(m);
        let text = input.string("file");
        let text = text.trim().trim_matches('"');
        if text.is_empty() {
            return Err(bad(tr("Choisissez le journal à analyser.", "Choose the log to analyse.").into()));
        }
        let path = Path::new(text);
        if !path.is_file() {
            return Err(bad(tf!("« {text} » n'est pas un fichier.", "“{text}” is not a file.")));
        }
        let limits = Limits { top: whole(input, "top", 10, 1, 100) as usize, threshold: whole(input, "threshold", 10, 1, 100_000) };
        let max_lines = whole(input, "max_lines", DEFAULT_MAX_LINES, 1000, 100_000_000);
        let kind = match input.string("log_type").as_str() {
            "web" => Kind::Web,
            "ssh" => Kind::Ssh,
            "" | "auto" => analysis::detect(path)?,
            other => return Err(bad(tf!("Type de journal inconnu : « {other} ».", "Unknown log type: “{other}”."))),
        };
        progress(ProgressUpdate::new(0.0, tr("Lecture du journal…", "Reading the log…")));
        let analysis = analysis::analyze(path, kind, max_lines, progress)?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Ok(view::output(&analysis, &name, limits))
    }
}

/// Entier réglé par l'utilisateur, ramené dans ses bornes (valeur absente ou invalide : `default`).
fn whole(input: &Input, id: &str, default: u64, min: u64, max: u64) -> u64 {
    match input.number(id) {
        Some(n) if n.is_finite() => (n.round().max(min as f64) as u64).min(max),
        _ => default,
    }
}
