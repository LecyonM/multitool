//! Mise en forme : libellés, valeurs, tableau, ligne d'état, durée sous la courbe.

use multitool_core::i18n::{tr, LocalDecimal};
use multitool_core::{format_size, tf};

use super::model::{Kind, Model, Part, Series};
use super::probe::{DiskReading, Reading};

/// Barres de l'historique résumé dans le tableau.
pub const SPARK: usize = 30;

/// Disque affiché comme `vda (/)` (Linux) ou `Windows (C:\)` ; seul le point de montage s'il n'y a rien d'autre à dire.
pub fn disk_title(disk: &DiskReading) -> String {
    let mount = disk.mounts.first().cloned().unwrap_or_default();
    let name = disk.name.trim_start_matches("/dev/");
    if name.is_empty() || name == mount {
        mount
    } else {
        format!("{name} ({mount})")
    }
}

/// Nom d'un disque d'après le dernier relevé ; à défaut son identifiant.
pub fn disk_name(last: Option<&Reading>, key: &str) -> String {
    last.and_then(|r| r.disks.iter().find(|d| d.id == key)).map(disk_title).unwrap_or_else(|| key.to_string())
}

/// Libellé de la courbe dans la langue courante.
pub fn label(model: &Model, series: &Series) -> String {
    let name = || if matches!(series.part, Part::DiskRead | Part::DiskWrite) { disk_name(model.last.as_ref(), &series.key) } else { series.key.clone() };
    match series.part {
        Part::Cpu => tr("Processeur", "Processor").into(),
        Part::Memory => tr("Mémoire", "Memory").into(),
        Part::Swap => tr("Mémoire d'échange", "Swap").into(),
        Part::DiskRead => tf!("Disque {} · lecture", "Disk {} · read", name()),
        Part::DiskWrite => tf!("Disque {} · écriture", "Disk {} · write", name()),
        Part::NetDown => tf!("Réseau {} · réception", "Network {} · download", name()),
        Part::NetUp => tf!("Réseau {} · émission", "Network {} · upload", name()),
    }
}

/// `3,2 %` sous 10, `37 %` au-delà.
pub fn percent_text(v: f64) -> String {
    if v >= 9.95 {
        format!("{v:.0} %")
    } else {
        format!("{v:.1} %").local_decimal()
    }
}

/// `1,5 Mo/s` : un débit en octets par seconde, dans l'unité qui convient.
pub fn rate_text(v: f64) -> String {
    format!("{}/s", format_size(v as u64)) // un nombre négatif ou NaN devient 0 : la conversion sature
}

/// Valeur d'une courbe selon sa nature ; « — » s'il n'y en a pas.
pub fn value_text(kind: Kind, value: Option<f64>) -> String {
    match (kind, value) {
        (_, None) => "—".into(),
        (Kind::Percent, Some(v)) => percent_text(v),
        (Kind::Rate, Some(v)) => rate_text(v),
    }
}

/// Dernières mesures en barres (▁ à █) ; `·` pour une mesure impossible. Pourcentages sur 0–100, débits sur leur propre maximum.
pub fn sparkline(series: &Series) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let recent: Vec<Option<f64>> = series.points.iter().skip(series.points.len().saturating_sub(SPARK)).copied().collect();
    let top = match series.kind() {
        Kind::Percent => 100.0,
        Kind::Rate => recent.iter().flatten().copied().fold(0.0, f64::max),
    };
    recent
        .iter()
        .map(|p| match p {
            None => '·',
            // Sans aucune activité (maximum 0), 0 / 0 donne NaN, que la conversion ramène à 0 : barre basse.
            Some(v) => BARS[(((v / top) * 7.0).round() as usize).min(7)],
        })
        .collect()
}

/// Titres des colonnes du tableau (le premier, le numéro, identifie la ligne pour l'interface).
pub fn columns() -> Vec<String> {
    [tr("N°", "No."), tr("Mesure", "Measure"), tr("Maintenant", "Now"), tr("Moyenne", "Average"), tr("Pic", "Peak"), tr("Dernières mesures", "Latest measurements")]
        .iter()
        .map(|c| c.to_string())
        .collect()
}

/// Une ligne par courbe.
pub fn rows(model: &Model) -> Vec<Vec<String>> {
    model
        .series
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let kind = s.kind();
            let now = value_text(kind, s.last());
            let now = if model.alarm.is_active(s) { format!("⚠ {now}") } else { now };
            vec![(i + 1).to_string(), label(model, s), now, value_text(kind, s.mean()), value_text(kind, s.peak()), sparkline(s)]
        })
        .collect()
}

/// Secondes sous une forme courte : `0,5`, `1`, `2,5`.
pub fn seconds_text(v: f64) -> String {
    if (v - v.round()).abs() < 0.05 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}").local_decimal()
    }
}

/// « il y a 45 s », « il y a 10 min » : l'âge de la plus ancienne mesure d'une courbe de `points` mesures.
pub fn ago(points: usize, interval: f64) -> String {
    let secs = points as f64 * interval;
    if secs < 90.0 {
        tf!("il y a {} s", "{} s ago", secs.round() as u64)
    } else {
        let minutes = (secs / 60.0).round() as u64;
        match (minutes / 60, minutes % 60) {
            (0 | 1, _) => tf!("il y a {minutes} min", "{minutes} min ago"),
            (hours, 0) => tf!("il y a {hours} h", "{hours} h ago"),
            (hours, rest) => tf!("il y a {hours} h {rest:02}", "{hours} h {rest:02} min ago"),
        }
    }
}

/// Ligne d'état sous la barre d'outils.
pub fn status(model: &Model, running: bool) -> String {
    if model.samples == 0 {
        return if running { tr("Première mesure en cours…", "First measurement in progress…").into() } else { tr("Arrêté, aucune mesure en mémoire.", "Stopped, no measurement in memory.").into() };
    }
    let now = |part: Part| model.series.iter().find(|s| s.part == part).map(|s| value_text(s.kind(), s.last())).unwrap_or_else(|| "—".into());
    let mut text = tf!(
        "{} mesure(s), une toutes les {} s · processeur {} · mémoire {}",
        "{} measurement(s), one every {} s · processor {} · memory {}",
        model.samples,
        seconds_text(model.interval),
        now(Part::Cpu),
        now(Part::Memory)
    );
    let active = model.alarm.active();
    if active > 0 {
        text.push_str(&tf!(" · ⚠ {active} alerte(s) en cours", " · ⚠ {active} alert(s) ongoing"));
    }
    if !running {
        text.push_str(tr(" · arrêté", " · stopped"));
    }
    text
}
