//! Détail d'une ligne (explication, courbe, chiffres) et export CSV.

use multitool_core::tf;
use multitool_core::i18n::tr;
use multitool_core::{format_size, LiveChart, LiveDetail, LiveSection};

use super::model::{percent, Kind, Model, Part, Series};
use super::probe::Reading;
use super::view::{ago, disk_title, label, percent_text, seconds_text, value_text};

/// Cœurs listés au plus dans le détail du processeur.
const MAX_CORES: usize = 128;

fn section(title: &str, rows: Vec<(String, String)>) -> LiveSection {
    LiveSection { title: title.to_string(), rows }
}

fn pair(name: &str, value: String) -> (String, String) {
    (name.to_string(), value)
}

/// Unité d'un débit d'après la plus grande valeur affichée : (diviseur, texte).
fn rate_unit(top: f64) -> (f64, &'static str) {
    let (kib, mib, gib) = (1024.0, 1024.0 * 1024.0, 1024.0 * 1024.0 * 1024.0);
    if top < kib {
        (1.0, tr("o/s", "B/s"))
    } else if top < mib {
        (kib, tr("Ko/s", "KB/s"))
    } else if top < gib {
        (mib, tr("Mo/s", "MB/s"))
    } else {
        (gib, tr("Go/s", "GB/s"))
    }
}

/// Tranches dessinées au plus : au-delà, une courbe de plusieurs heures serait illisible et lourde à transmettre.
const SLICES: usize = 300;

/// La courbe à dessiner. Trop longue, elle est découpée en tranches dont on garde le minimum et le maximum, dans l'ordre où ils
/// sont arrivés : aucun pic ne disparaît. Les tranches sont calées sur le numéro des mesures (`first` : celui de la première),
/// pour que le dessin glisse sans trembler. Renvoie aussi le nombre de mesures par tranche (1 : courbe complète).
pub fn condense(points: &[Option<f64>], first: u64) -> (Vec<Option<f64>>, usize) {
    if points.len() <= SLICES * 2 {
        return (points.to_vec(), 1);
    }
    let size = points.len().div_ceil(SLICES);
    let mut out = Vec::with_capacity(SLICES * 2 + 2);
    // La première tranche est plus courte quand la première mesure ne tombe pas sur un multiple de `size`.
    let mut rest = points;
    let mut take = size - (first % size as u64) as usize;
    while !rest.is_empty() {
        let (slice, tail) = rest.split_at(take.min(rest.len()));
        (rest, take) = (tail, size);
        let known = || slice.iter().enumerate().filter_map(|(i, p)| p.map(|v| (i, v)));
        let low = known().min_by(|a, b| a.1.total_cmp(&b.1));
        let high = known().max_by(|a, b| a.1.total_cmp(&b.1));
        match (low, high) {
            (Some(low), Some(high)) if low.0 <= high.0 => out.extend([Some(low.1), Some(high.1)]),
            (Some(low), Some(high)) => out.extend([Some(high.1), Some(low.1)]),
            _ => out.extend([None, None]),
        }
    }
    (out, size)
}

/// La courbe de la grandeur : pourcentages sur un axe fixe de 0 à 100, débits dans l'unité qui convient.
pub fn chart(model: &Model, series: &Series) -> LiveChart {
    let kind = series.kind();
    let name = label(model, series);
    let top = series.points.iter().flatten().copied().fold(0.0, f64::max);
    let limit = model.alarm.limits.of(series.part);
    let (divisor, unit, ceiling) = match kind {
        Kind::Percent => (1.0, "%", Some(100.0)),
        Kind::Rate => {
            let (divisor, unit) = rate_unit(top.max(limit.unwrap_or(0.0)));
            (divisor, unit, None)
        }
    };
    let known: Vec<f64> = series.points.iter().flatten().copied().collect();
    let count = series.points.len();
    let summary = if known.is_empty() {
        tf!("Courbe : {name}, aucune mesure valable sur les {count} dernières.", "Chart: {name}, no valid measurement in the last {count}.")
    } else {
        let low = known.iter().copied().fold(f64::MAX, f64::min);
        tf!(
            "Courbe : {name} sur les {count} dernières mesures, de {} à {}, dernière valeur {}.",
            "Chart: {name} over the last {count} measurements, from {} to {}, latest {}.",
            value_text(kind, Some(low)),
            value_text(kind, Some(top)),
            value_text(kind, series.last())
        )
    };
    let scaled: Vec<Option<f64>> = series.points.iter().map(|p| p.map(|v| v / divisor)).collect();
    let (points, size) = condense(&scaled, model.samples.saturating_sub(count as u64));
    let mut title = tf!("{name} : les {count} dernières mesures", "{name}: the last {count} measurements");
    if size > 1 {
        title.push_str(&tf!(" (minimum et maximum par tranche de {size})", " (minimum and maximum per slice of {size})"));
    }
    LiveChart {
        title,
        unit: unit.into(),
        points,
        threshold: limit.map(|v| v / divisor),
        ceiling,
        since: Some(ago(count, model.interval)),
        summary,
    }
}

/// Les chiffres de la courbe depuis le début de la session.
fn statistics(series: &Series) -> LiveSection {
    let kind = series.kind();
    section(
        tr("Mesures de la session", "Session measurements"),
        vec![
            pair(tr("Maintenant", "Now"), value_text(kind, series.last())),
            pair(tr("Moyenne", "Average"), value_text(kind, series.mean())),
            pair(tr("Minimum", "Minimum"), value_text(kind, series.lowest())),
            pair(tr("Pic", "Peak"), value_text(kind, series.peak())),
            pair(tr("Mesures valables", "Valid measurements"), series.known().to_string()),
        ],
    )
}

/// Le seuil de la courbe et où elle en est ; rien si aucun seuil n'a été choisi pour elle.
fn alert_section(model: &Model, series: &Series) -> Option<LiveSection> {
    let limit = model.alarm.limits.of(series.part)?;
    let state = if model.alarm.is_active(series) { tr("en cours", "ongoing") } else { tr("aucune en cours", "none ongoing") };
    let hold = seconds_text(model.alarm.limits.hold);
    Some(section(tr("Alerte", "Alert"), vec![pair(tr("Seuil", "Threshold"), tf!("{} pendant {hold} s", "{} for {hold} s", value_text(series.kind(), Some(limit)))), pair(tr("Alerte", "Alert"), state.into())]))
}

fn used_of(used: u64, total: u64) -> String {
    let pct = percent(used, total).map(percent_text).unwrap_or_else(|| "—".into());
    tf!("{} sur {} ({pct})", "{} of {} ({pct})", format_size(used), format_size(total))
}

fn cpu_sections(last: &Reading) -> Vec<LiveSection> {
    let model = if last.cpu_name.is_empty() { "—".to_string() } else { last.cpu_name.clone() };
    let mut cores: Vec<(String, String)> = last.cores.iter().take(MAX_CORES).enumerate().map(|(i, c)| (tf!("Cœur {}", "Core {}", i + 1), percent_text(*c))).collect();
    if last.cores.len() > MAX_CORES {
        cores.push(pair("…", tf!("{} autres cœurs", "{} more cores", last.cores.len() - MAX_CORES)));
    }
    vec![
        section(tr("Processeur", "Processor"), vec![pair(tr("Modèle", "Model"), model), pair(tr("Cœurs logiques", "Logical cores"), last.cores.len().to_string())]),
        section(tr("Utilisation par cœur, à l'instant", "Use per core, right now"), cores),
    ]
}

fn memory_sections(last: &Reading) -> Vec<LiveSection> {
    let mut rows = vec![pair(tr("Utilisée", "Used"), used_of(last.memory_used, last.memory_total)), pair(tr("Disponible", "Available"), format_size(last.memory_available))];
    rows.push(pair(tr("Échange", "Swap"), if last.swap_total > 0 { used_of(last.swap_used, last.swap_total) } else { tr("aucun", "none").into() }));
    vec![section(tr("Mémoire vive", "Memory"), rows)]
}

fn swap_sections(last: &Reading) -> Vec<LiveSection> {
    vec![section(tr("Mémoire d'échange", "Swap"), vec![pair(tr("Utilisée", "Used"), used_of(last.swap_used, last.swap_total))])]
}

fn disk_sections(model: &Model, series: &Series, last: &Reading) -> Vec<LiveSection> {
    let Some(disk) = last.disks.iter().find(|d| d.id == series.key) else { return Vec::new() };
    let used = disk.total.saturating_sub(disk.available);
    let dash = || "—".to_string();
    let mut sections = vec![section(
        tr("Disque", "Disk"),
        vec![
            pair(tr("Nom", "Name"), disk_title(disk)),
            pair(tr("Périphérique", "Device"), if disk.name.is_empty() { dash() } else { disk.name.clone() }),
            pair(tr("Monté sur", "Mounted on"), disk.mounts.join(", ")),
            pair(tr("Système de fichiers", "File system"), if disk.file_system.is_empty() { dash() } else { disk.file_system.clone() }),
            pair(tr("Occupé (capacité moins libre)", "Used (capacity minus free)"), used_of(used, disk.total)),
            pair(tr("Libre", "Free"), format_size(disk.available)),
        ],
    )];
    if let Some((read, written)) = model.disk_volume(&series.key) {
        sections.push(section(tr("Volume depuis le début de la session", "Volume since the session began"), vec![pair(tr("Lu", "Read"), format_size(read)), pair(tr("Écrit", "Written"), format_size(written))]));
    }
    sections
}

fn net_sections(model: &Model, series: &Series) -> Vec<LiveSection> {
    let mut sections = vec![section(tr("Carte réseau", "Network adapter"), vec![pair(tr("Nom", "Name"), series.key.clone())])];
    if let Some((received, sent)) = model.net_volume(&series.key) {
        sections.push(section(tr("Volume depuis le début de la session", "Volume since the session began"), vec![pair(tr("Reçu", "Received"), format_size(received)), pair(tr("Émis", "Sent"), format_size(sent))]));
    }
    sections
}

/// Phrase qui dit où en est la grandeur.
fn explain(model: &Model, series: &Series) -> String {
    let kind = series.kind();
    let name = label(model, series);
    let (now, avg, peak) = (value_text(kind, series.last()), value_text(kind, series.mean()), value_text(kind, series.peak()));
    if series.known() == 0 {
        return tf!("{name} : pas encore de mesure valable.", "{name}: no valid measurement yet.");
    }
    match series.part {
        Part::Cpu => tf!("Le processeur est utilisé à {now} (moyenne {avg}, pic {peak}).", "The processor is {now} busy (average {avg}, peak {peak})."),
        Part::Memory => tf!("La mémoire est occupée à {now} (moyenne {avg}, pic {peak}).", "Memory is {now} used (average {avg}, peak {peak})."),
        Part::Swap => tf!("La mémoire d'échange est occupée à {now} (moyenne {avg}, pic {peak}).", "Swap is {now} used (average {avg}, peak {peak})."),
        _ => tf!("{name} : {now} en ce moment (moyenne {avg}, pic {peak}).", "{name}: {now} right now (average {avg}, peak {peak})."),
    }
}

/// Détail de la ligne numérotée `id` (à partir de 1).
pub fn detail(model: &Model, id: u64) -> Option<LiveDetail> {
    let series = model.series.get((id as usize).checked_sub(1)?)?;
    let mut sections = vec![statistics(series)];
    sections.extend(alert_section(model, series));
    if let Some(last) = &model.last {
        sections.extend(match series.part {
            Part::Cpu => cpu_sections(last),
            Part::Memory => memory_sections(last),
            Part::Swap => swap_sections(last),
            Part::DiskRead | Part::DiskWrite => disk_sections(model, series, last),
            Part::NetDown | Part::NetUp => net_sections(model, series),
        });
    }
    Some(LiveDetail { title: label(model, series), explain: explain(model, series), sections, hex: String::new(), chart: Some(chart(model, series)) })
}

/// Un champ CSV : entre guillemets s'il contient une virgule, un guillemet ou un saut de ligne.
fn csv_field(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

/// Toutes les mesures gardées, une ligne par instant : pourcentages et octets par seconde, valeurs brutes.
pub fn csv(model: &Model) -> String {
    let unit = |s: &Series| if s.kind() == Kind::Percent { "%" } else { tr("o/s", "B/s") };
    let mut head = vec![csv_field(tr("Heure", "Time"))];
    head.extend(model.series.iter().map(|s| csv_field(&format!("{} ({})", label(model, s), unit(s)))));
    let mut text = head.join(",") + "\n";
    for (i, stamp) in model.stamps.iter().enumerate() {
        let mut cells = vec![csv_field(stamp)];
        for s in &model.series {
            // Les courbes sont alignées à droite : une courbe née plus tard commence plus bas.
            let value = (i + s.points.len()).checked_sub(model.stamps.len()).and_then(|k| s.points.get(k)).copied().flatten();
            cells.push(value.map(|v| if s.kind() == Kind::Percent { format!("{v:.2}") } else { format!("{v:.0}") }).unwrap_or_default());
        }
        text.push_str(&cells.join(","));
        text.push('\n');
    }
    text
}

/// Tableau de synthèse : une ligne par courbe (maintenant, moyenne, pic).
pub fn summary_rows(model: &Model) -> Vec<(String, String)> {
    model
        .series
        .iter()
        .map(|s| {
            let kind = s.kind();
            (label(model, s), tf!("maintenant {} · moyenne {} · pic {}", "now {} · average {} · peak {}", value_text(kind, s.last()), value_text(kind, s.mean()), value_text(kind, s.peak())))
        })
        .collect()
}
