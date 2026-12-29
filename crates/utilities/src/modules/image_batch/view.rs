//! Aperçu chiffré avant d'écrire, puis traitement des images cochées.

use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, Grid, Output, PictureComparison, ProgressUpdate, ResultAction, Selection, UtilityError};

use super::codec::{Header, Kind};
use super::convert::{self, Outcome};
use super::plan::{self, target_size, Examined, Settings};
use super::{bad, Context};

/// Nombre d'images sur lesquelles la taille est réellement mesurée (les autres sont estimées d'après celles-ci).
pub const SAMPLES: usize = 6;
/// Une image plus lourde que cela n'est pas choisie comme échantillon (la mesure serait trop longue).
const SAMPLE_MAX_BYTES: u64 = 40 * 1024 * 1024;

pub fn display_name(path: &Path, base: &Path) -> String {
    path.strip_prefix(base).unwrap_or(path).to_string_lossy().into_owned()
}

fn dims((w, h): (u32, u32)) -> String {
    format!("{w} × {h}")
}

/// Une image examinée, avec ce que le plan en dit.
struct Entry<'a> {
    examined: &'a Examined,
    /// `Some` si l'image sera traitée (dimensions d'arrivée comprises).
    target: Option<(u32, u32)>,
    /// Raison pour laquelle l'image est laissée de côté.
    skipped: Option<String>,
    /// Taille mesurée après traitement.
    measured: Option<u64>,
    estimated: Option<u64>,
}

impl Entry<'_> {
    fn header(&self) -> Option<&Header> {
        self.examined.header.as_ref().ok()
    }

    fn out_size(&self) -> Option<u64> {
        self.measured.or(self.estimated)
    }
}

fn entries<'a>(all: &'a [Examined], settings: &Settings) -> Vec<Entry<'a>> {
    all.iter()
        .map(|examined| {
            let (target, skipped) = match &examined.header {
                Err(e) => (None, Some(tf!("ignorée : {e}", "skipped: {e}"))),
                Ok(h) if h.animated => (None, Some(tr("ignorée : image animée", "skipped: animated image").to_string())),
                Ok(h) => (Some(target_size(h.upright(), settings.resize)), None),
            };
            Entry { examined, target, skipped, measured: None, estimated: None }
        })
        .collect()
}

/// Choisit au plus `SAMPLES` images, régulièrement réparties parmi celles qui seront traitées.
fn pick_samples(entries: &[Entry]) -> Vec<usize> {
    let candidates: Vec<usize> = (0..entries.len()).filter(|&i| entries[i].target.is_some() && entries[i].examined.size <= SAMPLE_MAX_BYTES).collect();
    if candidates.len() <= SAMPLES {
        return candidates;
    }
    (0..SAMPLES).map(|k| candidates[k * (candidates.len() - 1) / (SAMPLES - 1)]).collect()
}

/// Octets par pixel d'arrivée, d'après les images mesurées : par format d'origine si possible, sinon pour l'ensemble.
fn bytes_per_pixel(entries: &[Entry]) -> impl Fn(Kind) -> Option<f64> {
    let mut per_kind: Vec<(Kind, u64, u64)> = Vec::new();
    for e in entries {
        let (Some(h), Some(out), Some(t)) = (e.header(), e.measured, e.target) else { continue };
        let pixels = t.0 as u64 * t.1 as u64;
        match per_kind.iter_mut().find(|(k, _, _)| *k == h.kind) {
            Some(slot) => {
                slot.1 += out;
                slot.2 += pixels;
            }
            None => per_kind.push((h.kind, out, pixels)),
        }
    }
    let (all_bytes, all_pixels) = per_kind.iter().fold((0u64, 0u64), |(b, p), (_, bytes, pixels)| (b + bytes, p + pixels));
    move |kind| {
        let (bytes, pixels) = per_kind.iter().find(|(k, _, _)| *k == kind).map(|(_, b, p)| (*b, *p)).unwrap_or((all_bytes, all_pixels));
        (pixels > 0).then(|| bytes as f64 / pixels as f64)
    }
}

fn is_noop(settings: &Settings, header: &Header, target: (u32, u32)) -> bool {
    settings.out_for(header.kind).kind() == header.kind && target == header.upright()
}

/// Mesure les tailles sur quelques images et estime les autres.
fn measure(entries: &mut [Entry], settings: &Settings, base: &Path, progress: &dyn Fn(ProgressUpdate)) -> Vec<PictureComparison> {
    let mut pictures = Vec::new();
    let samples = pick_samples(entries);
    for (n, &i) in samples.iter().enumerate() {
        let name = entries[i].examined.path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        progress(ProgressUpdate::new(0.5 + 0.5 * n as f64 / samples.len().max(1) as f64, tf!("Mesure de la taille sur {name}", "Measuring the size on {name}")));
        match convert::trial(&entries[i].examined.path, display_name(&entries[i].examined.path, base), settings) {
            Ok((size, picture)) => {
                entries[i].measured = Some(size);
                pictures.extend(picture);
            }
            Err(e) => {
                entries[i].target = None;
                entries[i].skipped = Some(tf!("ignorée : {e}", "skipped: {e}"));
            }
        }
    }
    let per_pixel = bytes_per_pixel(entries);
    for e in entries.iter_mut() {
        if let (Some(h), Some(t), None) = (e.examined.header.as_ref().ok(), e.target, e.measured) {
            e.estimated = per_pixel(h.kind).map(|bpp| (bpp * t.0 as f64 * t.1 as f64).max(1.0) as u64);
        }
    }
    pictures
}

/// Une image dont le résultat ne serait pas plus léger (même format et mêmes dimensions) n'est pas écrite.
fn already_light(settings: &Settings, e: &Entry) -> bool {
    match (e.header(), e.target, e.out_size()) {
        (Some(h), Some(t), Some(out)) => is_noop(settings, h, t) && out >= e.examined.size,
        _ => false,
    }
}

/// Vrai si la copie serait plus lourde que l'original alors que l'image n'est pas « déjà aussi légère » (un autre format, ou une réduction).
fn heavier(settings: &Settings, e: &Entry) -> bool {
    e.target.is_some() && !already_light(settings, e) && e.out_size().is_some_and(|out| out > e.examined.size)
}

/// Cochée au départ : traitée, plus légère que l'original, et pas déjà aussi légère.
fn will_process(settings: &Settings, e: &Entry) -> bool {
    e.target.is_some() && !already_light(settings, e) && !heavier(settings, e)
}

fn remark(settings: &Settings, e: &Entry) -> String {
    if let Some(reason) = &e.skipped {
        return reason.clone();
    }
    let Some(h) = e.header() else { return String::new() };
    let mut notes: Vec<String> = Vec::new();
    if already_light(settings, e) {
        notes.push(if e.measured.is_some() { tr("déjà aussi légère : ne serait pas écrite", "already as light: would not be written").into() } else { tr("probablement déjà aussi légère", "probably already as light").to_string() });
    }
    if heavier(settings, e) {
        let more = e.out_size().unwrap_or_default().saturating_sub(e.examined.size);
        notes.push(if e.measured.is_some() { tf!("copie plus lourde que l'original (+{}) : décochée", "copy heavier than the original (+{}): unticked", format_size(more)) } else { tr("copie probablement plus lourde que l'original : décochée", "copy probably heavier than the original: unticked").to_string() });
    }
    if h.orientation != 1 {
        notes.push(tr("photo redressée", "photo straightened").into());
    }
    if h.alpha && settings.out_for(h.kind).kind() == Kind::Jpeg {
        notes.push(tr("transparence remplacée par du blanc", "transparency replaced by white").into());
    }
    notes.join(tr(" ; ", "; "))
}

fn estimate_cell(e: &Entry) -> String {
    match (e.measured, e.estimated) {
        (Some(m), _) => tf!("{} (mesurée)", "{} (measured)", format_size(m)),
        (None, Some(est)) => format!("≈ {}", format_size(est)),
        _ => "–".into(),
    }
}

fn dims_cell(e: &Entry) -> String {
    match (e.header(), e.target) {
        (Some(h), Some(t)) if t != h.upright() => format!("{} → {}", dims(h.upright()), dims(t)),
        (Some(h), _) => dims(h.upright()),
        _ => "–".into(),
    }
}

fn format_cell(settings: &Settings, e: &Entry) -> String {
    match e.header() {
        Some(h) if e.target.is_some() && settings.out_for(h.kind).kind() != h.kind => format!("{} → {}", h.kind.label(), settings.out_for(h.kind).kind().label()),
        Some(h) => h.kind.label().to_string(),
        None => "–".into(),
    }
}

fn convert_action(where_text: &str) -> ResultAction {
    ResultAction::new("convert", tr("Créer les copies traitées", "Create the processed copies"))
        .selecting(1, None)
        .confirm(&tf!("Créer {{n}} copie(s) {where_text} ? Les originaux ne sont pas modifiés, rien n'est remplacé.", "Create {{n}} cop(y/ies) {where_text}? The originals are not modified, nothing is replaced."))
}

fn where_text(context: &Context) -> String {
    if context.destination.is_empty() {
        tr("à côté des originaux", "next to the originals").to_string()
    } else {
        tf!("dans « {} »", "in “{}”", context.destination)
    }
}

pub fn preview(examined: Vec<Examined>, context: &Context, truncated: bool, progress: &dyn Fn(ProgressUpdate)) -> Output {
    let settings = &context.settings;
    let mut list = entries(&examined, settings);
    let base = Path::new(&context.base);
    let pictures = measure(&mut list, settings, base, progress);
    let skipped = list.iter().filter(|e| e.target.is_none()).count();
    let process: Vec<&Entry> = list.iter().filter(|e| will_process(settings, e)).collect();
    let current: u64 = process.iter().map(|e| e.examined.size).sum();
    let estimate: u64 = process.iter().map(|e| e.out_size().unwrap_or(e.examined.size)).sum();
    let measured = process.iter().filter(|e| e.measured.is_some()).count();
    let mut rows = vec![
        (tr("Réglages", "Settings").to_string(), settings.describe()),
        (tr("Dossier", "Folder").to_string(), context.base.clone()),
        (tr("Copies écrites", "Copies written").to_string(), where_text(context)),
        (tr("Images examinées", "Images examined").to_string(), list.len().to_string()),
        (tr("À traiter", "To process").to_string(), process.len().to_string()),
    ];
    if skipped > 0 {
        rows.push((tr("Ignorées (animées, illisibles…)", "Skipped (animated, unreadable…)").to_string(), skipped.to_string()));
    }
    if !process.is_empty() {
        let saved = current as i128 - estimate as i128;
        let exact = measured == process.len();
        let how = if exact { tr("mesurée sur toutes les images", "measured on all the images").to_string() } else { tf!("mesurée sur {measured} image(s), estimée pour les autres", "measured on {measured} image(s), estimated for the others") };
        rows.push((tr("Taille des images à traiter", "Size of the images to process").to_string(), format_size(current)));
        rows.push((tr("Taille après traitement", "Size after processing").to_string(), format!("{}{} ({how})", if exact { "" } else { "≈ " }, format_size(estimate))));
        rows.push((tr("Gain", "Saving").to_string(), format!("{} ({:.0} %)", format_size(saved.max(0) as u64), saved as f64 * 100.0 / current.max(1) as f64)));
    }
    let mut selection = Selection::new(tr("Images", "Images"), &[tr("Fichier", "File"), tr("Dimensions", "Dimensions"), tr("Format", "Format"), tr("Taille actuelle", "Current size"), tr("Après traitement", "After processing"), tr("Remarque", "Remark")]);
    selection.empty_message = tr("Aucune image.", "No image.").into();
    for e in &list {
        let cells = vec![display_name(&e.examined.path, base), dims_cell(e), format_cell(settings, e), format_size(e.examined.size), estimate_cell(e), remark(settings, e)];
        let tick = will_process(settings, e);
        selection.push(e.examined.path.to_string_lossy().into_owned(), cells, tick);
    }
    selection.context = serde_json::to_string(context).unwrap_or_default();
    selection.actions = vec![convert_action(&where_text(context))];
    let mut note = String::new();
    if truncated {
        note.push_str(&tf!("Seules les {} premières images sont examinées : choisissez un sous-dossier pour voir les autres.\n", "Only the first {} images are examined: pick a subfolder to see the others.\n", plan::MAX_FILES));
    }
    note.push_str(tr("Rien n'a été écrit : ce n'est qu'un aperçu. « mesurée » : la taille a été obtenue en traitant vraiment l'image ; « ≈ » : estimation d'après les images mesurées, à ne pas prendre au pied de la lettre. Les images ignorées, déjà aussi légères ou qui deviendraient plus lourdes sont décochées (vous pouvez les cocher). La recompression d'un JPEG perd un peu de qualité à chaque fois ; les copies ne gardent ni position GPS ni autres informations de prise de vue.", "Nothing was written: this is only a preview. “measured”: the size was obtained by really processing the image; “≈”: estimate from the measured images, not to be taken literally. Skipped images, ones already as light and ones that would get heavier are unticked (you can tick them). Recompressing a JPEG loses a little quality each time; the copies keep neither the GPS position nor other shooting information."));
    Output::table(rows).with_selection(selection).with_pictures(pictures).with_text(note)
}

// ---------------------------------------------------------------------------------------------------------------------------
// Traitement

fn gain(before: u64, after: u64) -> String {
    if before == 0 {
        return "–".into();
    }
    format!("{:.0} %", (before as f64 - after as f64) * 100.0 / before as f64)
}

pub fn convert(keys: &[String], context: &Context, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let destination = (!context.destination.is_empty()).then(|| Path::new(&context.destination));
    if destination.is_some_and(Path::is_file) {
        return Err(bad(tr("Le dossier de destination est un fichier.", "The destination folder is a file.")));
    }
    let settings = &context.settings;
    let base = Path::new(&context.base);
    let mut grid = Grid::new(&[tr("Image", "Image"), tr("Copie", "Copy"), tr("Dimensions", "Dimensions"), tr("Taille", "Size"), tr("Gain", "Saving"), tr("Vérification", "Check")]);
    let (mut done, mut light, mut failed) = (0usize, 0usize, 0usize);
    let (mut before_total, mut after_total) = (0u64, 0u64);
    for (i, key) in keys.iter().enumerate() {
        let path = Path::new(key);
        let name = display_name(path, base);
        progress(ProgressUpdate::new(i as f64 / keys.len() as f64, tf!("Traitement de {name}", "Processing {name}")));
        let kind = match plan::examine(path).header {
            Ok(h) => h.kind,
            Err(e) => {
                failed += 1;
                grid.push(vec![name, "–".into(), "–".into(), "–".into(), "–".into(), tf!("ÉCHEC : {e}", "FAILED: {e}")]);
                continue;
            }
        };
        let dest = plan::output_path(path, base, destination, settings.out_for(kind));
        match convert::process(path, &dest, settings) {
            Ok(Outcome::Written(d)) => {
                done += 1;
                before_total += d.in_size;
                after_total += d.out_size;
                let dims_text = if d.before == d.after { dims(d.after) } else { format!("{} → {}", dims(d.before), dims(d.after)) };
                let check = if d.notes.is_empty() { d.verified.clone() } else { tf!("{} ; {}", "{}; {}", d.verified, d.notes.join(tr(" ; ", "; "))) };
                grid.push(vec![name, d.output.to_string_lossy().into_owned(), dims_text, format!("{} → {}", format_size(d.in_size), format_size(d.out_size)), gain(d.in_size, d.out_size), check]);
            }
            Ok(Outcome::AlreadyLight { in_size, out_size }) => {
                light += 1;
                let reason = tf!("ignorée : le résultat ({}) ne serait pas plus léger que l'original ({})", "skipped: the result ({}) would not be lighter than the original ({})", format_size(out_size), format_size(in_size));
                grid.push(vec![name, "–".into(), "–".into(), format_size(in_size), "–".into(), reason]);
            }
            Err(e) => {
                failed += 1;
                grid.push(vec![name, "–".into(), "–".into(), "–".into(), "–".into(), tf!("ÉCHEC : {e}", "FAILED: {e}")]);
            }
        }
    }
    let saved = before_total.saturating_sub(after_total);
    let mut rows = vec![
        (tr("Copies créées", "Copies created").to_string(), done.to_string()),
        (tr("Ignorées (déjà aussi légères)", "Skipped (already as light)").to_string(), light.to_string()),
        (tr("Échecs", "Failures").to_string(), failed.to_string()),
    ];
    if done > 0 {
        rows.push((tr("Taille des originaux traités", "Size of the processed originals").to_string(), format_size(before_total)));
        rows.push((tr("Taille des copies", "Size of the copies").to_string(), format_size(after_total)));
        rows.push((tr("Gain", "Saving").to_string(), if after_total <= before_total { format!("{} ({})", format_size(saved), gain(before_total, after_total)) } else { tf!("aucun : les copies pèsent {} de plus", "none: the copies weigh {} more", format_size(after_total - before_total)) }));
    }
    rows.push((tr("Originaux", "Originals").to_string(), tr("intacts", "untouched").to_string()));
    let text = tr("Chaque copie a été relue : mêmes dimensions que prévu, et pixels identiques pour un PNG ou un WebP sans perte. Une copie qui n'aurait pas passé cette vérification a été supprimée et figure ici comme échec.", "Each copy was re-read: same dimensions as planned, and identical pixels for a lossless PNG or WebP. A copy that failed this check was deleted and is listed here as a failure.");
    Ok(Output::table(rows).with_grid(grid).with_text(text))
}
