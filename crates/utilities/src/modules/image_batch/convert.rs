//! Traitement d'une image : lecture, redressement, réduction, écriture, puis relecture pour vérifier le résultat.

use std::path::{Path, PathBuf};

use image::DynamicImage;
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::PictureComparison;

use super::codec::{self, Kind, Out};
use super::plan::{target_size, Settings};
use crate::util::part_path;

/// Image prête à être écrite.
pub struct Transformed {
    pub bytes: Vec<u8>,
    /// Image telle qu'elle a été encodée (sert à la vérification).
    pub image: DynamicImage,
    pub before: (u32, u32),
    pub after: (u32, u32),
    pub kind_in: Kind,
    pub out: Out,
    pub resized: bool,
    pub notes: Vec<String>,
}

impl Transformed {
    /// Vrai si l'encodage ne perd rien (PNG et WebP sont écrits sans perte).
    pub fn lossless(&self) -> bool {
        self.out != Out::Jpeg
    }
}

/// Profil de couleur utilisable avec cette image : un profil RVB pour une image en couleurs, un profil de gris pour du gris.
pub(super) fn usable_icc(profile: Option<Vec<u8>>, gray: bool) -> Option<Vec<u8>> {
    let profile = profile?;
    let space = profile.get(16..20)?;
    (space == if gray { b"GRAY" } else { b"RGB " }.as_slice()).then_some(profile)
}

pub(super) fn is_gray(image: &DynamicImage) -> bool {
    matches!(image.color(), image::ColorType::L8 | image::ColorType::L16 | image::ColorType::La8 | image::ColorType::La16)
}

pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > codec::MAX_FILE {
        return Err(tf!("fichier trop volumineux ({} Mo)", "file too big ({} MB)", size / (1024 * 1024)));
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

/// Décode, redresse, réduit puis encode, sans rien écrire.
pub fn transform(data: &[u8], settings: &Settings) -> Result<Transformed, String> {
    let decoded = codec::decode(data)?;
    let kind_in = decoded.header.kind;
    let out = settings.out_for(kind_in);
    let before = (decoded.image.width(), decoded.image.height());
    let after = target_size(before, settings.resize);
    let resized = after != before;
    let gray = is_gray(&decoded.image);
    let mut notes = Vec::new();
    let had_profile = decoded.icc.is_some();
    let icc = usable_icc(decoded.icc, gray);
    if had_profile && icc.is_none() {
        notes.push(tr("profil de couleur non conservé (incompatible)", "colour profile not kept (incompatible)").to_string());
    }
    let transparent = codec::has_transparency(&decoded.image);
    if transparent && out == Out::Jpeg {
        notes.push(tr("transparence remplacée par du blanc", "transparency replaced by white").to_string());
    }
    if decoded.header.orientation != 1 {
        notes.push(tr("photo redressée", "photo straightened").to_string());
    }
    let image = if resized { codec::resize(decoded.image, after.0, after.1) } else { decoded.image };
    let bytes = codec::encode(&image, out, settings.quality, icc.as_deref())?;
    Ok(Transformed { bytes, image, before, after, kind_in, out, resized, notes })
}

/// Ce que donne le traitement d'une image.
pub enum Outcome {
    Written(Done),
    /// Le résultat n'est pas plus léger que l'original (même format, mêmes dimensions) : rien n'est écrit.
    AlreadyLight { in_size: u64, out_size: u64 },
}

pub struct Done {
    pub output: PathBuf,
    pub before: (u32, u32),
    pub after: (u32, u32),
    pub in_size: u64,
    pub out_size: u64,
    pub verified: String,
    pub notes: Vec<String>,
}

fn same_format(kind: Kind, out: Out) -> bool {
    kind == out.kind()
}

/// Traite `path` et écrit le résultat à `dest` (qui ne doit pas exister). La copie est relue : si elle ne correspond pas, elle est supprimée.
pub fn process(path: &Path, dest: &Path, settings: &Settings) -> Result<Outcome, String> {
    let data = read(path)?;
    let t = transform(&data, settings)?;
    let (in_size, out_size) = (data.len() as u64, t.bytes.len() as u64);
    if same_format(t.kind_in, t.out) && !t.resized && out_size >= in_size {
        return Ok(Outcome::AlreadyLight { in_size, out_size });
    }
    write_new(dest, &t.bytes)?;
    match verify(dest, &t, settings) {
        Ok(verified) => Ok(Outcome::Written(Done { output: dest.to_path_buf(), before: t.before, after: t.after, in_size, out_size, verified, notes: t.notes })),
        Err(e) => {
            let _ = std::fs::remove_file(dest);
            Err(tf!("copie supprimée, relecture non conforme : {e}", "copy deleted, re-reading did not match: {e}"))
        }
    }
}

/// Écrit dans un fichier provisoire puis le renomme ; ne remplace jamais un fichier existant.
fn write_new(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(tr("le fichier de destination existe déjà", "the destination file already exists").into());
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let part = part_path(dest);
    let result = std::fs::write(&part, bytes).and_then(|_| std::fs::rename(&part, dest));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&part);
        return Err(e.to_string());
    }
    Ok(())
}

/// Seuil d'écart (moyennes par blocs) toléré pour un JPEG : plus la qualité est basse, plus il est large. C'est un garde-fou contre une
/// copie brouillée (canaux inversés, image décalée…), pas une mesure de qualité.
pub(super) fn max_error(quality: u8) -> f64 {
    5.0 + (100.0 - quality as f64) * 0.1
}

/// Relit la copie : mêmes dimensions que prévu ; identique pixel pour pixel si l'encodage est sans perte, proche de l'image encodée sinon.
pub(super) fn verify(dest: &Path, t: &Transformed, settings: &Settings) -> Result<String, String> {
    let written = codec::decode(&std::fs::read(dest).map_err(|e| e.to_string())?)?;
    if written.header.kind != t.out.kind() {
        return Err(tr("le format écrit n'est pas celui demandé", "the written format is not the requested one").into());
    }
    let (w, h) = (written.image.width(), written.image.height());
    if (w, h) != t.after {
        return Err(tf!("dimensions {w} × {h} au lieu de {} × {}", "dimensions {w} × {h} instead of {} × {}", t.after.0, t.after.1));
    }
    if t.lossless() {
        if !same_pixels(&t.image, &written.image) {
            return Err(tr("les pixels relus diffèrent de ceux encodés", "the pixels read back differ from the encoded ones").into());
        }
        return Ok(tr("pixels identiques", "identical pixels").into());
    }
    let error = codec::block_error(&t.image, &written.image).ok_or_else(|| tr("dimensions différentes", "different dimensions").to_string())?;
    if error > max_error(settings.quality) {
        return Err(tf!("image relue trop différente de celle encodée (écart {error:.1}/255)", "re-read image too different from the encoded one (difference {error:.1}/255)"));
    }
    Ok(tr("image relue conforme", "re-read image matches").to_string())
}

/// Mêmes pixels en 8 bits par canal ; la couleur d'un pixel totalement transparent est sans importance.
pub fn same_pixels(a: &DynamicImage, b: &DynamicImage) -> bool {
    if a.width() != b.width() || a.height() != b.height() {
        return false;
    }
    a.to_rgba8().pixels().zip(b.to_rgba8().pixels()).all(|(p, q)| p.0[3] == q.0[3] && (p.0[3] == 0 || p.0 == q.0))
}

/// Traite `path` en mémoire, sans rien écrire : taille obtenue (sert à l'estimation) et aperçu avant / après. Un aperçu
/// impossible n'empêche pas la mesure.
pub fn trial(path: &Path, name: String, settings: &Settings) -> Result<(u64, Option<PictureComparison>), String> {
    let data = read(path)?;
    let result = transform(&data, settings)?;
    Ok((result.bytes.len() as u64, super::preview::compare(name, &data, &result).ok()))
}
