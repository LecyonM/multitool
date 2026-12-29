//! Aperçu visuel « avant / après » : l'image entière en réduction, et une même zone de détail vue de près des deux côtés.
//! L'image « après » vient des octets réellement encodés, relus : ce qu'on voit est ce que contiendrait la copie.

use image::DynamicImage;
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, Picture, PictureComparison};

use super::codec::{self, Out};
use super::convert::{usable_icc, Transformed};
use crate::modules::encoding_toolbox::b64_encode;

/// Plus grand côté de l'image entière montrée à l'écran.
pub(super) const OVERVIEW: u32 = 480;
/// Zone de détail, en pixels de la copie.
pub(super) const DETAIL: (u32, u32) = (240, 160);

/// Partie d'une image : gauche, haut, largeur, hauteur.
pub(super) type Zone = (u32, u32, u32, u32);

/// Adresse « data: » d'une image. Les détails sont en PNG, sans perte : l'aperçu n'ajoute pas ses propres défauts.
fn data_url(image: &DynamicImage, exact: bool, icc: Option<&[u8]>) -> Result<String, String> {
    let (out, mime) = if exact || codec::has_transparency(image) { (Out::Png, "image/png") } else { (Out::Jpeg, "image/jpeg") };
    Ok(format!("data:{mime};base64,{}", b64_encode(&codec::encode(image, out, 90, icc)?, false)))
}

/// Réduit pour tenir dans un carré de `side` pixels, sans jamais agrandir.
fn within(image: DynamicImage, side: u32) -> DynamicImage {
    let (w, h) = (image.width(), image.height());
    let long = w.max(h);
    if long <= side {
        return image;
    }
    let fit = |v: u32| ((v as u64 * side as u64 + long as u64 / 2) / long as u64).max(1) as u32;
    codec::resize(image, fit(w), fit(h))
}

/// Zone la plus détaillée : c'est là qu'une perte de qualité se voit, pas dans un ciel uni.
pub(super) fn busiest(image: &DynamicImage, size: (u32, u32)) -> Zone {
    let (w, h) = (image.width(), image.height());
    let (zw, zh) = (size.0.min(w), size.1.min(h));
    let gray = image.to_luma8();
    let at = |x: u32, y: u32| gray.get_pixel(x, y).0[0] as i64;
    let energy = |x0: u32, y0: u32| -> i64 {
        let mut sum = 0;
        for y in (y0..(y0 + zh).saturating_sub(1)).step_by(3) {
            for x in (x0..(x0 + zw).saturating_sub(1)).step_by(3) {
                sum += (at(x, y) - at(x + 1, y)).abs() + (at(x, y) - at(x, y + 1)).abs();
            }
        }
        sum
    };
    // Au plus 9 × 9 zones essayées, réparties sur toute l'image ; à égalité, la première.
    let places = |free: u32| -> Vec<u32> { (0..=8u64).map(|i| (free as u64 * i / 8) as u32).collect() };
    let mut best = (0, 0, -1);
    for y in places(h - zh) {
        for x in places(w - zw) {
            let e = energy(x, y);
            if e > best.2 {
                best = (x, y, e);
            }
        }
    }
    (best.0, best.1, zw, zh)
}

/// Même zone, dans une image d'autres dimensions.
pub(super) fn scale_zone(zone: Zone, from: (u32, u32), to: (u32, u32)) -> Zone {
    let map = |v: u32, f: u32, t: u32| (v as u64 * t as u64 / f.max(1) as u64) as u32;
    let (x, y) = (map(zone.0, from.0, to.0).min(to.0 - 1), map(zone.1, from.1, to.1).min(to.1 - 1));
    (x, y, map(zone.2, from.0, to.0).clamp(1, to.0 - x), map(zone.3, from.1, to.1).clamp(1, to.1 - y))
}

fn cut(image: &DynamicImage, z: Zone) -> DynamicImage {
    within(image.crop_imm(z.0, z.1, z.2, z.3), 3 * DETAIL.0)
}

/// Construit l'aperçu à partir de l'original (redressé) et de la copie encodée en mémoire.
pub fn compare(name: String, original: &[u8], result: &Transformed) -> Result<PictureComparison, String> {
    let before = codec::decode(original)?;
    let after = codec::decode(&result.bytes)?;
    let size = |i: &DynamicImage| (i.width(), i.height());
    let zone = busiest(&after.image, DETAIL);
    let source_zone = scale_zone(zone, size(&after.image), size(&before.image));
    let picture = |image: &DynamicImage, exact: bool, icc: &Option<Vec<u8>>, label: String| -> Result<Picture, String> { Ok(Picture { src: data_url(image, exact, icc.as_deref())?, label }) };
    let legend = |what: &str, i: &DynamicImage, bytes: usize| tf!("{what} : {} × {}, {}", "{what}: {} × {}, {}", i.width(), i.height(), format_size(bytes as u64));
    // Le profil de couleur accompagne chaque image, sinon les teintes de l'aperçu seraient fausses.
    let before_icc = usable_icc(before.icc.clone(), super::convert::is_gray(&before.image));
    let (before_text, after_text) = (legend(tr("Avant", "Before"), &before.image, original.len()), legend(tr("Après", "After"), &after.image, result.bytes.len()));
    let (before_zone, after_zone) = (cut(&before.image, source_zone), cut(&after.image, zone));
    Ok(PictureComparison {
        detail_note: tf!("Même zone vue de près, là où l'image a le plus de détails ({} × {} pixels de la copie).", "Same area seen up close, where the image has the most detail ({} × {} pixels of the copy).", zone.2, zone.3),
        before_detail: picture(&before_zone, true, &before_icc, tr("Avant : détail", "Before: detail").into())?,
        after_detail: picture(&after_zone, true, &after.icc, tr("Après : détail", "After: detail").into())?,
        before: picture(&within(before.image, OVERVIEW), false, &before_icc, before_text)?,
        after: picture(&within(after.image, OVERVIEW), false, &after.icc, after_text)?,
        name,
    })
}
