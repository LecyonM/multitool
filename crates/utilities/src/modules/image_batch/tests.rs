//! Tests de « Images en lot » : dimensions cibles, redressement EXIF, formats, profil de couleur, aperçu chiffré, écriture et relecture.
//! Les images sont fabriquées ici : aucune photo réelle n'est nécessaire.

use std::io::Cursor;
use std::path::Path;

use image::{DynamicImage, GrayImage, ImageEncoder, Rgb, RgbImage, Rgba, RgbaImage};
use multitool_core::{with_lang, Input, Lang, Output, Utility};
use serde_json::json;

use super::codec::{self, Kind, Out};
use super::convert::{self, Outcome};
use super::plan::{target_size, Format, Resize, Settings};
use super::*;
use crate::modules::disk_tools::walk::testing::{put, scratch};

// ---------------------------------------------------------------------------------------------------------------------------
// Fabrication d'images

/// Image dégradée avec un peu de texture : se comprime comme une photo, sans être uniforme.
fn photo(width: u32, height: u32) -> RgbImage {
    RgbImage::from_fn(width, height, |x, y| Rgb([((x * 5 + y * 2) % 251) as u8, ((x * 3 + y * 7 + (x * y) / 9) % 241) as u8, ((x + y * 4 + (x ^ y)) % 239) as u8]))
}

fn jpeg_bytes(image: &RgbImage, quality: u8) -> Vec<u8> {
    let mut out = Vec::new();
    jpeg_encoder::Encoder::new(&mut out, quality).encode(image.as_raw(), image.width() as u16, image.height() as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    out
}

fn png_bytes(image: &DynamicImage) -> Vec<u8> {
    let mut out = Vec::new();
    let color = image.color();
    image::codecs::png::PngEncoder::new(&mut out).write_image(image.as_bytes(), image.width(), image.height(), color.into()).unwrap();
    out
}

/// Bloc TIFF/EXIF (gros-boutiste) qui ne contient que l'orientation.
fn exif_block(orientation: u16) -> Vec<u8> {
    let mut tiff = b"MM\0\x2a\0\0\0\x08".to_vec();
    tiff.extend_from_slice(&1u16.to_be_bytes());
    tiff.extend_from_slice(&0x0112u16.to_be_bytes());
    tiff.extend_from_slice(&3u16.to_be_bytes());
    tiff.extend_from_slice(&1u32.to_be_bytes());
    tiff.extend_from_slice(&orientation.to_be_bytes());
    tiff.extend_from_slice(&[0, 0]);
    tiff.extend_from_slice(&0u32.to_be_bytes());
    tiff
}

/// JPEG auquel on ajoute un segment EXIF (orientation) juste après SOI.
fn with_exif_orientation(jpeg: &[u8], orientation: u16) -> Vec<u8> {
    let mut body = b"Exif\0\0".to_vec();
    body.extend(exif_block(orientation));
    let mut out = jpeg[..2].to_vec();
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
    out.extend(body);
    out.extend_from_slice(&jpeg[2..]);
    out
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
    out
}

/// Insère un bloc juste après IHDR.
fn png_with_chunk(png: &[u8], kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let at = 8 + 12 + 13;
    let mut out = png[..at].to_vec();
    out.extend(png_chunk(kind, data));
    out.extend_from_slice(&png[at..]);
    out
}

fn fake_profile(space: &[u8; 4]) -> Vec<u8> {
    let mut profile = vec![0u8; 256];
    profile[0..4].copy_from_slice(&256u32.to_be_bytes());
    profile[16..20].copy_from_slice(space);
    profile[36..40].copy_from_slice(b"acsp");
    profile
}

fn settings(format: Format, quality: u8, resize: Resize) -> Settings {
    Settings { format, quality, resize }
}

fn input(fields: serde_json::Value) -> Input {
    let mut input = Input::new();
    for (k, v) in fields.as_object().unwrap() {
        input = input.with(k, v.clone());
    }
    input
}

fn run(fields: serde_json::Value) -> Result<Output, multitool_core::UtilityError> {
    ImageBatch.run(&input(fields))
}

fn selection_of(out: &Output) -> &multitool_core::Selection {
    out.selection.as_ref().expect("une sélection")
}

fn row<'a>(out: &'a Output, label: &str) -> &'a str {
    out.table.iter().find(|r| r.label == label).map(|r| r.value.as_str()).unwrap_or_else(|| panic!("pas de ligne « {label} » : {:?}", out.table))
}

fn do_convert(keys: &[String], context: &str) -> Result<Output, multitool_core::UtilityError> {
    ImageBatch.result_action("convert", keys, context, &Input::new(), &|_| {})
}

fn all_keys(out: &Output) -> Vec<String> {
    selection_of(out).rows.iter().map(|r| r.key.clone()).collect()
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut all = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(d).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                all.push(p.strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/"));
            }
        }
    }
    all.sort();
    all
}

// ---------------------------------------------------------------------------------------------------------------------------
// Dimensions cibles

#[test]
fn fit_never_enlarges_and_keeps_proportions() {
    let fit = |w, h| Resize::Fit { width: w, height: h };
    assert_eq!(target_size((4000, 3000), fit(1000, 0)), (1000, 750));
    assert_eq!(target_size((4000, 3000), fit(0, 600)), (800, 600));
    assert_eq!(target_size((4000, 3000), fit(1000, 600)), (800, 600), "le côté le plus contraignant décide");
    assert_eq!(target_size((4000, 3000), fit(5000, 5000)), (4000, 3000), "jamais agrandie");
    assert_eq!(target_size((4000, 3000), fit(4000, 3000)), (4000, 3000));
    assert_eq!(target_size((3000, 4000), fit(1000, 0)), (1000, 1333), "portrait : arrondi au plus proche");
}

#[test]
fn percent_rounds_and_never_reaches_zero() {
    assert_eq!(target_size((4000, 3000), Resize::Percent(50)), (2000, 1500));
    assert_eq!(target_size((4000, 3000), Resize::Percent(100)), (4000, 3000));
    assert_eq!(target_size((101, 51), Resize::Percent(50)), (51, 26));
    assert_eq!(target_size((10, 3), Resize::Percent(1)), (1, 1));
    assert_eq!(target_size((4000, 3000), Resize::None), (4000, 3000));
    assert_eq!(target_size((5000, 10), Resize::Fit { width: 100, height: 0 }), (100, 1), "une dimension ne tombe jamais à zéro");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Réglages

#[test]
fn settings_have_sensible_defaults_and_reject_nonsense() {
    let s = Settings::from_input(&input(json!({}))).unwrap();
    assert_eq!(s, settings(Format::Keep, 80, Resize::None));
    let s = Settings::from_input(&input(json!({"output_format":"webp","quality":"90","resize":"fit","width":1920,"height":""}))).unwrap();
    assert_eq!(s, settings(Format::To(Out::Webp), 90, Resize::Fit { width: 1920, height: 0 }));
    let s = Settings::from_input(&input(json!({"resize":"percent","percent":33}))).unwrap();
    assert_eq!(s.resize, Resize::Percent(33));
    for bad in [
        json!({"quality": 0}),
        json!({"quality": 101}),
        json!({"quality": 80.5}),
        json!({"output_format": "tiff"}),
        json!({"resize": "fit"}),
        json!({"resize": "fit", "width": 0, "height": 0}),
        json!({"resize": "fit", "width": -5}),
        json!({"resize": "fit", "width": 70000}),
        json!({"resize": "percent"}),
        json!({"resize": "percent", "percent": 0}),
        json!({"resize": "percent", "percent": 150}),
        json!({"resize": "zoom"}),
    ] {
        assert!(Settings::from_input(&input(bad.clone())).is_err(), "devrait être refusé : {bad}");
    }
}

#[test]
fn output_format_follows_the_choice() {
    let keep = settings(Format::Keep, 80, Resize::None);
    assert_eq!(keep.out_for(Kind::Jpeg), Out::Jpeg);
    assert_eq!(keep.out_for(Kind::Png), Out::Png);
    assert_eq!(keep.out_for(Kind::Webp), Out::Webp);
    assert_eq!(keep.out_for(Kind::Gif), Out::Png);
    assert_eq!(keep.out_for(Kind::Bmp), Out::Png);
    assert_eq!(settings(Format::To(Out::Jpeg), 80, Resize::None).out_for(Kind::Png), Out::Jpeg);
}

// ---------------------------------------------------------------------------------------------------------------------------
// En-têtes

#[test]
fn headers_of_every_format() {
    let image = photo(40, 30);
    let h = codec::header(&jpeg_bytes(&image, 90)).unwrap();
    assert_eq!((h.kind, h.width, h.height, h.orientation, h.animated), (Kind::Jpeg, 40, 30, 1, false));
    let h = codec::header(&png_bytes(&DynamicImage::ImageRgb8(image.clone()))).unwrap();
    assert_eq!((h.kind, h.width, h.height), (Kind::Png, 40, 30));
    let mut bmp = Vec::new();
    DynamicImage::ImageRgb8(image.clone()).write_to(&mut Cursor::new(&mut bmp), image::ImageFormat::Bmp).unwrap();
    let h = codec::header(&bmp).unwrap();
    assert_eq!((h.kind, h.width, h.height), (Kind::Bmp, 40, 30));
    let mut gif = Vec::new();
    DynamicImage::ImageRgb8(image.clone()).write_to(&mut Cursor::new(&mut gif), image::ImageFormat::Gif).unwrap();
    let h = codec::header(&gif).unwrap();
    assert_eq!((h.kind, h.width, h.height, h.animated), (Kind::Gif, 40, 30, false));
    let webp = codec::encode(&DynamicImage::ImageRgb8(image), Out::Webp, 80, None).unwrap();
    let h = codec::header(&webp).unwrap();
    assert_eq!((h.kind, h.width, h.height, h.animated), (Kind::Webp, 40, 30, false));
}

#[test]
fn exif_orientation_swaps_the_upright_dimensions() {
    let jpeg = with_exif_orientation(&jpeg_bytes(&photo(40, 30), 90), 6);
    let h = codec::header(&jpeg).unwrap();
    assert_eq!((h.width, h.height, h.orientation), (40, 30, 6));
    assert_eq!(h.upright(), (30, 40));
    for o in [1u16, 2, 3, 4] {
        let h = codec::header(&with_exif_orientation(&jpeg_bytes(&photo(40, 30), 90), o)).unwrap();
        assert_eq!(h.upright(), (40, 30), "orientation {o}");
    }
    for o in [5u16, 6, 7, 8] {
        let h = codec::header(&with_exif_orientation(&jpeg_bytes(&photo(40, 30), 90), o)).unwrap();
        assert_eq!(h.upright(), (30, 40), "orientation {o}");
    }
}

#[test]
fn animated_gif_and_apng_are_recognised() {
    let mut gif = Vec::new();
    {
        let mut encoder = image::codecs::gif::GifEncoder::new(&mut gif);
        for shade in [10u8, 200] {
            encoder.encode_frame(image::Frame::new(RgbaImage::from_pixel(8, 8, Rgba([shade, 0, 0, 255])))).unwrap();
        }
    }
    let h = codec::header(&gif).unwrap();
    assert!(h.animated);
    assert!(codec::decode(&gif).err().unwrap().contains("animée") || codec::decode(&gif).is_err());
    // PNG animé : un bloc acTL avant les données suffit à le signaler.
    let still = png_bytes(&DynamicImage::ImageRgb8(photo(8, 8)));
    let mut actl = 2u32.to_be_bytes().to_vec();
    actl.extend_from_slice(&0u32.to_be_bytes());
    assert!(codec::header(&png_with_chunk(&still, b"acTL", &actl)).unwrap().animated);
    assert!(!codec::header(&still).unwrap().animated);
}

#[test]
fn unreadable_and_oversized_images_are_refused_without_decoding() {
    assert!(codec::header(b"hello world, this is not an image").is_err());
    assert!(codec::header(&[0xFF, 0xD8, 0xFF]).is_err());
    let jpeg = jpeg_bytes(&photo(40, 30), 90);
    assert!(codec::header(&jpeg[..20]).is_err(), "JPEG tronqué avant ses dimensions");
    // PNG qui annonce 60 000 × 60 000 pixels : refusé d'après l'en-tête, sans allouer.
    let mut png = png_bytes(&DynamicImage::ImageRgb8(photo(8, 8)));
    png[16..20].copy_from_slice(&60000u32.to_be_bytes());
    png[20..24].copy_from_slice(&60000u32.to_be_bytes());
    let mut crc = crc32fast::Hasher::new();
    crc.update(&png[12..29]);
    png[29..33].copy_from_slice(&crc.finalize().to_be_bytes());
    let e = codec::header(&png).expect_err("refusée");
    assert!(e.contains("trop grande"), "{e}");
    let e = with_lang(Lang::En, || codec::header(&png).err().unwrap());
    assert!(e.contains("too big"), "{e}");
}

#[test]
fn a_jpeg_header_hidden_behind_a_big_segment_is_still_found() {
    let dir = scratch("ib_bigapp");
    let jpeg = jpeg_bytes(&photo(40, 30), 90);
    let mut out = jpeg[..2].to_vec();
    out.extend_from_slice(&[0xFF, 0xE2]);
    let filler = vec![7u8; 60000];
    for _ in 0..12 {
        out.extend_from_slice(&((filler.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(&filler);
        out.extend_from_slice(&[0xFF, 0xE2]);
    }
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&jpeg[2..]);
    assert!(out.len() > codec::JPEG_HEAD);
    put(&dir.join("gros.jpg"), &out);
    let h = codec::read_header(&dir.join("gros.jpg")).unwrap();
    assert_eq!((h.width, h.height), (40, 30));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Redressement

/// Image 6 × 4 dont chaque pixel a une couleur unique, composée de blocs 8 × 8 pour que le JPEG la restitue presque exactement.
fn marked(width: u32, height: u32) -> RgbImage {
    RgbImage::from_fn(width * 8, height * 8, |x, y| {
        let (bx, by) = (x / 8, y / 8);
        Rgb([(bx * 40 + 20) as u8, (by * 50 + 20) as u8, ((bx + by * width) * 9 + 10) as u8])
    })
}

/// Pixel attendu après application de l'orientation EXIF `o` (formules écrites à la main, indépendantes de la bibliothèque).
fn expected(src: &RgbImage, o: u16, x: u32, y: u32) -> Rgb<u8> {
    let (w, h) = (src.width(), src.height());
    let (sx, sy) = match o {
        1 => (x, y),
        2 => (w - 1 - x, y),
        3 => (w - 1 - x, h - 1 - y),
        4 => (x, h - 1 - y),
        5 => (y, x),
        6 => (y, h - 1 - x),
        7 => (w - 1 - y, h - 1 - x),
        8 => (w - 1 - y, x),
        _ => unreachable!(),
    };
    *src.get_pixel(sx, sy)
}

fn assert_oriented(decoded: &DynamicImage, src: &RgbImage, o: u16, tolerance: i32, what: &str) {
    let swapped = (5..=8).contains(&o);
    let (w, h) = if swapped { (src.height(), src.width()) } else { (src.width(), src.height()) };
    assert_eq!((decoded.width(), decoded.height()), (w, h), "{what} orientation {o} : dimensions");
    let rgb = decoded.to_rgb8();
    for y in (0..h).step_by(4) {
        for x in (0..w).step_by(4) {
            let (got, want) = (rgb.get_pixel(x, y), expected(src, o, x, y));
            for c in 0..3 {
                assert!((got.0[c] as i32 - want.0[c] as i32).abs() <= tolerance, "{what} orientation {o} en ({x},{y}) : {got:?} au lieu de {want:?}");
            }
        }
    }
}

#[test]
fn every_exif_orientation_is_applied_to_a_jpeg() {
    let src = marked(6, 4);
    for o in 1..=8u16 {
        let mut encoded = Vec::new();
        let mut encoder = jpeg_encoder::Encoder::new(&mut encoded, 100);
        encoder.set_sampling_factor(jpeg_encoder::SamplingFactor::R_4_4_4);
        encoder.encode(src.as_raw(), src.width() as u16, src.height() as u16, jpeg_encoder::ColorType::Rgb).unwrap();
        let data = with_exif_orientation(&encoded, o);
        let decoded = codec::decode(&data).unwrap();
        assert_oriented(&decoded.image, &src, o, 8, "JPEG");
    }
}

#[test]
fn every_exif_orientation_is_applied_to_a_png() {
    let src = marked(6, 4);
    for o in 1..=8u16 {
        let png = png_with_chunk(&png_bytes(&DynamicImage::ImageRgb8(src.clone())), b"eXIf", &exif_block(o));
        let decoded = codec::decode(&png).unwrap();
        assert_oriented(&decoded.image, &src, o, 0, "PNG");
    }
}

#[test]
fn the_copy_of_a_rotated_photo_is_upright_without_any_orientation_left() {
    let dir = scratch("ib_upright");
    let src = marked(6, 4);
    let mut encoded = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut encoded, 100);
    encoder.set_sampling_factor(jpeg_encoder::SamplingFactor::R_4_4_4);
    encoder.encode(src.as_raw(), src.width() as u16, src.height() as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    put(&dir.join("portrait.jpg"), &with_exif_orientation(&encoded, 6));
    // Écrite en PNG : la copie n'a plus aucune orientation et ses pixels sont ceux de la photo redressée.
    let dest = dir.join("copie.png");
    let Ok(Outcome::Written(done)) = convert::process(&dir.join("portrait.jpg"), &dest, &settings(Format::To(Out::Png), 100, Resize::None)) else { panic!("écriture attendue") };
    assert_eq!((done.before, done.after), ((32, 48), (32, 48)));
    let written = codec::decode(&std::fs::read(&dest).unwrap()).unwrap();
    assert_eq!(written.header.orientation, 1);
    assert_oriented(&written.image, &src, 6, 8, "copie PNG");
    // Écrite en JPEG réduit : elle est redressée avant d'être réduite (32 × 48 → 16 × 24, pas 24 × 16).
    let dest = dir.join("petite.jpg");
    let Ok(Outcome::Written(done)) = convert::process(&dir.join("portrait.jpg"), &dest, &settings(Format::To(Out::Jpeg), 95, Resize::Percent(50))) else { panic!("écriture attendue") };
    assert_eq!(done.after, (16, 24));
    let h = codec::header(&std::fs::read(&dest).unwrap()).unwrap();
    assert_eq!((h.width, h.height, h.orientation), (16, 24, 1));
}

#[test]
fn orientation_is_applied_before_the_size_limit() {
    let h = codec::Header { kind: Kind::Jpeg, width: 6000, height: 4000, orientation: 6, animated: false, alpha: false };
    assert_eq!(target_size(h.upright(), Resize::Fit { width: 1000, height: 0 }), (1000, 1500));
    assert_eq!(target_size(h.upright(), Resize::Fit { width: 0, height: 1000 }), (667, 1000));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Encodage

#[test]
fn a_gray_image_stays_gray_in_a_jpeg() {
    let gray = DynamicImage::ImageLuma8(GrayImage::from_fn(32, 24, |x, y| image::Luma([((x * 7 + y * 3) % 256) as u8])));
    let bytes = codec::encode(&gray, Out::Jpeg, 90, None).unwrap();
    let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(&bytes));
    decoder.decode().unwrap();
    assert_eq!(decoder.info().unwrap().pixel_format, jpeg_decoder::PixelFormat::L8);
}

#[test]
fn transparency_becomes_white_in_a_jpeg_and_stays_in_png_and_webp() {
    let mut rgba = RgbaImage::from_pixel(16, 16, Rgba([200, 30, 30, 255]));
    for x in 0..8 {
        for y in 0..16 {
            rgba.put_pixel(x, y, Rgba([0, 0, 0, 0]));
        }
    }
    rgba.put_pixel(12, 12, Rgba([0, 0, 255, 128]));
    let image = DynamicImage::ImageRgba8(rgba);
    assert!(codec::has_transparency(&image));
    let jpeg = codec::decode(&codec::encode(&image, Out::Jpeg, 100, None).unwrap()).unwrap().image.to_rgb8();
    let transparent = jpeg.get_pixel(2, 8);
    assert!(transparent.0.iter().all(|&c| c >= 250), "le transparent devient blanc : {transparent:?}");
    let opaque = jpeg.get_pixel(14, 2);
    assert!(opaque.0[0] > 180 && opaque.0[1] < 60, "{opaque:?}");
    for out in [Out::Png, Out::Webp] {
        let back = codec::decode(&codec::encode(&image, out, 80, None).unwrap()).unwrap().image;
        assert!(convert::same_pixels(&image, &back), "{out:?} garde la transparence à l'identique");
        assert_eq!(back.to_rgba8().get_pixel(12, 12).0[3], 128);
    }
}

#[test]
fn an_opaque_rgba_image_is_stored_without_an_alpha_channel() {
    let image = DynamicImage::ImageRgba8(RgbaImage::from_pixel(16, 16, Rgba([1, 2, 3, 255])));
    assert!(!codec::has_transparency(&image));
    let png = codec::encode(&image, Out::Png, 80, None).unwrap();
    assert!(!codec::decode(&png).unwrap().image.color().has_alpha());
}

#[test]
fn a_sixteen_bit_png_stays_sixteen_bit() {
    let mut image16 = image::ImageBuffer::<Rgb<u16>, Vec<u16>>::new(16, 16);
    for (x, y, p) in image16.enumerate_pixels_mut() {
        *p = Rgb([(x * 4000) as u16, (y * 4000 + 77) as u16, 1234]);
    }
    let image = DynamicImage::ImageRgb16(image16);
    let png = codec::encode(&image, Out::Png, 80, None).unwrap();
    let back = codec::decode(&png).unwrap().image;
    assert_eq!(back.color(), image::ColorType::Rgb16);
    assert_eq!(back.to_rgb16().as_raw(), image.to_rgb16().as_raw());
}

#[test]
fn a_sixteen_bit_gray_png_stays_gray_and_sixteen_bit() {
    let mut gray16 = image::ImageBuffer::<image::Luma<u16>, Vec<u16>>::new(16, 16);
    for (x, y, p) in gray16.enumerate_pixels_mut() {
        *p = image::Luma([(x * 4001 + y * 17) as u16]);
    }
    let image = DynamicImage::ImageLuma16(gray16);
    let back = codec::decode(&codec::encode(&image, Out::Png, 80, None).unwrap()).unwrap().image;
    assert_eq!(back.color(), image::ColorType::L16);
    assert_eq!(back.to_luma16().as_raw(), image.to_luma16().as_raw());
}

#[test]
fn the_colour_profile_survives_in_every_format() {
    let profile = fake_profile(b"RGB ");
    let image = DynamicImage::ImageRgb8(photo(24, 16));
    for out in [Out::Jpeg, Out::Png, Out::Webp] {
        let bytes = codec::encode(&image, out, 90, Some(&profile)).unwrap();
        let back = codec::decode(&bytes).unwrap();
        assert_eq!(back.icc.as_deref(), Some(profile.as_slice()), "{out:?}");
    }
    let without = codec::decode(&codec::encode(&image, Out::Jpeg, 90, None).unwrap()).unwrap();
    assert!(without.icc.is_none());
}

#[test]
fn a_profile_that_does_not_match_the_image_is_not_kept_and_the_copy_says_so() {
    let dir = scratch("ib_icc_mismatch");
    // Profil de gris sur une image en couleurs : mal assorti, on ne le recopie pas.
    let mut jpeg = Vec::new();
    let image = photo(24, 16);
    let mut encoder = jpeg_encoder::Encoder::new(&mut jpeg, 95);
    encoder.add_icc_profile(&fake_profile(b"GRAY")).unwrap();
    encoder.encode(image.as_raw(), 24, 16, jpeg_encoder::ColorType::Rgb).unwrap();
    put(&dir.join("a.jpg"), &jpeg);
    let t = convert::transform(&jpeg, &settings(Format::Keep, 80, Resize::None)).unwrap();
    assert!(t.notes.iter().any(|n| n.contains("profil")), "{:?}", t.notes);
    assert!(codec::decode(&t.bytes).unwrap().icc.is_none());
}

#[test]
fn cmyk_jpeg_is_refused_with_a_clear_reason() {
    let mut jpeg = Vec::new();
    jpeg_encoder::Encoder::new(&mut jpeg, 90).encode(&vec![100u8; 16 * 16 * 4], 16, 16, jpeg_encoder::ColorType::Cmyk).unwrap();
    let e = codec::decode(&jpeg).err().expect("refusé");
    assert!(e.contains("CMJN"), "{e}");
}

#[test]
fn lossy_jpeg_stays_close_to_the_image_and_quality_changes_the_size() {
    let image = DynamicImage::ImageRgb8(photo(160, 120));
    let small = codec::encode(&image, Out::Jpeg, 40, None).unwrap();
    let big = codec::encode(&image, Out::Jpeg, 95, None).unwrap();
    assert!(small.len() < big.len());
    let err_small = codec::mean_error(&image, &codec::decode(&small).unwrap().image).unwrap();
    let err_big = codec::mean_error(&image, &codec::decode(&big).unwrap().image).unwrap();
    assert!(err_big < err_small && err_small < 30.0, "{err_big} {err_small}");
}

#[test]
fn png_and_webp_are_lossless() {
    let image = DynamicImage::ImageRgb8(photo(64, 48));
    for out in [Out::Png, Out::Webp] {
        let back = codec::decode(&codec::encode(&image, out, 10, None).unwrap()).unwrap().image;
        assert!(convert::same_pixels(&image, &back), "{out:?}");
        assert_eq!(codec::mean_error(&image, &back), Some(0.0));
    }
}

#[test]
fn a_jpeg_too_big_for_the_format_is_refused_cleanly() {
    let wide = DynamicImage::ImageRgb8(RgbImage::new(70000, 2));
    assert!(codec::encode(&wide, Out::Jpeg, 80, None).is_err());
}

#[test]
fn resizing_keeps_a_flat_colour_and_the_requested_size() {
    let flat = DynamicImage::ImageRgb8(RgbImage::from_pixel(200, 100, Rgb([10, 120, 230])));
    let small = codec::resize(flat.clone(), 50, 25);
    assert_eq!((small.width(), small.height()), (50, 25));
    assert!(small.to_rgb8().pixels().all(|p| p.0 == [10, 120, 230]));
    let same = codec::resize(flat, 200, 100);
    assert_eq!((same.width(), same.height()), (200, 100));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Traitement d'une image

fn write_photo(dir: &Path, name: &str, w: u32, h: u32, quality: u8) -> PathBuf {
    let path = dir.join(name);
    put(&path, &jpeg_bytes(&photo(w, h), quality));
    path
}

use std::path::PathBuf;

#[test]
fn a_heavy_jpeg_is_recompressed_resized_and_verified() {
    let dir = scratch("ib_process");
    let original = write_photo(&dir, "a.jpg", 400, 300, 98);
    let before = std::fs::read(&original).unwrap();
    let dest = dir.join("out").join("a.jpg");
    let Ok(Outcome::Written(done)) = convert::process(&original, &dest, &settings(Format::Keep, 70, Resize::Fit { width: 200, height: 0 })) else { panic!("écriture attendue") };
    assert_eq!((done.before, done.after), ((400, 300), (200, 150)));
    assert!(done.out_size < done.in_size / 2, "{} → {}", done.in_size, done.out_size);
    assert_eq!(done.out_size, std::fs::metadata(&dest).unwrap().len());
    assert!(!done.verified.is_empty());
    assert_eq!(std::fs::read(&original).unwrap(), before, "l'original n'est pas modifié");
    let h = codec::header(&std::fs::read(&dest).unwrap()).unwrap();
    assert_eq!((h.kind, h.width, h.height), (Kind::Jpeg, 200, 150));
    assert_eq!(files_in(&dir.join("out")), vec!["a.jpg"], "pas de fichier provisoire oublié");
}

#[test]
fn a_result_that_is_not_lighter_is_not_written() {
    let dir = scratch("ib_light");
    // Un PNG déjà produit par l'outil : le retraiter ne peut pas le rendre plus léger.
    let once = codec::encode(&DynamicImage::ImageRgb8(photo(64, 48)), Out::Png, 80, None).unwrap();
    put(&dir.join("deja.png"), &once);
    let dest = dir.join("copie.png");
    match convert::process(&dir.join("deja.png"), &dest, &settings(Format::Keep, 80, Resize::None)) {
        Ok(Outcome::AlreadyLight { in_size, out_size }) => assert!(out_size >= in_size),
        _ => panic!("devait être ignorée"),
    }
    assert!(!dest.exists());
    assert_eq!(files_in(&dir), vec!["deja.png"]);
    // Avec une réduction, elle est écrite même si le format ne change pas.
    let Ok(Outcome::Written(_)) = convert::process(&dir.join("deja.png"), &dest, &settings(Format::Keep, 80, Resize::Percent(50))) else { panic!("écriture attendue") };
    // Et avec un autre format, aussi.
    let other = dir.join("copie.webp");
    let Ok(Outcome::Written(_)) = convert::process(&dir.join("deja.png"), &other, &settings(Format::To(Out::Webp), 80, Resize::None)) else { panic!("écriture attendue") };
}

#[test]
fn an_existing_destination_is_never_overwritten() {
    let dir = scratch("ib_nooverwrite");
    let original = write_photo(&dir, "a.jpg", 100, 80, 98);
    let dest = dir.join("b.jpg");
    put(&dest, b"precieux");
    let result = convert::process(&original, &dest, &settings(Format::Keep, 50, Resize::None));
    assert!(result.is_err());
    assert_eq!(std::fs::read(&dest).unwrap(), b"precieux");
    assert_eq!(files_in(&dir), vec!["a.jpg", "b.jpg"]);
}

#[test]
fn gif_and_bmp_become_png_when_the_format_is_kept() {
    let dir = scratch("ib_gifbmp");
    let image = DynamicImage::ImageRgb8(photo(30, 20));
    let mut gif = Vec::new();
    image.write_to(&mut Cursor::new(&mut gif), image::ImageFormat::Gif).unwrap();
    let mut bmp = Vec::new();
    image.write_to(&mut Cursor::new(&mut bmp), image::ImageFormat::Bmp).unwrap();
    put(&dir.join("a.gif"), &gif);
    put(&dir.join("b.bmp"), &bmp);
    for name in ["a.gif", "b.bmp"] {
        let dest = dir.join(format!("{name}.png"));
        let Ok(Outcome::Written(done)) = convert::process(&dir.join(name), &dest, &settings(Format::Keep, 80, Resize::None)) else { panic!("{name}") };
        assert_eq!(codec::header(&std::fs::read(&done.output).unwrap()).unwrap().kind, Kind::Png, "{name}");
    }
}

#[test]
fn unreadable_files_fail_cleanly_and_leave_nothing_behind() {
    let dir = scratch("ib_broken");
    put(&dir.join("faux.jpg"), b"ceci n'est pas une image du tout, simplement du texte");
    let jpeg = jpeg_bytes(&photo(64, 48), 90);
    put(&dir.join("coupe.jpg"), &jpeg[..jpeg.len() / 2]);
    for name in ["faux.jpg", "coupe.jpg"] {
        let dest = dir.join(format!("copie-{name}"));
        assert!(convert::process(&dir.join(name), &dest, &settings(Format::To(Out::Png), 80, Resize::None)).is_err(), "{name}");
        assert!(!dest.exists() && !crate::util::part_path(&dest).exists(), "{name}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Vérification après écriture

fn transformed(format: Format, quality: u8) -> (convert::Transformed, Settings) {
    let s = settings(format, quality, Resize::None);
    let png = png_bytes(&DynamicImage::ImageRgb8(marked(6, 4)));
    (convert::transform(&png, &s).unwrap(), s)
}

#[test]
fn verification_accepts_a_faithful_copy() {
    let dir = scratch("ib_verify_ok");
    for (format, quality) in [(Format::To(Out::Png), 80), (Format::To(Out::Webp), 80), (Format::To(Out::Jpeg), 80), (Format::To(Out::Jpeg), 10), (Format::To(Out::Jpeg), 100)] {
        let (t, s) = transformed(format, quality);
        let dest = dir.join("ok.bin");
        put(&dest, &t.bytes);
        assert!(convert::verify(&dest, &t, &s).is_ok(), "{format:?} q{quality}");
    }
}

#[test]
fn verification_rejects_a_copy_that_does_not_match() {
    let dir = scratch("ib_verify_bad");
    let dest = dir.join("bad.bin");
    // Mauvaises dimensions.
    let (t, s) = transformed(Format::To(Out::Png), 80);
    put(&dest, &codec::encode(&DynamicImage::ImageRgb8(photo(10, 10)), Out::Png, 80, None).unwrap());
    assert!(convert::verify(&dest, &t, &s).unwrap_err().contains("dimensions"));
    // Un pixel changé dans une copie sans perte.
    let mut altered = t.image.to_rgb8();
    altered.put_pixel(5, 5, Rgb([1, 2, 3]));
    put(&dest, &codec::encode(&DynamicImage::ImageRgb8(altered), Out::Png, 80, None).unwrap());
    assert!(convert::verify(&dest, &t, &s).unwrap_err().contains("pixels"));
    // Mauvais format écrit.
    put(&dest, &codec::encode(&t.image, Out::Webp, 80, None).unwrap());
    assert!(convert::verify(&dest, &t, &s).unwrap_err().contains("format"));
    // Fichier illisible.
    put(&dest, b"rien");
    assert!(convert::verify(&dest, &t, &s).is_err());
    // JPEG : canaux rouge et bleu inversés.
    let (t, s) = transformed(Format::To(Out::Jpeg), 90);
    let mut swapped = t.image.to_rgb8();
    for p in swapped.pixels_mut() {
        p.0.swap(0, 2);
    }
    put(&dest, &codec::encode(&DynamicImage::ImageRgb8(swapped), Out::Jpeg, 90, None).unwrap());
    assert!(convert::verify(&dest, &t, &s).is_err(), "canaux inversés");
    // JPEG : image décalée d'un bloc.
    let shifted = RgbImage::from_fn(t.image.width(), t.image.height(), |x, y| *t.image.to_rgb8().get_pixel((x + 8) % t.image.width(), y));
    put(&dest, &codec::encode(&DynamicImage::ImageRgb8(shifted), Out::Jpeg, 90, None).unwrap());
    assert!(convert::verify(&dest, &t, &s).is_err(), "image décalée");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Noms et dossiers

#[test]
fn output_names_never_collide_and_keep_the_folder_layout() {
    let dir = scratch("ib_names");
    let src = dir.join("photos");
    let dst = dir.join("sortie");
    put(&src.join("2024").join("a.png"), b"x");
    // Destination séparée : même nom (extension du format de sortie), sous-dossiers conservés.
    let first = plan::output_path(&src.join("2024").join("a.png"), &src, Some(&dst), Out::Webp);
    assert_eq!(first, dst.join("2024").join("a.webp"));
    put(&first, b"deja la");
    let second = plan::output_path(&src.join("2024").join("a.png"), &src, Some(&dst), Out::Webp);
    assert_eq!(second, dst.join("2024").join("a (2).webp"));
    // Même dossier que l'original : le nom se distingue.
    let beside = plan::output_path(&src.join("2024").join("a.png"), &src, None, Out::Jpeg);
    assert_eq!(beside, src.join("2024").join("a (traité).jpg"));
    let same = plan::output_path(&src.join("2024").join("a.png"), &src, Some(&src), Out::Png);
    assert_eq!(same, src.join("2024").join("a (traité).png"), "jamais le nom de l'original");
    // Fichier provisoire existant : le nom est considéré comme pris.
    put(&crate::util::part_path(&src.join("2024").join("a (traité).jpg")), b"x");
    assert_eq!(plan::output_path(&src.join("2024").join("a.png"), &src, None, Out::Jpeg), src.join("2024").join("a (traité) (2).jpg"));
    with_lang(Lang::En, || {
        assert_eq!(plan::output_path(&src.join("2024").join("a.png"), &src, None, Out::Png), src.join("2024").join("a (processed).png"));
        assert_eq!(plan::default_destination(&src), dir.join("photos (processed)"));
    });
    assert_eq!(plan::default_destination(&src), dir.join("photos (traité)"));
}

#[test]
fn candidates_follow_extensions_recursion_and_skip_the_destination() {
    let dir = scratch("ib_candidates");
    for name in ["a.jpg", "b.PNG", "c.webp", "d.gif", "e.bmp", "f.txt", "g.pdf", "sous/h.jpeg", "sous/profond/i.png", "traité/j.jpg"] {
        put(&dir.join(name), b"x");
    }
    let rel = |paths: Vec<PathBuf>| -> Vec<String> { paths.iter().map(|p| p.strip_prefix(&dir).unwrap().to_string_lossy().replace('\\', "/")).collect() };
    let (all, truncated) = plan::candidates(&dir, true, None);
    assert!(!truncated);
    assert_eq!(rel(all), vec!["a.jpg", "b.PNG", "c.webp", "d.gif", "e.bmp", "sous/h.jpeg", "sous/profond/i.png", "traité/j.jpg"]);
    let (flat, _) = plan::candidates(&dir, false, None);
    assert_eq!(rel(flat), vec!["a.jpg", "b.PNG", "c.webp", "d.gif", "e.bmp"]);
    let (without, _) = plan::candidates(&dir, true, Some(&dir.join("traité")));
    assert!(!rel(without).iter().any(|p| p.starts_with("traité")), "le dossier de destination est exclu");
}

// ---------------------------------------------------------------------------------------------------------------------------
// L'outil complet

fn make_folder(name: &str, count: u32) -> PathBuf {
    let dir = scratch(name);
    for i in 0..count {
        write_photo(&dir, &format!("photo{i:02}.jpg"), 320 + i * 8, 240 + i * 6, 97);
    }
    dir
}

fn hashes(dir: &Path) -> Vec<(String, Vec<u8>)> {
    files_in(dir).into_iter().map(|f| (f.clone(), std::fs::read(dir.join(&f)).unwrap())).collect()
}

#[test]
fn the_preview_measures_a_few_images_estimates_the_rest_and_writes_nothing() {
    let dir = make_folder("ib_preview", 10);
    let before = hashes(&dir);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "keep", "quality": 60, "resize": "fit", "width": 200})).unwrap();
    assert_eq!(hashes(&dir), before, "l'aperçu n'écrit rien");
    assert!(!plan::default_destination(&dir).exists(), "pas même le dossier de destination");
    let sel = selection_of(&out);
    assert_eq!(sel.rows.len(), 10);
    assert!(sel.rows.iter().all(|r| r.checked));
    let measured = sel.rows.iter().filter(|r| r.cells[4].contains("mesurée")).count();
    assert_eq!(measured, view::SAMPLES);
    let estimated = sel.rows.iter().filter(|r| r.cells[4].starts_with('≈')).count();
    assert_eq!(measured + estimated, 10);
    assert!(sel.rows[0].cells[1].contains("→"), "{:?}", sel.rows[0].cells);
    assert_eq!(row(&out, "Images examinées"), "10");
    assert_eq!(row(&out, "À traiter"), "10");
    assert!(row(&out, "Taille après traitement").contains('≈'));
    assert!(row(&out, "Gain").contains('%'));
    assert_eq!(sel.actions.len(), 1);
    assert_eq!(sel.actions[0].id, "convert");
}

#[test]
fn the_estimate_is_close_to_what_is_really_written() {
    let dir = make_folder("ib_estimate", 12);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "jpeg", "quality": 60, "resize": "percent", "percent": 50})).unwrap();
    let sel = selection_of(&out);
    let result = do_convert(&all_keys(&out), &sel.context).unwrap();
    assert_eq!(row(&result, "Copies créées"), "12");
    let dest = plan::default_destination(&dir);
    let real: u64 = files_in(&dest).iter().map(|f| std::fs::metadata(dest.join(f)).unwrap().len()).sum();
    // Somme des estimations affichées (mesurées ou estimées).
    let parse = |cell: &str| -> f64 {
        let text = cell.trim_start_matches('≈').trim().trim_end_matches("(mesurée)").trim().to_string();
        let (n, unit) = text.split_once(' ').unwrap();
        let n: f64 = n.replace(',', ".").parse().unwrap();
        n * match unit { "Ko" | "KB" | "KiB" => 1024.0, "Mo" | "MB" | "MiB" => 1048576.0, _ => 1.0 }
    };
    let estimated: f64 = sel.rows.iter().map(|r| parse(&r.cells[4])).sum();
    let ratio = estimated / real as f64;
    assert!((0.7..1.3).contains(&ratio), "estimation {estimated} pour {real} réellement écrits");
}

#[test]
fn converting_writes_verified_copies_next_to_the_folder_and_never_touches_the_originals() {
    let dir = make_folder("ib_convert", 4);
    let before = hashes(&dir);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "webp", "resize": "none"})).unwrap();
    let sel = selection_of(&out);
    let result = do_convert(&all_keys(&out), &sel.context).unwrap();
    assert_eq!(hashes(&dir), before, "les originaux sont intacts");
    let dest = plan::default_destination(&dir);
    assert_eq!(files_in(&dest), vec!["photo00.webp", "photo01.webp", "photo02.webp", "photo03.webp"]);
    assert_eq!(row(&result, "Échecs"), "0");
    assert_eq!(row(&result, "Originaux"), "intacts");
    let grid = result.grid.as_ref().unwrap();
    assert_eq!(grid.rows.len(), 4);
    assert!(grid.rows.iter().all(|r| r[5].contains("identiques")), "{:?}", grid.rows[0]);
    for (n, f) in files_in(&dest).iter().enumerate() {
        let written = codec::decode(&std::fs::read(dest.join(f)).unwrap()).unwrap();
        assert_eq!(written.header.kind, Kind::Webp);
        assert_eq!((written.image.width(), written.image.height()), (320 + n as u32 * 8, 240 + n as u32 * 6));
    }
}

#[test]
fn a_second_run_never_replaces_the_first_copies() {
    let dir = make_folder("ib_twice", 2);
    let fields = json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "png"});
    for _ in 0..2 {
        let out = run(fields.clone()).unwrap();
        do_convert(&all_keys(&out), &selection_of(&out).context).unwrap();
    }
    assert_eq!(files_in(&plan::default_destination(&dir)), vec!["photo00 (2).png", "photo00.png", "photo01 (2).png", "photo01.png"]);
}

#[test]
fn a_single_image_is_written_next_to_the_original_with_a_distinct_name() {
    let dir = make_folder("ib_single", 1);
    let file = dir.join("photo00.jpg");
    let out = run(json!({"file": file.to_string_lossy(), "output_format": "jpeg", "quality": 50})).unwrap();
    assert_eq!(selection_of(&out).rows.len(), 1);
    do_convert(&all_keys(&out), &selection_of(&out).context).unwrap();
    assert_eq!(files_in(&dir), vec!["photo00 (traité).jpg", "photo00.jpg"]);
}

#[test]
fn an_explicit_destination_keeps_the_subfolders() {
    let dir = scratch("ib_dest");
    write_photo(&dir.join("src"), "a.jpg", 100, 80, 98);
    write_photo(&dir.join("src").join("2024"), "b.jpg", 100, 80, 98);
    let dest = dir.join("out");
    let out = run(json!({"folder": dir.join("src").to_string_lossy(), "recursive": true, "destination": dest.to_string_lossy(), "output_format": "png"})).unwrap();
    do_convert(&all_keys(&out), &selection_of(&out).context).unwrap();
    assert_eq!(files_in(&dest), vec!["2024/b.png", "a.png"]);
}

#[test]
fn a_destination_inside_the_source_folder_is_not_scanned_again() {
    let dir = make_folder("ib_inside", 2);
    let inside = dir.join("copies");
    let fields = json!({"folder": dir.to_string_lossy(), "recursive": true, "destination": inside.to_string_lossy(), "output_format": "png"});
    let out = run(fields.clone()).unwrap();
    do_convert(&all_keys(&out), &selection_of(&out).context).unwrap();
    let again = run(fields).unwrap();
    assert_eq!(selection_of(&again).rows.len(), 2, "les copies déjà faites ne sont pas retraitées");
}

#[test]
fn skipped_images_are_explained_and_unticked() {
    let dir = scratch("ib_skipped");
    write_photo(&dir, "bonne.jpg", 120, 90, 97);
    put(&dir.join("faux.jpg"), b"pas une image");
    let mut gif = Vec::new();
    {
        let mut encoder = image::codecs::gif::GifEncoder::new(&mut gif);
        for shade in [10u8, 200] {
            encoder.encode_frame(image::Frame::new(RgbaImage::from_pixel(8, 8, Rgba([shade, 0, 0, 255])))).unwrap();
        }
    }
    put(&dir.join("anime.gif"), &gif);
    let mut cmyk = Vec::new();
    jpeg_encoder::Encoder::new(&mut cmyk, 90).encode(&vec![100u8; 16 * 16 * 4], 16, 16, jpeg_encoder::ColorType::Cmyk).unwrap();
    put(&dir.join("cmjn.jpg"), &cmyk);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "keep", "quality": 60})).unwrap();
    let sel = selection_of(&out);
    assert_eq!(sel.rows.len(), 4);
    let find = |name: &str| sel.rows.iter().find(|r| r.cells[0] == name).unwrap_or_else(|| panic!("{name}"));
    assert!(find("bonne.jpg").checked);
    for name in ["faux.jpg", "anime.gif", "cmjn.jpg"] {
        assert!(!find(name).checked, "{name}");
        assert!(find(name).cells[5].starts_with("ignorée"), "{name} : {:?}", find(name).cells);
    }
    assert!(find("anime.gif").cells[5].contains("animée"));
    assert!(find("cmjn.jpg").cells[5].contains("CMJN"), "{:?}", find("cmjn.jpg").cells);
    assert_eq!(row(&out, "À traiter"), "1");
    assert_eq!(row(&out, "Ignorées (animées, illisibles…)"), "3");
}

#[test]
fn an_image_that_cannot_get_lighter_is_unticked_in_the_preview() {
    let dir = scratch("ib_unticked");
    put(&dir.join("deja.png"), &codec::encode(&DynamicImage::ImageRgb8(photo(64, 48)), Out::Png, 80, None).unwrap());
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "keep"})).unwrap();
    let row0 = &selection_of(&out).rows[0];
    assert!(!row0.checked);
    assert!(row0.cells[5].contains("aussi légère"), "{:?}", row0.cells);
    assert_eq!(row(&out, "À traiter"), "0");
    // Forcée malgré tout, elle est ignorée à l'écriture, sans copie ni échec.
    let result = do_convert(&all_keys(&out), &selection_of(&out).context).unwrap();
    assert_eq!(row(&result, "Copies créées"), "0");
    assert_eq!(row(&result, "Ignorées (déjà aussi légères)"), "1");
    assert_eq!(row(&result, "Échecs"), "0");
    assert!(!plan::default_destination(&dir).exists());
}

#[test]
fn only_previewed_images_can_be_converted() {
    let dir = make_folder("ib_keys", 2);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true})).unwrap();
    let context = selection_of(&out).context.clone();
    let stranger = dir.join("autre.jpg");
    put(&stranger, &jpeg_bytes(&photo(30, 30), 90));
    let e = do_convert(&[stranger.to_string_lossy().into_owned()], &context).unwrap_err();
    assert!(e.to_string().contains("ne fait pas partie"), "{e}");
    assert!(do_convert(&[], &context).is_err());
    assert!(do_convert(&all_keys(&out), "pas du json").is_err());
    assert!(ImageBatch.result_action("effacer", &all_keys(&out), &context, &Input::new(), &|_| {}).is_err());
    assert!(!plan::default_destination(&dir).exists());
}

#[test]
fn a_file_that_became_unreadable_after_the_preview_is_a_failure_not_a_crash() {
    let dir = make_folder("ib_gone", 2);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "png"})).unwrap();
    let context = selection_of(&out).context.clone();
    std::fs::write(dir.join("photo00.jpg"), b"remplace par du texte").unwrap();
    std::fs::remove_file(dir.join("photo01.jpg")).unwrap();
    let result = do_convert(&all_keys(&out), &context).unwrap();
    assert_eq!(row(&result, "Échecs"), "2");
    assert_eq!(row(&result, "Copies créées"), "0");
    assert!(result.grid.as_ref().unwrap().rows.iter().all(|r| r[5].starts_with("ÉCHEC")));
}

#[test]
fn input_errors_are_explained() {
    let dir = make_folder("ib_inputs", 1);
    let file = dir.join("photo00.jpg");
    for (fields, expected) in [
        (json!({}), "Choisissez"),
        (json!({"file": file.to_string_lossy(), "folder": dir.to_string_lossy()}), "pas les deux"),
        (json!({"file": dir.join("nul.jpg").to_string_lossy()}), "n'est pas un fichier"),
        (json!({"folder": dir.join("nul").to_string_lossy()}), "n'est pas un dossier"),
        (json!({"file": file.to_string_lossy(), "destination": file.to_string_lossy()}), "destination"),
        (json!({"file": file.to_string_lossy(), "quality": 0}), "Qualité"),
    ] {
        let e = run(fields.clone()).err().unwrap_or_else(|| panic!("{fields}")).to_string();
        assert!(e.contains(expected), "{fields} → {e}");
    }
    let empty = scratch("ib_empty");
    put(&empty.join("notes.txt"), b"x");
    assert!(run(json!({"folder": empty.to_string_lossy()})).err().unwrap().to_string().contains("Aucune image"));
}

#[test]
fn the_tool_speaks_english_when_asked() {
    let dir = make_folder("ib_english", 2);
    with_lang(Lang::En, || {
        let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "webp", "resize": "fit", "width": 150})).unwrap();
        assert_eq!(row(&out, "Images examined"), "2");
        assert!(row(&out, "Settings").contains("WebP (lossless)"), "{}", row(&out, "Settings"));
        let sel = selection_of(&out);
        assert_eq!(sel.columns[0], "File");
        assert!(sel.rows[0].cells[4].contains("measured"), "{:?}", sel.rows[0].cells);
        let result = do_convert(&all_keys(&out), &sel.context).unwrap();
        assert_eq!(row(&result, "Copies created"), "2");
        assert_eq!(row(&result, "Originals"), "untouched");
        assert!(plan::default_destination(&dir).to_string_lossy().ends_with("(processed)"));
    });
}

#[test]
fn the_tool_is_registered_with_its_fields() {
    let info = ImageBatch.info();
    assert_eq!(info.id, "image_batch");
    assert_eq!(info.category, "Fichiers");
    let ids: Vec<String> = ImageBatch.fields().into_iter().map(|f| f.id).collect();
    assert_eq!(ids, vec!["file", "folder", "recursive", "destination", "output_format", "quality", "resize", "width", "height", "percent"]);
}

#[test]
fn the_preview_announces_the_dimensions_the_copy_really_has() {
    let dir = scratch("ib_announced");
    let src = marked(6, 4);
    let mut encoded = Vec::new();
    jpeg_encoder::Encoder::new(&mut encoded, 100).encode(src.as_raw(), src.width() as u16, src.height() as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    put(&dir.join("portrait.jpg"), &with_exif_orientation(&encoded, 6));
    put(&dir.join("paysage.jpg"), &encoded);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "png", "resize": "fit", "width": 16})).unwrap();
    let sel = selection_of(&out);
    let cell = |name: &str| sel.rows.iter().find(|r| r.cells[0] == name).unwrap().cells[1].clone();
    assert_eq!(cell("portrait.jpg"), "32 × 48 → 16 × 24");
    assert_eq!(cell("paysage.jpg"), "48 × 32 → 16 × 11");
    assert!(sel.rows.iter().find(|r| r.cells[0] == "portrait.jpg").unwrap().cells[5].contains("redressée"));
    let result = do_convert(&all_keys(&out), &sel.context).unwrap();
    let grid = result.grid.as_ref().unwrap();
    let written = |name: &str| grid.rows.iter().find(|r| r[0] == name).unwrap()[2].clone();
    assert_eq!(written("portrait.jpg"), "32 × 48 → 16 × 24");
    assert_eq!(written("paysage.jpg"), "48 × 32 → 16 × 11");
}

#[test]
fn the_colour_profile_goes_through_the_whole_pipeline() {
    let dir = scratch("ib_icc_pipeline");
    let profile = fake_profile(b"RGB ");
    let image = photo(64, 48);
    let mut jpeg = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut jpeg, 98);
    encoder.add_icc_profile(&profile).unwrap();
    encoder.encode(image.as_raw(), 64, 48, jpeg_encoder::ColorType::Rgb).unwrap();
    put(&dir.join("p.jpg"), &jpeg);
    for (name, format) in [("a.jpg", Format::Keep), ("b.png", Format::To(Out::Png)), ("c.webp", Format::To(Out::Webp))] {
        let Ok(Outcome::Written(done)) = convert::process(&dir.join("p.jpg"), &dir.join(name), &settings(format, 60, Resize::Percent(50))) else { panic!("{name}") };
        let back = codec::decode(&std::fs::read(&done.output).unwrap()).unwrap();
        assert_eq!(back.icc.as_deref(), Some(profile.as_slice()), "{name}");
    }
}

#[test]
fn quality_changes_the_size_of_the_copies() {
    let dir = scratch("ib_quality");
    let original = write_photo(&dir, "a.jpg", 300, 200, 100);
    let size = |quality: u8| -> u64 {
        let Ok(Outcome::Written(done)) = convert::process(&original, &dir.join(format!("q{quality}.jpg")), &settings(Format::Keep, quality, Resize::None)) else { panic!("q{quality}") };
        done.out_size
    };
    let (low, mid, high) = (size(20), size(60), size(95));
    assert!(low < mid && mid < high, "{low} {mid} {high}");
}

#[test]
fn nothing_is_ever_enlarged() {
    let dir = scratch("ib_noenlarge");
    let original = write_photo(&dir, "petite.jpg", 100, 80, 98);
    let Ok(Outcome::Written(done)) = convert::process(&original, &dir.join("p.png"), &settings(Format::To(Out::Png), 80, Resize::Fit { width: 4000, height: 4000 })) else { panic!() };
    assert_eq!(done.after, (100, 80));
    let Ok(Outcome::Written(done)) = convert::process(&original, &dir.join("q.png"), &settings(Format::To(Out::Png), 80, Resize::Percent(100))) else { panic!() };
    assert_eq!(done.after, (100, 80));
}

#[test]
fn the_preview_warns_about_transparency_only_when_the_image_can_have_some() {
    let dir = scratch("ib_alpha_note");
    put(&dir.join("transparent.png"), &png_bytes(&DynamicImage::ImageRgba8(RgbaImage::from_pixel(40, 30, Rgba([200, 10, 10, 90])))));
    put(&dir.join("opaque.png"), &png_bytes(&DynamicImage::ImageRgb8(photo(40, 30))));
    write_photo(&dir, "photo.jpg", 40, 30, 90);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "jpeg"})).unwrap();
    let remark = |name: &str| selection_of(&out).rows.iter().find(|r| r.cells[0] == name).unwrap().cells[5].clone();
    assert!(remark("transparent.png").contains("transparence"), "{}", remark("transparent.png"));
    assert!(!remark("opaque.png").contains("transparence"), "{}", remark("opaque.png"));
    assert!(!remark("photo.jpg").contains("transparence"));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Réduction par blocs

/// Moyenne naïve d'un bloc, écrite autrement que le code testé.
fn naive_block(img: &RgbImage, nx: u32, ny: u32, f: u32) -> [u8; 3] {
    let (mut sum, mut n) = ([0u32; 3], 0u32);
    for y in ny * f..((ny + 1) * f).min(img.height()) {
        for x in nx * f..((nx + 1) * f).min(img.width()) {
            for (total, value) in sum.iter_mut().zip(img.get_pixel(x, y).0) {
                *total += value as u32;
            }
            n += 1;
        }
    }
    [((sum[0] + n / 2) / n) as u8, ((sum[1] + n / 2) / n) as u8, ((sum[2] + n / 2) / n) as u8]
}

#[test]
fn block_averaging_matches_a_naive_average_including_the_edges() {
    for (w, h, f) in [(40u32, 30u32, 2u32), (41, 29, 3), (17, 17, 4), (100, 7, 5), (5, 5, 7)] {
        let src = photo(w, h);
        let small = codec::shrink_by(DynamicImage::ImageRgb8(src.clone()), f).to_rgb8();
        let (nw, nh) = (w.div_ceil(f), h.div_ceil(f));
        assert_eq!((small.width(), small.height()), (nw, nh));
        for ny in 0..nh {
            for nx in 0..nw {
                assert_eq!(small.get_pixel(nx, ny).0, naive_block(&src, nx, ny, f), "{w}×{h} /{f} bloc ({nx},{ny})");
            }
        }
    }
}

#[test]
fn a_strong_reduction_stays_close_to_the_plain_lanczos_result() {
    let src = DynamicImage::ImageRgb8(RgbImage::from_fn(640, 480, |x, y| Rgb([(x / 3) as u8, (y / 2) as u8, ((x + y) / 5) as u8])));
    for (w, h) in [(320, 240), (200, 150), (100, 75), (64, 48), (33, 25)] {
        let fast = codec::resize(src.clone(), w, h);
        let slow = src.resize_exact(w, h, image::imageops::FilterType::Lanczos3);
        assert_eq!((fast.width(), fast.height()), (w, h));
        let error = codec::mean_error(&fast, &slow).unwrap();
        assert!(error < 3.0, "{w}×{h} : écart {error}");
    }
}

#[test]
fn shrinking_keeps_transparency_and_gray_images_working() {
    let rgba = DynamicImage::ImageRgba8(RgbaImage::from_fn(80, 60, |x, _| Rgba([200, 20, 20, if x < 40 { 0 } else { 255 }])));
    let small = codec::resize(rgba, 20, 15);
    assert_eq!((small.width(), small.height()), (20, 15));
    assert_eq!(small.to_rgba8().get_pixel(2, 5).0[3], 0);
    assert_eq!(small.to_rgba8().get_pixel(18, 5).0[3], 255);
    let gray = DynamicImage::ImageLuma8(GrayImage::from_pixel(80, 60, image::Luma([77])));
    let small = codec::resize(gray, 10, 8);
    assert_eq!((small.width(), small.height()), (10, 8));
    assert!(small.to_luma8().pixels().all(|p| p.0[0] == 77));
}

/// Bandes noires et blanches : un PNG minuscule, qu'un JPEG alourdit.
fn stripes() -> DynamicImage {
    DynamicImage::ImageRgb8(RgbImage::from_fn(200, 150, |x, _| if x % 20 < 10 { Rgb([0, 0, 0]) } else { Rgb([255, 255, 255]) }))
}

#[test]
fn a_copy_that_would_be_heavier_is_unticked_but_can_still_be_made() {
    let dir = scratch("ib_heavier");
    put(&dir.join("aplat.png"), &png_bytes(&stripes()));
    write_photo(&dir, "photo.jpg", 200, 150, 98);
    let out = run(json!({"folder": dir.to_string_lossy(), "recursive": true, "output_format": "jpeg", "quality": 90})).unwrap();
    let sel = selection_of(&out);
    let find = |name: &str| sel.rows.iter().find(|r| r.cells[0] == name).unwrap();
    assert!(!find("aplat.png").checked);
    assert!(find("aplat.png").cells[5].contains("plus lourde"), "{:?}", find("aplat.png").cells);
    assert!(find("photo.jpg").checked);
    assert_eq!(row(&out, "À traiter"), "1");
    // Cochée à la main, elle est bien écrite.
    let result = do_convert(&[find("aplat.png").key.clone()], &sel.context).unwrap();
    assert_eq!(row(&result, "Copies créées"), "1");
    assert_eq!(row(&result, "Échecs"), "0");
    // Rien à traiter : pas de lignes de tailles ni de gain.
    let only = scratch("ib_heavier_only");
    put(&only.join("aplat.png"), &png_bytes(&stripes()));
    let out = run(json!({"folder": only.to_string_lossy(), "recursive": true, "output_format": "jpeg"})).unwrap();
    assert_eq!(row(&out, "À traiter"), "0");
    assert!(!out.table.iter().any(|r| r.label == "Gain"));
}

#[test]
fn damaged_images_get_a_plain_message_in_the_user_language() {
    let png = png_bytes(&DynamicImage::ImageRgb8(photo(64, 48)));
    let truncated = &png[..png.len() / 2];
    let jpeg = jpeg_bytes(&photo(64, 48), 90);
    let broken_jpeg = &jpeg[..jpeg.len() / 2];
    for (what, data) in [("PNG", truncated), ("JPEG", broken_jpeg)] {
        let e = codec::decode(data).err().unwrap_or_else(|| panic!("{what} tronqué refusé"));
        assert!(e.contains("illisible") || e.contains("abîmé"), "{what} : {e}");
        assert!(!e.contains("unexpected") && !e.contains("end of file"), "{what} : {e}");
        let e = with_lang(Lang::En, || codec::decode(data).err().unwrap());
        assert!(e.contains("damaged") || e.contains("unreadable") || e.contains("truncated"), "{what} : {e}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Aperçu avant / après

fn unpack(picture: &multitool_core::Picture) -> (String, DynamicImage) {
    let (head, data) = picture.src.split_once(";base64,").expect("adresse data:");
    let bytes = crate::modules::encoding_toolbox::b64_decode(data).unwrap();
    (head.to_string(), codec::decode(&bytes).unwrap().image)
}

fn compare_of(data: &[u8], s: &Settings) -> (multitool_core::PictureComparison, convert::Transformed) {
    let t = convert::transform(data, s).unwrap();
    (preview::compare("essai".into(), data, &t).unwrap(), t)
}

#[test]
fn the_preview_shows_the_real_encoded_copy() {
    let source = photo(1200, 800);
    let data = png_bytes(&DynamicImage::ImageRgb8(source.clone()));
    let (p, t) = compare_of(&data, &settings(Format::To(Out::Jpeg), 5, Resize::None));
    let (_, before) = unpack(&p.before);
    assert_eq!((before.width(), before.height()), (preview::OVERVIEW, 320));
    let ((head_b, detail_b), (head_a, detail_a)) = (unpack(&p.before_detail), unpack(&p.after_detail));
    assert_eq!((head_b.as_str(), head_a.as_str()), ("data:image/png", "data:image/png"), "les détails sont sans perte");
    assert_eq!((detail_a.width(), detail_a.height()), preview::DETAIL);
    // Le détail « après » est exactement un morceau de la copie encodée, le détail « avant » le même morceau de l'original.
    let written = codec::decode(&t.bytes).unwrap().image;
    let z = preview::busiest(&written, preview::DETAIL);
    assert!(convert::same_pixels(&detail_a, &written.crop_imm(z.0, z.1, z.2, z.3)));
    assert!(convert::same_pixels(&detail_b, &DynamicImage::ImageRgb8(source).crop_imm(z.0, z.1, z.2, z.3)));
    assert!(!convert::same_pixels(&detail_a, &detail_b), "une qualité de 5 se voit");
    assert!(p.after.label.contains(&multitool_core::format_size(t.bytes.len() as u64)) && p.after.label.contains("1200 × 800"), "{}", p.after.label);
}

#[test]
fn the_detail_covers_the_same_area_after_a_reduction_and_a_rotation() {
    let data = with_exif_orientation(&jpeg_bytes(&photo(2000, 1000), 95), 6);
    let (p, t) = compare_of(&data, &settings(Format::Keep, 90, Resize::Percent(50)));
    assert_eq!(t.after, (500, 1000));
    let (_, before) = unpack(&p.before);
    let (_, after) = unpack(&p.after);
    assert!(before.height() > before.width() && after.height() > after.width(), "les deux sont redressées");
    let ((_, b), (_, a)) = (unpack(&p.before_detail), unpack(&p.after_detail));
    assert_eq!((a.width(), a.height()), (240, 160));
    assert_eq!((b.width(), b.height()), (480, 320), "deux fois plus de pixels dans l'original");
    let error = codec::block_error(&codec::resize(b, 240, 160), &a).unwrap();
    assert!(error < 12.0, "ce n'est pas la même zone : écart {error}");
}

#[test]
fn the_detail_is_taken_where_the_image_has_detail() {
    let mut flat = RgbImage::from_pixel(1000, 800, Rgb([90, 140, 200]));
    for y in 560..720 {
        for x in 700..900 {
            flat.put_pixel(x, y, if (x + y) % 2 == 0 { Rgb([0, 0, 0]) } else { Rgb([255, 255, 255]) });
        }
    }
    let (x, y, w, h) = preview::busiest(&DynamicImage::ImageRgb8(flat), preview::DETAIL);
    assert!(x <= 700 && x + w >= 860 && y <= 600 && y + h >= 700, "{:?}", (x, y, w, h));
    let tiny = DynamicImage::ImageRgb8(photo(5, 3));
    assert_eq!(preview::busiest(&tiny, preview::DETAIL), (0, 0, 5, 3));
    assert_eq!(preview::scale_zone((0, 0, 5, 3), (5, 3), (1, 1)), (0, 0, 1, 1));
    assert_eq!(preview::scale_zone((760, 640, 240, 160), (1000, 800), (4000, 3200)), (3040, 2560, 960, 640));
}

#[test]
fn transparency_and_tiny_images_are_previewed() {
    let clear = DynamicImage::ImageRgba8(image::RgbaImage::from_fn(60, 40, |x, _| image::Rgba([200, 30, 30, if x < 30 { 0 } else { 255 }])));
    let (p, _) = compare_of(&png_bytes(&clear), &settings(Format::To(Out::Jpeg), 90, Resize::None));
    assert!(p.before.src.starts_with("data:image/png"), "la transparence de l'original reste visible");
    assert!(p.after.src.starts_with("data:image/jpeg"));
    let (p, _) = compare_of(&png_bytes(&DynamicImage::ImageRgb8(photo(1, 1))), &settings(Format::To(Out::Webp), 90, Resize::None));
    assert_eq!(unpack(&p.after_detail).1.width(), 1);
}

#[test]
fn a_folder_is_previewed_for_the_measured_images_only_and_nothing_is_written() {
    let dir = scratch("img-apercu");
    for i in 0..9 {
        put(&dir.join(format!("p{i}.png")), &png_bytes(&DynamicImage::ImageRgb8(photo(300 + i, 200))));
    }
    put(&dir.join("abime.png"), b"\x89PNG\r\n\x1a\nrien");
    let out = run(json!({"folder": dir.to_string_lossy(), "output_format": "jpeg", "quality": 60})).unwrap();
    assert_eq!(out.pictures.len(), view::SAMPLES);
    assert_eq!(out.pictures[0].name, "p0.png");
    assert_eq!(files_in(&dir).len(), 10);
    // Sans image, le champ n'est même pas envoyé à l'interface.
    assert!(!serde_json::to_string(&Output::text("x")).unwrap().contains("pictures"));
}
