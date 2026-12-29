//! « Lecteur de QR codes » : lit les QR codes d'une image (photo, capture d'écran…) et explique leur contenu : adresse web
//! (examinée hors connexion par l'analyseur de liens), Wi-Fi, e-mail, SMS, position GPS, carte de contact, authentification
//! en deux étapes, virement SEPA. Tout est lu sur cette machine ; rien n'est ouvert ni envoyé. Les secrets (mot de passe Wi-Fi,
//! clé d'authentification) sont masqués tant qu'on ne demande pas à les voir.

mod payload;
mod pixels;

use std::cmp::Reverse;
use std::path::Path;

use crate::modules::link_analyzer::{url_check, verdict, Finding, Severity};
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use payload::Described;
use pixels::Found;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(QrReader));
}

pub struct QrReader;

/// Plus long contenu affiché en entier dans une ligne du tableau (au-delà, la fin est résumée).
const SHOWN_MAX: usize = 2000;
/// Plus long contenu affiché dans une cellule quand plusieurs codes sont lus.
const CELL_MAX: usize = 160;

impl Utility for QrReader {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "qr_reader",
            tr("Lecteur de QR codes", "QR code reader"),
            tr(
                "Lit les QR codes d'une image (photo, capture d'écran) et explique leur contenu : lien examiné hors connexion, Wi-Fi, contact, e-mail, SMS, position, authentification, virement. Rien n'est ouvert ni envoyé.",
                "Reads the QR codes in an image (photo, screenshot) and explains what they hold: link checked offline, Wi-Fi, contact, e-mail, text message, position, authentication, bank transfer. Nothing is opened or sent.",
            ),
            "Texte",
        )
        .order(45)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::file("file", tr("Image contenant un QR code (PNG, JPEG, GIF, BMP, WebP)", "Image with a QR code (PNG, JPEG, GIF, BMP, WebP)")),
            Field::checkbox("reveal", tr("Afficher les secrets (mot de passe Wi-Fi, clé d'authentification)", "Show secrets (Wi-Fi password, authentication key)")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let bad = UtilityError::InvalidInput;
        let path_text = input.string("file");
        let path_text = path_text.trim().trim_matches('"');
        if path_text.is_empty() {
            return Err(bad(tr("Choisissez l'image à lire.", "Choose the image to read.").into()));
        }
        let gray = pixels::load(Path::new(path_text)).map_err(bad)?;
        let scan = pixels::scan(&gray);
        if scan.found.is_empty() {
            return Err(bad(no_code_message(scan.unreadable)));
        }
        let codes: Vec<Reading> = scan.found.iter().map(|found| Reading::new(found, input.bool("reveal"))).collect();
        Ok(if codes.len() == 1 { single(&codes[0]) } else { several(&codes) })
    }
}

fn no_code_message(unreadable: usize) -> String {
    if unreadable > 0 {
        tf!(
            "{unreadable} QR code(s) repéré(s) mais illisible(s) : image floue, code abîmé ou coupé. Essayez avec une image plus nette, où le code est entier, avec une marge claire tout autour.",
            "{unreadable} QR code(s) spotted but unreadable: blurry image, damaged or cut-off code. Try a sharper image where the code is whole, with a clear margin all around."
        )
    } else {
        tr(
            "Aucun QR code trouvé dans cette image. Vérifiez que le code est entier, net et bien éclairé, avec une marge claire autour ; une capture d'écran se lit mieux qu'une photo.",
            "No QR code found in this image. Check that the code is whole, sharp and well lit, with a clear margin around it; a screenshot reads better than a photo.",
        )
        .into()
    }
}

/// Un code lu, son contenu en texte et ce qu'il signifie.
struct Reading<'a> {
    found: &'a Found,
    text: String,
    /// Vrai quand les octets ne sont pas de l'UTF-8 et ont été lus comme de l'ISO-8859-1.
    latin1: bool,
    described: Described,
    /// Verdict de l'analyse du lien, quand le contenu en est un.
    verdict: Option<String>,
}

impl<'a> Reading<'a> {
    fn new(found: &'a Found, reveal: bool) -> Self {
        let (text, latin1) = match String::from_utf8(found.bytes.clone()) {
            Ok(text) => (text, false),
            Err(_) => (found.bytes.iter().map(|&b| char::from(b)).collect(), true),
        };
        let mut described = payload::describe(&text, reveal);
        let verdict = described.link.take().and_then(|link| check_link(&mut described, &link));
        Self { found, text, latin1, described, verdict }
    }

    /// Texte du contenu à montrer : le contenu lui-même, sauf s'il renferme un secret masqué.
    fn shown(&self) -> String {
        if self.described.hides_secret {
            tr("(masqué : le contenu renferme un secret, cochez « Afficher les secrets » pour le voir)", "(hidden: the content holds a secret, tick “Show secrets” to see it)").to_string()
        } else {
            clip(&self.text, SHOWN_MAX)
        }
    }

    /// Texte que le bouton « Copier » place dans le presse-papiers (rien si le contenu est un secret masqué).
    fn copyable(&self) -> Option<&str> {
        (!self.described.hides_secret).then_some(self.text.as_str())
    }

    fn technical_rows(&self) -> Vec<(String, String)> {
        let size = 17 + 4 * self.found.version;
        let level = match self.found.level {
            'L' => "L (7 %)",
            'Q' => "Q (25 %)",
            'H' => "H (30 %)",
            _ => "M (15 %)",
        };
        let mut rows = vec![
            (tr("Taille du code", "Code size").to_string(), tf!("version {v} ({size} × {size} modules)", "version {v} ({size} × {size} modules)", v = self.found.version)),
            (tr("Correction d'erreurs", "Error correction").to_string(), level.to_string()),
            (tr("Données", "Data").to_string(), tf!("{} octets", "{} bytes", self.found.bytes.len())),
        ];
        if self.latin1 {
            rows.push((tr("Codage du texte", "Text encoding").to_string(), tr("ISO-8859-1 (les octets ne sont pas de l'UTF-8)", "ISO-8859-1 (the bytes are not UTF-8)").to_string()));
        }
        rows
    }
}

/// Fait examiner l'adresse par l'analyseur de liens (sans la visiter) : ajoute ses lignes et constats, renvoie le verdict.
fn check_link(described: &mut Described, link: &str) -> Option<String> {
    match url_check::analyze(link) {
        Ok(report) => {
            let verdict = verdict(&report.findings, tr("ce lien", "this link"));
            described.rows.extend(report.rows);
            described.findings.extend(report.findings);
            Some(verdict)
        }
        Err(reason) => {
            described.findings.push(Finding { severity: Severity::Attention, text: reason });
            None
        }
    }
}

/// Garde les `max` premiers caractères d'un texte.
fn clip(text: &str, max: usize) -> String {
    let total = text.chars().count();
    if total <= max {
        return text.to_string();
    }
    let head: String = text.chars().take(max).collect();
    tf!("{head}… ({total} caractères au total)", "{head}… ({total} characters in all)")
}

/// Constats d'un code triés du plus grave au moins grave.
fn sorted_findings<'r>(reading: &'r Reading) -> Vec<&'r Finding> {
    let mut list: Vec<&Finding> = reading.described.findings.iter().collect();
    list.sort_by_key(|f| Reverse(f.severity));
    list
}

/// Mention finale : rien n'est ouvert ; la réserve sur les liens n'est utile que si un lien a été examiné.
fn footer(links_checked: bool) -> String {
    let mut text = tr("Rien n'a été ouvert ni envoyé : le code est seulement lu et expliqué.", "Nothing was opened or sent: the code is only read and explained.").to_string();
    if links_checked {
        text.push(' ');
        text.push_str(tr(
            "Un lien jugé « rien d'anormal » n'est pas pour autant sûr, car l'analyse ne regarde que son écriture.",
            "A link judged “nothing abnormal” is not necessarily safe, since the analysis only looks at how it is written.",
        ));
    }
    text
}

/// Résultat pour une image qui ne contient qu'un code.
fn single(reading: &Reading) -> Output {
    let d = &reading.described;
    let mut rows = vec![(tr("Type", "Type").to_string(), d.kind.clone())];
    if let Some(verdict) = &reading.verdict {
        rows.push((tr("Verdict", "Verdict").to_string(), verdict.clone()));
    }
    rows.push((tr("Contenu", "Content").to_string(), reading.shown()));
    rows.extend(d.rows.iter().cloned());
    rows.extend(reading.technical_rows());
    let mut output = Output::table(rows);
    let findings = sorted_findings(reading);
    if !findings.is_empty() {
        let mut grid = Grid::new(&[tr("Gravité", "Severity"), tr("Constat", "Finding")]);
        for f in findings {
            grid.push(vec![f.severity.label().to_string(), f.text.clone()]);
        }
        output = output.with_grid(grid);
    }
    if let Some(text) = reading.copyable() {
        output = output.with_copy(text);
    }
    output.with_text(footer(reading.verdict.is_some()))
}

/// Résultat pour une image qui contient plusieurs codes : un tableau d'ensemble, puis les remarques de prudence de chaque code.
fn several(codes: &[Reading]) -> Output {
    let mut overview = Grid::new(&[tr("N°", "No."), tr("Type", "Type"), tr("Contenu", "Content"), tr("Détails", "Details"), tr("Emplacement", "Position")]);
    let mut cautions = String::new();
    for (i, reading) in codes.iter().enumerate() {
        let number = i + 1;
        let mut details: Vec<String> = reading.verdict.iter().cloned().collect();
        details.extend(reading.described.rows.iter().map(|(label, value)| tf!("{label} : {value}", "{label}: {value}")));
        overview.push(vec![number.to_string(), reading.described.kind.clone(), clip(&reading.shown(), CELL_MAX), clip(&details.join(tr(" ; ", "; ")), CELL_MAX * 3), position(reading.found)]);
        for f in sorted_findings(reading) {
            cautions.push_str(&tf!("Code {number}, {severity} : {text}\n", "Code {number}, {severity}: {text}\n", severity = f.severity.label(), text = f.text));
        }
    }
    let mut output = Output::table(vec![(tr("QR codes lus", "QR codes read").to_string(), codes.len().to_string())]).with_grid(overview);
    let copy: Vec<&str> = codes.iter().filter_map(Reading::copyable).collect();
    if !copy.is_empty() {
        output = output.with_copy(copy.join("\n"));
    }
    if !cautions.is_empty() {
        cautions.push('\n');
    }
    output.with_text(format!("{cautions}{}", footer(codes.iter().any(|r| r.verdict.is_some()))))
}

/// Rectangle de l'image qui entoure le code : `(x, y) → (x, y)` en pixels.
fn position(found: &Found) -> String {
    let xs = found.corners.iter().map(|c| c.0);
    let ys = found.corners.iter().map(|c| c.1);
    let (x0, x1) = (xs.clone().min().unwrap_or(0), xs.max().unwrap_or(0));
    let (y0, y1) = (ys.clone().min().unwrap_or(0), ys.max().unwrap_or(0));
    tf!("({x0}, {y0}) → ({x1}, {y1})", "({x0}, {y0}) → ({x1}, {y1})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::disk_tools::walk::testing::scratch;
    use image::{Rgb, RgbImage, Rgba, RgbaImage};
    use multitool_core::{with_lang, Lang};
    use qrcode::{Color, EcLevel, QrCode};
    use std::path::PathBuf;

    /// QR code dessiné en noir sur blanc : modules de `scale` pixels, marge blanche de 4 modules.
    fn code_image(text: &[u8], level: EcLevel, scale: u32) -> RgbImage {
        let code = QrCode::with_error_correction_level(text, level).unwrap();
        let n = code.width() as u32;
        let colors = code.to_colors();
        RgbImage::from_fn((n + 8) * scale, (n + 8) * scale, |x, y| {
            let (mx, my) = (x / scale, y / scale);
            let dark = mx >= 4 && my >= 4 && mx < n + 4 && my < n + 4 && colors[((my - 4) * n + mx - 4) as usize] == Color::Dark;
            if dark {
                Rgb([0, 0, 0])
            } else {
                Rgb([255, 255, 255])
            }
        })
    }

    fn simple(text: &str) -> RgbImage {
        code_image(text.as_bytes(), EcLevel::M, 6)
    }

    /// Fond de « photo » : dégradé et grain déterministe.
    fn photo(w: u32, h: u32) -> RgbImage {
        let mut seed = 12345u64;
        RgbImage::from_fn(w, h, |x, y| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let grain = ((seed >> 40) % 40) as u32;
            let base = 90 + (x * 100 / w) + (y * 40 / h);
            let v = (base + grain).min(255) as u8;
            Rgb([v, v.saturating_sub(10), v.saturating_sub(25)])
        })
    }

    fn paste(onto: &mut RgbImage, image: &RgbImage, left: u32, top: u32) {
        for (x, y, pixel) in image.enumerate_pixels() {
            onto.put_pixel(left + x, top + y, *pixel);
        }
    }

    fn save(name: &str, image: &RgbImage) -> PathBuf {
        // Un dossier par fichier : les tests tournent en parallèle et `scratch` vide le dossier qu'on lui donne.
        let path = scratch(&format!("qr-reader-{name}")).join(name);
        image.save_with_format(&path, image::ImageFormat::Png).unwrap();
        path
    }

    fn read(path: &Path, reveal: bool) -> Result<Output, UtilityError> {
        QrReader.run(&Input::new().with("file", path.to_string_lossy().to_string()).with("reveal", reveal))
    }

    fn value(out: &Output, label: &str) -> String {
        out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_else(|| panic!("ligne « {label} » absente de {:?}", out.table))
    }

    fn error_text(result: Result<Output, UtilityError>) -> String {
        match result {
            Err(UtilityError::InvalidInput(message)) => message,
            other => panic!("erreur de saisie attendue, obtenu {other:?}"),
        }
    }

    #[test]
    fn a_text_code_is_read_back_with_its_size_and_level() {
        let path = save("texte.png", &simple("Bonjour é"));
        let out = read(&path, false).unwrap();
        assert_eq!(value(&out, "Type"), "Texte");
        assert_eq!(value(&out, "Contenu"), "Bonjour é");
        assert_eq!(value(&out, "Taille du code"), "version 1 (21 × 21 modules)");
        assert_eq!(value(&out, "Correction d'erreurs"), "M (15 %)");
        assert_eq!(value(&out, "Données"), "10 octets");
        assert_eq!(out.copy.as_deref(), Some("Bonjour é"));
        assert!(out.grid.is_none(), "rien à signaler pour un simple texte");
    }

    #[test]
    fn each_error_correction_level_is_named_correctly() {
        for (level, name) in [(EcLevel::L, "L (7 %)"), (EcLevel::M, "M (15 %)"), (EcLevel::Q, "Q (25 %)"), (EcLevel::H, "H (30 %)")] {
            let path = save("niveau.png", &code_image(b"niveau de correction", level, 6));
            assert_eq!(value(&read(&path, false).unwrap(), "Correction d'erreurs"), name);
        }
    }

    #[test]
    fn a_long_content_is_clipped_in_the_table_but_copied_whole() {
        let long = "abcdefghij ".repeat(210);
        let path = save("long.png", &code_image(long.as_bytes(), EcLevel::L, 3));
        let out = read(&path, false).unwrap();
        assert!(value(&out, "Contenu").contains("caractères au total"));
        assert_eq!(out.copy.as_deref(), Some(long.as_str()));
        assert!(value(&out, "Taille du code").starts_with("version "));
    }

    #[test]
    fn a_web_address_is_checked_without_being_visited() {
        let good = read(&save("bon.png", &simple("https://www.exemple.fr/page")), false).unwrap();
        assert_eq!(value(&good, "Type"), "Adresse web");
        assert!(value(&good, "Verdict").starts_with("Rien d'anormal"), "{}", value(&good, "Verdict"));
        assert_eq!(value(&good, "Nom du site"), "www.exemple.fr");
        let bad = read(&save("piege.png", &simple("https://www.paypal.com@evil-site.ru/login")), false).unwrap();
        assert!(value(&bad, "Verdict").starts_with("TRÈS SUSPECT"), "{}", value(&bad, "Verdict"));
        let grid = bad.grid.as_ref().expect("constats");
        assert_eq!(grid.columns, vec!["Gravité", "Constat"]);
        assert!(grid.rows.iter().any(|r| r[0] == "DANGER"));
        assert!(bad.text.contains("Rien n'a été ouvert ni envoyé"));
    }

    #[test]
    fn a_wifi_password_stays_hidden_and_uncopied_unless_asked() {
        let path = save("wifi.png", &simple(r"WIFI:T:WPA;S:Maison;P:Tr0ub4dor&3;;"));
        let hidden = read(&path, false).unwrap();
        assert_eq!(value(&hidden, "Type"), "Connexion Wi-Fi");
        assert_eq!(value(&hidden, "Nom du réseau"), "Maison");
        let everything = format!("{:?}", hidden);
        assert!(!everything.contains("Tr0ub4dor"), "le mot de passe ne doit apparaître nulle part : {everything}");
        assert!(value(&hidden, "Contenu").contains("masqué"));
        assert!(hidden.copy.is_none());
        let shown = read(&path, true).unwrap();
        assert_eq!(value(&shown, "Mot de passe"), "Tr0ub4dor&3");
        assert_eq!(shown.copy.as_deref(), Some("WIFI:T:WPA;S:Maison;P:Tr0ub4dor&3;;"));
    }

    #[test]
    fn a_light_code_on_a_dark_background_is_read() {
        let mut image = simple("fond sombre");
        for pixel in image.pixels_mut() {
            *pixel = Rgb([255 - pixel[0], 255 - pixel[1], 255 - pixel[2]]);
        }
        assert_eq!(value(&read(&save("inverse.png", &image), false).unwrap(), "Contenu"), "fond sombre");
    }

    #[test]
    fn a_small_code_inside_a_big_photo_is_found() {
        let mut image = photo(1600, 1200);
        paste(&mut image, &code_image(b"https://exemple.fr/menu", EcLevel::M, 4), 900, 500);
        let out = read(&save("photo.png", &image), false).unwrap();
        assert_eq!(value(&out, "Contenu"), "https://exemple.fr/menu");
    }

    #[test]
    fn a_tiny_image_is_enlarged_before_reading() {
        let image = code_image(b"petit", EcLevel::M, 2);
        assert!(image.width() < 60);
        assert_eq!(value(&read(&save("minuscule.png", &image), false).unwrap(), "Contenu"), "petit");
    }

    #[test]
    fn jpeg_and_transparent_images_are_read_too() {
        let dir = scratch("qr-reader-formats");
        let jpeg = dir.join("code.jpg");
        let encoder = jpeg_encoder::Encoder::new_file(&jpeg, 85).unwrap();
        let image = simple("format JPEG");
        encoder.encode(image.as_raw(), image.width() as u16, image.height() as u16, jpeg_encoder::ColorType::Rgb).unwrap();
        assert_eq!(value(&read(&jpeg, false).unwrap(), "Contenu"), "format JPEG");
        // Modules noirs opaques sur fond entièrement transparent : le fond compte pour du blanc.
        let source = simple("fond transparent");
        let transparent = RgbaImage::from_fn(source.width(), source.height(), |x, y| if source.get_pixel(x, y)[0] < 128 { Rgba([0, 0, 0, 255]) } else { Rgba([0, 0, 0, 0]) });
        let path = dir.join("transparent.png");
        transparent.save_with_format(&path, image::ImageFormat::Png).unwrap();
        assert_eq!(value(&read(&path, false).unwrap(), "Contenu"), "fond transparent");
    }

    #[test]
    fn bytes_that_are_not_utf8_are_read_as_latin_1() {
        let path = save("latin1.png", &code_image(&[b'c', b'a', b'f', 0xE9], EcLevel::M, 6));
        let out = read(&path, false).unwrap();
        assert_eq!(value(&out, "Contenu"), "café");
        assert!(value(&out, "Codage du texte").starts_with("ISO-8859-1"));
    }

    #[test]
    fn several_codes_are_listed_with_their_place_and_cautions() {
        let mut image = RgbImage::from_pixel(900, 500, Rgb([255, 255, 255]));
        paste(&mut image, &simple("premier code"), 20, 20);
        paste(&mut image, &simple("WIFI:T:WPA;S:Box;P:secret123;;"), 450, 200);
        let out = read(&save("deux.png", &image), false).unwrap();
        assert_eq!(value(&out, "QR codes lus"), "2");
        let grid = out.grid.as_ref().unwrap();
        assert_eq!(grid.columns, vec!["N°", "Type", "Contenu", "Détails", "Emplacement"]);
        assert_eq!(grid.rows.len(), 2);
        let kinds: Vec<&str> = grid.rows.iter().map(|r| r[1].as_str()).collect();
        assert!(kinds.contains(&"Texte") && kinds.contains(&"Connexion Wi-Fi"), "{kinds:?}");
        let wifi = grid.rows.iter().find(|r| r[1] == "Connexion Wi-Fi").unwrap();
        assert!(wifi[3].contains("Nom du réseau : Box") && wifi[4].starts_with('('), "{wifi:?}");
        assert!(!format!("{out:?}").contains("secret123"));
        assert_eq!(out.copy.as_deref(), Some("premier code"), "le contenu secret n'est pas copié");
        assert!(out.text.contains("Code ") && out.text.contains("Rien n'a été ouvert") && !out.text.contains("jugé"), "{}", out.text);
    }

    #[test]
    fn unreadable_inputs_get_a_clear_reason() {
        let dir = scratch("qr-reader-errors");
        let blank = dir.join("blanc.png");
        RgbImage::from_pixel(300, 300, Rgb([255, 255, 255])).save_with_format(&blank, image::ImageFormat::Png).unwrap();
        assert!(error_text(read(&blank, false)).starts_with("Aucun QR code trouvé"));
        let tiny = dir.join("petite.png");
        RgbImage::from_pixel(10, 10, Rgb([0, 0, 0])).save_with_format(&tiny, image::ImageFormat::Png).unwrap();
        assert!(error_text(read(&tiny, false)).contains("trop petite"));
        let text = dir.join("note.png");
        std::fs::write(&text, "ce n'est pas une image").unwrap();
        assert!(error_text(read(&text, false)).contains("pas une image reconnue"));
        assert!(error_text(read(&dir.join("absent.png"), false)).contains("introuvable"));
        assert!(error_text(read(&dir, false)).contains("dossier"));
        assert!(error_text(QrReader.run(&Input::new().with("file", "  "))).contains("Choisissez"));
        let noise = photo(400, 400);
        assert!(error_text(read(&save("bruit.png", &noise), false)).starts_with("Aucun QR code trouvé"));
    }

    #[test]
    fn a_damaged_code_is_reported_as_unreadable_or_absent_never_as_a_crash() {
        let mut image = code_image(b"code abime par un grand trou", EcLevel::L, 6);
        let (w, h) = (image.width(), image.height());
        for y in h / 3..h * 5 / 6 {
            for x in w / 6..w * 5 / 6 {
                image.put_pixel(x, y, Rgb([((x * 7 + y * 13) % 256) as u8; 3]));
            }
        }
        let message = error_text(read(&save("abime.png", &image), false));
        assert!(message.contains("illisible") || message.starts_with("Aucun QR code"), "{message}");
    }

    #[test]
    fn the_english_result_has_english_labels() {
        let path = save("english.png", &simple("https://www.paypal.com@evil-site.ru/login"));
        with_lang(Lang::En, || {
            let out = read(&path, false).unwrap();
            assert_eq!(value(&out, "Type"), "Web address");
            assert!(value(&out, "Verdict").starts_with("VERY SUSPICIOUS"));
            assert_eq!(value(&out, "Code size"), "version 3 (29 × 29 modules)");
            assert_eq!(value(&out, "Error correction"), "M (15 %)");
            assert_eq!(value(&out, "Data"), "41 bytes");
            let mut texts = vec![out.text.clone()];
            texts.extend(out.table.iter().map(|e| e.label.clone()));
            texts.extend(out.grid.iter().flat_map(|g| g.columns.iter().cloned()));
            let accents = |s: &str| s.chars().any(|c| "àâäçéèêëîïôöùûüÿœÀÂÇÉÈÊÎÔÙÛ«»".contains(c));
            for text in texts {
                assert!(!accents(&text), "français restant dans « {text} »");
            }
            let message = error_text(read(&scratch("qr-reader-en").join("absent.png"), false));
            assert_eq!(message, "File not found: check the path.");
            let two = RgbImage::from_pixel(10, 10, Rgb([0, 0, 0]));
            let tiny = save("tiny-en.png", &two);
            assert_eq!(error_text(read(&tiny, false)), "Image too small to hold a QR code.");
        });
    }
}
