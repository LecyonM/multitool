//! Reconnaissance du vrai type d'un fichier (octets d'en-tête) et contrôles sur son nom.

use super::model::{Class, Detected, Finding, Format, Level};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Raccourci de construction d'un `Detected`.
fn d(format: Format, class: Class, label: &'static str) -> Detected {
    Detected { format, class, label }
}

/// Vrai si plus de 2 % des octets de l'échantillon sont nuls (`* 50 > len`) : signe d'un binaire, ou d'un texte UTF-16 ; un échantillon vide renvoie faux.
fn has_nul_ratio(sample: &[u8]) -> bool {
    !sample.is_empty() && sample.iter().filter(|&&b| b == 0).count() * 50 > sample.len()
}

/// Part (0 à 1) d'octets imprimables : tabulation, sauts de ligne, ASCII visible et octets ≥ 128 (UTF-8 accentué). Échantillon vide : 1,0.
fn printable_ratio(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 1.0;
    }
    let ok = sample.iter().filter(|&&b| matches!(b, 9 | 10 | 13 | 32..=126 | 128..=255)).count();
    ok as f64 / sample.len() as f64
}

/// Vrai type d'après le contenu ; l'extension (`ext`, en minuscules, sans point) ne sert que pour départager des textes.
pub fn detect(bytes: &[u8], ext: &str) -> Detected {
    by_signature(bytes, ext)
        .or_else(|| text_kind(bytes, ext))
        .unwrap_or_else(|| d(Format::Unknown, Class::Unknown, tr("Type non reconnu (données binaires)", "Unrecognised type (binary data)")))
}

/// Exécutable Windows : un vrai a une signature « PE\0\0 » à l'adresse donnée en 0x3C.
fn windows_executable(b: &[u8], ext: &str) -> Detected {
    let is_pe = b.get(0x3C..0x40).map(|o| u32::from_le_bytes([o[0], o[1], o[2], o[3]]) as usize).is_some_and(|off| b.get(off..off + 4) == Some(b"PE\0\0"));
    if is_pe {
        let dll = matches!(ext, "dll" | "ocx" | "cpl" | "sys");
        d(Format::Pe, Class::Executable, if dll { tr("Bibliothèque ou pilote Windows (PE)", "Windows library or driver (PE)") } else { tr("Exécutable Windows (PE)", "Windows executable (PE)") })
    } else {
        d(Format::Pe, Class::Executable, tr("Exécutable DOS/Windows (MZ)", "DOS/Windows executable (MZ)"))
    }
}

/// Reconnaît un format par sa signature (les premiers octets, ou un repère à une adresse fixe).
fn by_signature(b: &[u8], ext: &str) -> Option<Detected> {
    if b.starts_with(b"MZ") {
        return Some(windows_executable(b, ext));
    }
    if b.starts_with(b"\x7fELF") {
        return Some(d(Format::Elf, Class::Executable, tr("Exécutable Linux (ELF)", "Linux executable (ELF)")));
    }
    // Mach-O 32/64 bits (little-endian) ou binaire universel (0xCAFEBABE, aussi la signature des `.class` Java, d'où l'exclusion).
    if b.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]) || b.starts_with(&[0xCE, 0xFA, 0xED, 0xFE]) || b.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) && ext != "class" {
        return Some(d(Format::MachO, Class::Executable, tr("Exécutable macOS (Mach-O)", "macOS executable (Mach-O)")));
    }
    if b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06") {
        return Some(d(Format::Zip, Class::Archive, tr("Archive ZIP (ou document Office, JAR, APK…)", "ZIP archive (or Office document, JAR, APK…)")));
    }
    if b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Some(d(Format::Ole, Class::Document, tr("Document OLE (Office ancien, MSI…)", "OLE document (old Office, MSI…)")));
    }
    // Les lecteurs PDF tolèrent du bruit avant l'en-tête : on le cherche dans le premier Kio.
    if b.starts_with(b"%PDF-") || b.get(..1024.min(b.len())).is_some_and(|h| h.windows(5).any(|w| w == b"%PDF-")) {
        return Some(d(Format::Pdf, Class::Document, tr("Document PDF", "PDF document")));
    }
    if b.starts_with(b"{\\rtf") {
        return Some(d(Format::Rtf, Class::Document, tr("Document RTF", "RTF document")));
    }
    // En-tête fixe d'un .lnk : taille 0x4C puis CLSID {00021401-0000-0000-C000-000000000046}.
    if b.starts_with(&[0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]) {
        return Some(d(Format::Lnk, Class::Shortcut, tr("Raccourci Windows (.lnk)", "Windows shortcut (.lnk)")));
    }
    if b.starts_with(b"Rar!\x1a\x07") {
        return Some(d(Format::Rar, Class::Archive, tr("Archive RAR", "RAR archive")));
    }
    if b.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(d(Format::SevenZip, Class::Archive, tr("Archive 7-Zip", "7-Zip archive")));
    }
    if b.starts_with(&[0x1F, 0x8B]) {
        return Some(d(Format::Gzip, Class::Archive, tr("Archive GZIP", "GZIP archive")));
    }
    // Descripteur de volume ISO 9660 : « CD001 » à l'offset 0x8001.
    if b.get(0x8001..0x8006) == Some(b"CD001") {
        return Some(d(Format::Iso, Class::DiskImage, tr("Image disque ISO", "ISO disc image")));
    }
    if b.starts_with(b"SQLite format 3\0") {
        return Some(d(Format::Sqlite, Class::Database, tr("Base de données SQLite", "SQLite database")));
    }
    if b.starts_with(&[0x89, b'P', b'N', b'G']) {
        return Some(d(Format::Png, Class::Image, tr("Image PNG", "PNG image")));
    }
    if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(d(Format::Jpeg, Class::Image, tr("Image JPEG", "JPEG image")));
    }
    if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        return Some(d(Format::Gif, Class::Image, tr("Image GIF", "GIF image")));
    }
    // Conteneurs audio/vidéo courants : RIFF (WAV/AVI), ID3 (MP3), `ftyp` (MP4/MOV), Ogg, EBML (MKV/WebM). Le format précis n'importe pas ici.
    if b.starts_with(b"RIFF") || b.starts_with(b"ID3") || b.get(4..8) == Some(b"ftyp") || b.starts_with(b"OggS") || b.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some(d(Format::Unknown, Class::Media, tr("Fichier audio ou vidéo", "Audio or video file")));
    }
    None
}

/// Reconnaît un texte (brut, script ou page web) d'après son début et, en dernier recours, l'extension.
fn text_kind(b: &[u8], ext: &str) -> Option<Detected> {
    // On regarde le début. Critères : BOM UTF-16/UTF-8, ou majoritairement imprimable sans octets nuls, ou UTF-16 sans BOM (un octet sur deux nul).
    let head = &b[..b.len().min(4096)];
    let text_like = head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]) || head.starts_with(&[0xEF, 0xBB, 0xBF]) || (!has_nul_ratio(head) && printable_ratio(head) > 0.93) || (has_nul_ratio(head) && head.len() > 2 && head.iter().skip(1).step_by(2).filter(|&&x| x == 0).count() * 2 > head.len() / 2);
    if !text_like {
        return None;
    }
    let lower = String::from_utf8_lossy(head).to_lowercase();
    let trimmed = lower.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with("#!") {
        return Some(d(Format::Script, Class::Script, tr("Script (shebang)", "Script (shebang)")));
    }
    if trimmed.starts_with("<?php") || lower.contains("<?php") {
        return Some(d(Format::Script, Class::Script, tr("Script PHP", "PHP script")));
    }
    if trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html") || lower.contains("<script") {
        return Some(d(Format::Html, Class::Script, tr("Page HTML ou SVG avec contenu actif possible", "HTML or SVG page with possible active content")));
    }
    if matches!(ext, "ps1" | "psm1" | "psd1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta" | "bat" | "cmd" | "sh" | "py" | "pl" | "rb" | "php" | "asp" | "aspx" | "jsp" | "reg" | "inf" | "sct" | "vb") {
        return Some(d(Format::Script, Class::Script, tr("Script", "Script")));
    }
    Some(d(Format::Text, Class::Text, tr("Texte", "Text")))
}

/// Extensions qui, ouvertes d'un double clic, **exécutent** quelque chose sous Windows (ou macOS / Linux).
const RUNNABLE: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "msi", "msp", "lnk", "reg", "dll", "cpl", "sys", "gadget", "application", "appx", "msix",
    "chm", "inf", "sct", "ws", "vb", "url", "docm", "xlsm", "pptm", "dotm", "xlam", "xll", "sh", "run", "apk", "app", "pkg", "dmg", "command",
];

/// Extensions qui évoquent un document ou un média sans danger.
const HARMLESS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "avi", "mkv", "csv", "odt", "ods", "heic", "webp", "wav", "mov", "log", "md", "json", "xml",
];

/// Extension en minuscules, sans point, du dernier composant du chemin (séparateurs `/` et `\` acceptés) ; vide s'il n'y en a pas.
/// Les espaces et points finaux sont ignorés, comme le fait Windows (`rapport.exe ` donne `exe`).
pub fn extension(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).trim_end_matches([' ', '.']);
    base.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default()
}

/// Dernier composant d'un chemin, `/` ou `\`.
fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// Vrai si l'extension (minuscules, sans point) figure dans la liste des types qui s'exécutent.
pub fn is_runnable_ext(ext: &str) -> bool {
    RUNNABLE.contains(&ext)
}

/// Contrôles sur le nom seul (double extension, inversion du sens de lecture, espaces) et sur l'écart nom / contenu.
pub fn name_findings(name: &str, detected: &Detected) -> Vec<Finding> {
    let mut out = Vec::new();
    let base = base_name(name);
    let ext = extension(name);
    if base.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')) {
        out.push(Finding::new(
            Level::Critical,
            tr("Nom de fichier truqué (caractère d'inversion)", "Spoofed file name (reversal character)"),
            tr("Le nom contient un caractère invisible qui inverse le sens d'écriture : « photo\u{FF3F}gpj.exe » peut s'afficher « photoexe.jpg ». C'est une technique classique pour cacher la vraie extension.", "The name contains an invisible character that reverses the writing direction: “photo\u{FF3F}gpj.exe” can be displayed as “photoexe.jpg”. It is a classic technique for hiding the real extension."),
            tr("Ne l'ouvrez pas. Supprimez-le, ou analysez-le dans une machine virtuelle.", "Do not open it. Delete it, or analyse it in a virtual machine."),
        ));
    }
    let stem = base.trim_end_matches([' ', '.']);
    let parts: Vec<&str> = stem.split('.').collect();
    if parts.len() >= 3 || (parts.len() == 2 && !parts[0].is_empty()) {
        let before = parts[parts.len().saturating_sub(2)].trim().to_lowercase();
        if parts.len() >= 2 && HARMLESS.contains(&before.as_str()) && RUNNABLE.contains(&ext.as_str()) {
            out.push(Finding::new(
                Level::Critical,
                tr("Double extension", "Double extension"),
                tf!("Le nom finit par « .{before}.{ext} » : il imite un document « .{before} » mais c'est un fichier « .{ext} » qui s'exécute. Windows masque les extensions connues par défaut, ce qui rend le piège invisible.", "The name ends with “.{before}.{ext}”: it imitates a “.{before}” document but it is an “.{ext}” file that runs. Windows hides known extensions by default, which makes the trap invisible."),
                tr("Ne l'ouvrez pas. Dans l'Explorateur, activez Affichage > Afficher > Extensions de noms de fichiers.", "Do not open it. In File Explorer, turn on View > Show > File name extensions."),
            ));
        }
    }
    if base.contains("          ") {
        out.push(Finding::new(Level::High, tr("Nom rempli d'espaces", "Name padded with spaces"), tr("Une longue suite d'espaces repousse la vraie extension hors de la zone visible de l'Explorateur.", "A long run of spaces pushes the real extension out of the visible area of File Explorer."), tr("Vérifiez l'extension réelle (clic droit > Propriétés) avant toute ouverture.", "Check the real extension (right-click > Properties) before opening it.")));
    }
    if base.ends_with(' ') || base.ends_with('.') {
        out.push(Finding::new(Level::Medium, tr("Nom terminé par un espace ou un point", "Name ending with a space or a dot"), tr("Windows retire ces caractères, ce qui peut cacher la vraie nature du fichier.", "Windows removes these characters, which can hide the true nature of the file."), tr("Renommez-le et vérifiez son extension.", "Rename it and check its extension.")));
    }
    let content_runs = matches!(detected.class, Class::Executable | Class::Shortcut) || (detected.class == Class::Script && detected.format != Format::Html);
    if HARMLESS.contains(&ext.as_str()) && content_runs {
        out.push(Finding::new(
            Level::Critical,
            tr("Programme déguisé en document ou en média", "Program disguised as a document or media file"),
            tf!("Le nom annonce « .{ext} » mais le contenu est : {}. Un vrai fichier de ce type ne ressemble jamais à cela.", "The name says “.{ext}” but the content is: {}. A genuine file of this type never looks like this.", detected.label),
            tr("Ne l'ouvrez pas et ne l'exécutez pas. Supprimez-le.", "Do not open it and do not run it. Delete it."),
        ));
    } else if ext == "pdf" && detected.format != Format::Pdf && detected.class != Class::Unknown
        || matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "gif") && detected.class != Class::Image && detected.class != Class::Unknown && !content_runs
    {
        out.push(Finding::new(Level::Medium, tr("Le contenu ne correspond pas à l'extension", "The content does not match the extension"), tf!("Le nom annonce « .{ext} » mais le contenu est : {}.", "The name says “.{ext}” but the content is: {}.", detected.label), tr("Ne vous fiez pas à ce fichier tant que vous n'en connaissez pas l'origine.", "Do not trust this file until you know where it comes from.")));
    } else if RUNNABLE.contains(&ext.as_str()) && matches!(detected.class, Class::Image | Class::Media) {
        out.push(Finding::new(Level::Medium, tr("Extension exécutable sur un contenu inoffensif", "Executable extension on harmless content"), tf!("Le nom annonce « .{ext} » mais le contenu est : {}.", "The name says “.{ext}” but the content is: {}.", detected.label), tr("Renommez-le avec la bonne extension si vous êtes sûr de son origine.", "Rename it with the right extension if you are sure of where it comes from.")));
    }
    if RUNNABLE.contains(&ext.as_str()) && (content_runs || matches!(detected.class, Class::Unknown | Class::Archive | Class::DiskImage | Class::Document)) {
        let (level, why) = match ext.as_str() {
            "docm" | "xlsm" | "pptm" | "dotm" | "xlam" => (Level::Medium, tr("document Office pouvant contenir des macros", "Office document that can contain macros")),
            "iso" | "img" | "vhd" | "vhdx" => (Level::Medium, tr("image disque : son contenu échappe aux protections de téléchargement de Windows", "disc image: its contents escape Windows' download protections")),
            _ => (Level::Medium, tr("type de fichier qui s'exécute quand on l'ouvre", "file type that runs when you open it")),
        };
        out.push(Finding::new(level, &tf!("Extension « .{ext} » : {why}", "Extension “.{ext}”: {why}"), tr("Ce type de fichier peut lancer des commandes ; il n'est pas dangereux en soi, mais ne doit venir que d'une source de confiance.", "This type of file can run commands; it is not dangerous in itself, but it must only come from a trusted source."), tr("Vérifiez l'éditeur et l'origine avant de l'ouvrir.", "Check the publisher and the origin before opening it.")));
    }
    if matches!(ext.as_str(), "iso" | "img" | "vhd" | "vhdx") || matches!(detected.class, Class::DiskImage) {
        out.push(Finding::new(Level::Medium, tr("Image disque", "Disc image"), tr("Les fichiers contenus dans une image disque montée échappent à l'avertissement « fichier téléchargé depuis Internet » de Windows.", "The files inside a mounted disc image escape Windows' “file downloaded from the Internet” warning."), tr("Montez-la seulement si la source est sûre, puis analysez chaque fichier qu'elle contient.", "Mount it only if the source is safe, then analyse each file it contains.")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe_stub() -> Vec<u8> {
        let mut v = vec![0u8; 0x100];
        v[0] = b'M';
        v[1] = b'Z';
        v[0x3C] = 0x80;
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        v
    }

    #[test]
    fn real_types_are_recognized_from_content() {
        assert_eq!(detect(&pe_stub(), "jpg").format, Format::Pe);
        assert_eq!(detect(b"MZ pas un exe", "exe").label, "Exécutable DOS/Windows (MZ)");
        assert_eq!(detect(b"\x7fELF\x02\x01", "").format, Format::Elf);
        assert_eq!(detect(b"PK\x03\x04rest", "docx").format, Format::Zip);
        assert_eq!(detect(b"%PDF-1.7\n", "pdf").format, Format::Pdf);
        assert_eq!(detect(b"{\\rtf1\\ansi", "doc").format, Format::Rtf);
        assert_eq!(detect(b"SQLite format 3\0abc", "db").format, Format::Sqlite);
        assert_eq!(detect(&[0x89, b'P', b'N', b'G', 13, 10], "png").class, Class::Image);
        assert_eq!(detect(b"#!/bin/sh\necho", "").format, Format::Script);
        assert_eq!(detect(b"<?php echo 1;", "txt").format, Format::Script);
        assert_eq!(detect(b"<html><script>x</script>", "jpg").format, Format::Html);
        assert_eq!(detect(b"Bonjour, ceci est un texte.", "txt").format, Format::Text);
        assert_eq!(detect(b"Write-Host 1", "ps1").class, Class::Script);
        assert_eq!(detect(&[0u8, 159, 146, 150, 1, 2, 3, 200, 0, 0, 7, 9], "bin").class, Class::Unknown);
        let lnk = [0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46, 0];
        assert_eq!(detect(&lnk, "lnk").class, Class::Shortcut);
        let mut iso = vec![0u8; 0x8010];
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(detect(&iso, "iso").format, Format::Iso);
        let utf16: Vec<u8> = "Write-Host 'x'".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let mut with_bom = vec![0xFF, 0xFE];
        with_bom.extend(utf16);
        assert_eq!(detect(&with_bom, "ps1").class, Class::Script);
    }

    #[test]
    fn extensions_are_read_like_windows_does() {
        assert_eq!(extension("C:\\Users\\a\\Facture.PDF"), "pdf");
        assert_eq!(extension("/tmp/archive.tar.gz"), "gz");
        assert_eq!(extension("sans_extension"), "");
        assert_eq!(extension("rapport.exe "), "exe");
    }

    fn titles(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.title.as_str()).collect()
    }

    #[test]
    fn double_extensions_and_disguised_programs_are_critical() {
        let exe = detect(&pe_stub(), "exe");
        let f = name_findings("Facture_2026.pdf.exe", &exe);
        assert!(f.iter().any(|f| f.title == "Double extension" && f.level == Level::Critical), "{:?}", titles(&f));
        let f = name_findings("vacances.jpg", &exe);
        assert!(f.iter().any(|f| f.title.starts_with("Programme déguisé") && f.level == Level::Critical));
        let script = detect(b"#!/bin/sh\nrm x", "sh");
        assert!(name_findings("notes.txt", &script).iter().any(|f| f.title.starts_with("Programme déguisé")));
    }

    #[test]
    fn right_to_left_override_and_padding_are_caught() {
        let exe = detect(&pe_stub(), "exe");
        let f = name_findings("photo\u{202E}gpj.exe", &exe);
        assert!(f.iter().any(|f| f.title.starts_with("Nom de fichier truqué")));
        let f = name_findings(&format!("facture.pdf{}.exe", " ".repeat(20)), &exe);
        assert!(f.iter().any(|f| f.title == "Nom rempli d'espaces"));
        assert!(name_findings("a.exe.", &exe).iter().any(|f| f.title.starts_with("Nom terminé")));
    }

    #[test]
    fn honest_files_are_not_flagged() {
        let pdf = detect(b"%PDF-1.4", "pdf");
        assert!(name_findings("contrat.pdf", &pdf).is_empty());
        let png = detect(&[0x89, b'P', b'N', b'G'], "png");
        assert!(name_findings("logo.v2.final.png", &png).is_empty());
        let txt = detect(b"du texte simple", "txt");
        assert!(name_findings("notes.txt", &txt).is_empty());
        let exe = detect(&pe_stub(), "exe");
        let f = name_findings("setup.exe", &exe);
        assert!(f.iter().all(|f| f.level == Level::Medium), "{:?}", titles(&f));
    }

    #[test]
    fn mismatched_documents_are_reported() {
        let html = detect(b"<html><body>x</body></html>", "pdf");
        assert!(name_findings("facture.pdf", &html).iter().any(|f| f.title.starts_with("Le contenu ne correspond pas")));
        let text = detect(b"du texte", "jpg");
        assert!(name_findings("photo.jpg", &text).iter().any(|f| f.title.starts_with("Le contenu ne correspond pas")));
    }

    #[test]
    fn entropy_is_sane() {
        use super::super::model::entropy;
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7u8; 1000]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((entropy(&all) - 8.0).abs() < 0.001);
    }
}
