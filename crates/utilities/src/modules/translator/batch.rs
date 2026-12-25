//! Traduction par lot de fichiers texte : `.txt`, `.md` (code et mise en forme conservés) et sous-titres `.srt` / `.vtt`
//! (numéros, horaires et balises conservés). Le résultat est enregistré à côté de l'original sous le nom
//! `nom.<langue>.<extension>` (ou dans le dossier choisi) ; l'original n'est jamais modifié.

use std::fs;
use std::path::{Path, PathBuf};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{ProgressUpdate, UtilityError};

use super::api::is_quota_error;
use super::session::Session;

/// Taille et nombre maximaux : au-delà, on refuse plutôt que de saturer le service gratuit.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_FILE_CHARS: usize = 200_000;
pub const MAX_FILES: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Markdown,
    Subtitle,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Plain => tr("Texte", "Text"),
            Kind::Markdown => "Markdown",
            Kind::Subtitle => tr("Sous-titres", "Subtitles"),
        }
    }
}

/// Format d'après l'extension ; `None` pour un fichier qu'on ne traduit pas.
pub fn kind_of(path: &Path) -> Option<Kind> {
    match path.extension()?.to_string_lossy().to_lowercase().as_str() {
        "txt" | "text" => Some(Kind::Plain),
        "md" | "markdown" => Some(Kind::Markdown),
        "srt" | "vtt" => Some(Kind::Subtitle),
        _ => None,
    }
}

/// Un morceau du fichier : à garder tel quel, ou une ligne dont seul le centre est traduit.
#[derive(Debug, PartialEq, Eq)]
pub enum Piece {
    Fixed(String),
    Line { lead: String, core: String, trail: String },
}

pub fn segments(pieces: &[Piece]) -> usize {
    pieces.iter().filter(|p| matches!(p, Piece::Line { .. })).count()
}

fn split_ending(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

/// Longueur du préfixe Markdown (citation, titre, puce, numéro, case à cocher) au début d'une ligne.
fn markdown_prefix(text: &str) -> usize {
    let mut rest = text;
    let mut taken = 0;
    loop {
        let before = rest.len();
        if let Some(after) = rest.strip_prefix('>') {
            rest = after.trim_start_matches(' ');
        } else if rest.starts_with('#') {
            let hashes = rest.chars().take_while(|c| *c == '#').count();
            if hashes <= 6 && rest[hashes..].starts_with(' ') {
                rest = rest[hashes..].trim_start_matches(' ');
            }
        } else if matches!(rest.chars().next(), Some('-' | '*' | '+')) && rest[1..].starts_with(' ') {
            rest = rest[1..].trim_start_matches(' ');
            for task in ["[ ] ", "[x] ", "[X] "] {
                if let Some(after) = rest.strip_prefix(task) {
                    rest = after;
                }
            }
        } else {
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            if digits > 0 && digits <= 9 && matches!(rest[digits..].chars().next(), Some('.' | ')')) && rest[digits + 1..].starts_with(' ') {
                rest = rest[digits + 1..].trim_start_matches(' ');
            }
        }
        taken += before - rest.len();
        if rest.len() == before {
            return taken;
        }
    }
}

/// Longueur des balises (`<i>`, `{\an8}`) en tête de texte.
fn leading_tags(text: &str) -> usize {
    let mut rest = text;
    loop {
        let close = match rest.chars().next() {
            Some('<') => '>',
            Some('{') => '}',
            _ => break,
        };
        match rest.find(close) {
            Some(end) => rest = &rest[end + 1..],
            None => break,
        }
    }
    text.len() - rest.len()
}

/// Longueur des balises en fin de texte.
fn trailing_tags(text: &str) -> usize {
    let mut rest = text;
    loop {
        let open = match rest.chars().last() {
            Some('>') => '<',
            Some('}') => '{',
            _ => break,
        };
        match rest.rfind(open) {
            Some(start) => rest = &rest[..start],
            None => break,
        }
    }
    text.len() - rest.len()
}

/// Construit le morceau d'une ligne : `skip_front` octets de préfixe et `skip_back` octets de suffixe sont conservés.
fn line_piece(whole: &str, body: &str, ending: &str, kind: Kind) -> Piece {
    let start = body.len() - body.trim_start().len();
    let end = body.trim_end().len();
    let trimmed = &body[start..end];
    let front = match kind {
        Kind::Plain => 0,
        Kind::Markdown => markdown_prefix(trimmed),
        Kind::Subtitle => leading_tags(trimmed),
    };
    let rest = &trimmed[front..];
    let back = if kind == Kind::Subtitle { trailing_tags(rest).min(rest.len()) } else { 0 };
    let core = &rest[..rest.len() - back];
    if !core.chars().any(char::is_alphabetic) {
        return Piece::Fixed(whole.to_string());
    }
    Piece::Line {
        lead: body[..start + front].to_string(),
        core: core.to_string(),
        trail: format!("{}{ending}", &body[start + front + core.len()..]),
    }
}

/// Découpe un fichier en morceaux fixes et en lignes à traduire.
pub fn plan(kind: Kind, text: &str) -> Vec<Piece> {
    #[derive(PartialEq)]
    enum Block {
        Start,
        Fixed,
        ExpectTiming,
        Text,
    }
    let mut pieces = Vec::new();
    let mut in_fence = false;
    let mut block = Block::Start;
    for line in text.split_inclusive('\n') {
        let (body, ending) = split_ending(line);
        match kind {
            Kind::Plain => pieces.push(line_piece(line, body, ending, kind)),
            Kind::Markdown => {
                let trimmed = body.trim_start();
                if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                    in_fence = !in_fence;
                    pieces.push(Piece::Fixed(line.to_string()));
                } else if in_fence {
                    pieces.push(Piece::Fixed(line.to_string()));
                } else {
                    pieces.push(line_piece(line, body, ending, kind));
                }
            }
            Kind::Subtitle => {
                let trimmed = body.trim();
                if trimmed.is_empty() {
                    block = Block::Start;
                    pieces.push(Piece::Fixed(line.to_string()));
                    continue;
                }
                match block {
                    Block::Start => {
                        block = if trimmed.contains("-->") {
                            Block::Text
                        } else if ["WEBVTT", "NOTE", "STYLE", "REGION"].iter().any(|w| trimmed.starts_with(w)) {
                            Block::Fixed
                        } else {
                            Block::ExpectTiming
                        };
                        pieces.push(Piece::Fixed(line.to_string()));
                    }
                    Block::Fixed => pieces.push(Piece::Fixed(line.to_string())),
                    Block::ExpectTiming => {
                        block = if trimmed.contains("-->") { Block::Text } else { Block::Fixed };
                        pieces.push(Piece::Fixed(line.to_string()));
                    }
                    Block::Text => pieces.push(line_piece(line, body, ending, kind)),
                }
            }
        }
    }
    pieces
}

/// Traduit les lignes d'un plan ; `on_segment(fait, total)` est appelé avant chaque ligne.
pub fn translate_pieces(
    session: &mut Session,
    pieces: &[Piece],
    mut on_segment: impl FnMut(usize, usize),
) -> Result<String, UtilityError> {
    let total = segments(pieces);
    let mut done = 0;
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Fixed(text) => out.push_str(text),
            Piece::Line { lead, core, trail } => {
                on_segment(done, total);
                out.push_str(lead);
                out.push_str(&session.segment(core)?);
                out.push_str(trail);
                done += 1;
            }
        }
    }
    Ok(out)
}

/// Contenu lu d'un fichier.
#[derive(Debug)]
pub struct Source {
    pub text: String,
    /// Le fichier commençait par la marque UTF-8 (« BOM ») : on la remet à l'écriture.
    pub bom: bool,
    /// Le fichier n'était pas en UTF-8 : lu comme du Windows-1252, écrit en UTF-8.
    pub legacy: bool,
}

const CP1252: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ',
    '\u{9d}', 'ž', 'Ÿ',
];

/// Décode du Windows-1252 (l'encodage de beaucoup de vieux fichiers de sous-titres).
pub fn decode_windows_1252(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| match *b {
            0x80..=0x9F => CP1252[(*b - 0x80) as usize],
            other => other as char,
        })
        .collect()
}

pub fn read_source(path: &Path) -> Result<Source, UtilityError> {
    let size = fs::metadata(path).map_err(|e| UtilityError::Failed(tf!("Lecture impossible : {e}", "Unable to read: {e}")))?.len();
    if size > MAX_FILE_BYTES {
        return Err(UtilityError::InvalidInput(tf!("fichier trop gros ({} Mo) : {} Mo au plus", "file too large ({} MB): {} MB at most", size / 1024 / 1024, MAX_FILE_BYTES / 1024 / 1024)));
    }
    let bytes = fs::read(path).map_err(|e| UtilityError::Failed(tf!("Lecture impossible : {e}", "Unable to read: {e}")))?;
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(UtilityError::InvalidInput(tr("encodage UTF-16 non géré : enregistrez le fichier en UTF-8", "UTF-16 encoding not supported: save the file as UTF-8").into()));
    }
    if bytes.contains(&0) {
        return Err(UtilityError::InvalidInput(tr("ce fichier n'est pas du texte", "this file is not text").into()));
    }
    let (bytes, bom) = match bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        Some(rest) => (rest.to_vec(), true),
        None => (bytes, false),
    };
    let (text, legacy) = match String::from_utf8(bytes) {
        Ok(text) => (text, false),
        Err(error) => (decode_windows_1252(error.as_bytes()), true),
    };
    let length = text.chars().count();
    if length > MAX_FILE_CHARS {
        return Err(UtilityError::InvalidInput(tf!("fichier trop long ({length} caractères) : {MAX_FILE_CHARS} au plus", "file too long ({length} characters): {MAX_FILE_CHARS} at most")));
    }
    Ok(Source { text, bom, legacy })
}

/// Chemin de la traduction : `nom.<langue>.<extension>`, à côté de l'original ou dans `out_dir`.
pub fn output_path(source: &Path, out_dir: Option<&Path>, to: &str) -> PathBuf {
    let stem = source.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| tr("traduction", "translation").into());
    let name = match source.extension() {
        Some(ext) => format!("{stem}.{to}.{}", ext.to_string_lossy()),
        None => format!("{stem}.{to}"),
    };
    out_dir.map(Path::to_path_buf).or_else(|| source.parent().map(Path::to_path_buf)).unwrap_or_default().join(name)
}

/// Le nom ressemble-t-il déjà à une traduction vers `to` (`film.fr.srt`) ?
pub fn is_translation_of(source: &Path, to: &str) -> bool {
    source.file_stem().is_some_and(|s| s.to_string_lossy().to_lowercase().ends_with(&format!(".{}", to.to_lowercase())))
}

/// Contenu d'un dossier : les fichiers à traduire, ceux qui sont déjà des traductions vers la langue demandée
/// (`film.fr.srt`, laissés de côté) et le nombre de fichiers en trop.
#[derive(Debug, Default)]
pub struct Listing {
    pub files: Vec<PathBuf>,
    pub translations: usize,
    pub extra: usize,
}

/// Fichiers traduisibles du dossier (premier niveau seulement, liens ignorés), triés par nom.
pub fn list_folder(folder: &Path, to: &str) -> Listing {
    let mut files: Vec<PathBuf> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()) && kind_of(p).is_some())
        .collect();
    files.sort();
    let total = files.len();
    files.retain(|p| !is_translation_of(p, to));
    let translations = total - files.len();
    let extra = files.len().saturating_sub(MAX_FILES);
    files.truncate(MAX_FILES);
    Listing { files, translations, extra }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Done,
    Skipped(String),
    /// Traduction arrêtée (limite du service, réseau) : ce qui est fait reste dans la mémoire.
    Interrupted(String),
    Failed(String),
}

pub struct FileResult {
    pub name: String,
    pub kind: Option<Kind>,
    pub segments: usize,
    pub reused: usize,
    pub sent: usize,
    pub status: Status,
    pub output: Option<PathBuf>,
    pub note: String,
}

impl FileResult {
    fn new(path: &Path, status: Status) -> Self {
        FileResult {
            name: path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned()),
            kind: kind_of(path),
            segments: 0,
            reused: 0,
            sent: 0,
            status,
            output: None,
            note: String::new(),
        }
    }
}

/// Traduit les fichiers un par un. S'arrête à la première erreur du service : les suivants sont marqués non traités.
pub fn run(
    session: &mut Session,
    files: &[PathBuf],
    out_dir: Option<&Path>,
    to: &str,
    overwrite: bool,
    progress: &dyn Fn(ProgressUpdate),
) -> Vec<FileResult> {
    let mut results: Vec<FileResult> = Vec::new();
    let mut stopped: Option<String> = None;
    for (index, path) in files.iter().enumerate() {
        let mut result = FileResult::new(path, Status::Done);
        if let Some(reason) = &stopped {
            result.status = Status::Skipped(tf!("non traité : {reason}", "not processed: {reason}"));
            results.push(result);
            continue;
        }
        let Some(kind) = kind_of(path) else {
            result.status = Status::Skipped(tr("format non géré (.txt, .md, .srt et .vtt seulement)", "unsupported format (.txt, .md, .srt and .vtt only)").into());
            results.push(result);
            continue;
        };
        let output = output_path(path, out_dir, to);
        result.output = Some(output.clone());
        if is_translation_of(path, to) {
            result.status = Status::Skipped(tf!("c'est déjà une traduction « {to} »", "this is already a “{to}” translation"));
        } else if output.exists() && !overwrite {
            result.status = Status::Skipped(tr("déjà traduit (cochez « Écraser » pour recommencer)", "already translated (tick “Overwrite” to start again)").into());
        } else {
            match translate_file(session, path, kind, &output, &mut result, |done, total| {
                progress(ProgressUpdate::new(
                    index as f64 / files.len() as f64 + (done as f64 / total.max(1) as f64) / files.len() as f64,
                    tf!("Fichier {} sur {} : {} (ligne {} sur {total})", "File {} of {}: {} (line {} of {total})", index + 1, files.len(), path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()), done + 1),
                ));
            }) {
                Ok(()) => {}
                Err(Failure::Service(error)) => {
                    let why = if is_quota_error(&error) {
                        tr("limite gratuite du service atteinte : relancez plus tard, les phrases déjà traduites sont gardées dans la mémoire", "free limit of the service reached: try again later, the sentences already translated are kept in the memory").to_string()
                    } else {
                        error.to_string()
                    };
                    result.status = Status::Interrupted(why.clone());
                    result.output = None;
                    stopped = Some(tf!("traduction interrompue ({why})", "translation interrupted ({why})"));
                }
                Err(Failure::File(message)) => {
                    result.status = Status::Failed(message);
                    result.output = None;
                }
            }
        }
        results.push(result);
    }
    results
}

enum Failure {
    Service(UtilityError),
    File(String),
}

fn translate_file(
    session: &mut Session,
    path: &Path,
    kind: Kind,
    output: &Path,
    result: &mut FileResult,
    on_segment: impl FnMut(usize, usize),
) -> Result<(), Failure> {
    let source = read_source(path).map_err(|e| Failure::File(e.to_string()))?;
    let pieces = plan(kind, &source.text);
    result.segments = segments(&pieces);
    let (reused, sent) = (session.reused, session.sent);
    let outcome = translate_pieces(session, &pieces, on_segment);
    result.reused = session.reused - reused;
    result.sent = session.sent - sent;
    let translated = outcome.map_err(Failure::Service)?;
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| Failure::File(tf!("dossier de sortie : {e}", "output folder: {e}")))?;
    }
    let mut bytes = Vec::new();
    if source.bom {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(translated.as_bytes());
    fs::write(output, bytes).map_err(|e| Failure::File(tf!("écriture impossible : {e}", "writing impossible: {e}")))?;
    if source.legacy {
        result.note = tr("lu en Windows-1252, écrit en UTF-8", "read as Windows-1252, written as UTF-8").into();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(lead: &str, core: &str, trail: &str) -> Piece {
        Piece::Line { lead: lead.into(), core: core.into(), trail: trail.into() }
    }

    fn cores(pieces: &[Piece]) -> Vec<&str> {
        pieces.iter().filter_map(|p| if let Piece::Line { core, .. } = p { Some(core.as_str()) } else { None }).collect()
    }

    /// Reconstitue le fichier sans rien traduire : doit redonner le texte d'origine, octet pour octet.
    fn rebuild(pieces: &[Piece]) -> String {
        pieces
            .iter()
            .map(|p| match p {
                Piece::Fixed(t) => t.clone(),
                Piece::Line { lead, core, trail } => format!("{lead}{core}{trail}"),
            })
            .collect()
    }

    #[test]
    fn formats_are_recognised_by_extension() {
        assert_eq!(kind_of(Path::new("a.TXT")), Some(Kind::Plain));
        assert_eq!(kind_of(Path::new("a.md")), Some(Kind::Markdown));
        assert_eq!(kind_of(Path::new("a.srt")), Some(Kind::Subtitle));
        assert_eq!(kind_of(Path::new("a.VTT")), Some(Kind::Subtitle));
        assert_eq!(kind_of(Path::new("a.docx")), None);
        assert_eq!(kind_of(Path::new("sans_extension")), None);
    }

    #[test]
    fn plain_text_keeps_indentation_endings_and_skips_lines_without_letters() {
        let text = "  Bonjour le monde  \r\n\r\n12345\r\n---\r\nDernière ligne";
        let pieces = plan(Kind::Plain, text);
        assert_eq!(cores(&pieces), ["Bonjour le monde", "Dernière ligne"]);
        assert_eq!(pieces[0], line("  ", "Bonjour le monde", "  \r\n"));
        assert_eq!(pieces[4], line("", "Dernière ligne", ""));
        assert_eq!(rebuild(&pieces), text);
    }

    #[test]
    fn markdown_keeps_markers_and_code_blocks() {
        let text = "# Titre principal\n\nUn paragraphe.\n\n- première puce\n  - sous-puce\n1. étape un\n> citation ici\n- [x] tâche faite\n\n```rust\nlet bonjour = \"monde\";\n```\n\nFin du texte.\n---\n";
        let pieces = plan(Kind::Markdown, text);
        assert_eq!(cores(&pieces), ["Titre principal", "Un paragraphe.", "première puce", "sous-puce", "étape un", "citation ici", "tâche faite", "Fin du texte."]);
        assert_eq!(pieces[0], line("# ", "Titre principal", "\n"));
        assert_eq!(pieces[4], line("- ", "première puce", "\n"));
        assert_eq!(pieces[7], line("> ", "citation ici", "\n"));
        assert_eq!(pieces[8], line("- [x] ", "tâche faite", "\n"));
        assert_eq!(rebuild(&pieces), text);
        // le bloc de code n'est jamais traduit, ni la fin d'un bloc non refermé
        assert!(!cores(&pieces).iter().any(|c| c.contains("bonjour")));
        assert_eq!(cores(&plan(Kind::Markdown, "```\ncode ouvert\nlignes sans fin")), Vec::<&str>::new());
    }

    #[test]
    fn srt_subtitles_keep_numbers_timecodes_and_tags() {
        let text = "1\n00:00:01,000 --> 00:00:03,000\n<i>Bonjour tout le monde.</i>\nComment allez-vous ?\n\n2\n00:00:04,000 --> 00:00:06,000\n{\\an8}Très bien, merci !\n\n3\n00:00:07,000 --> 00:00:08,000\n♪\n";
        let pieces = plan(Kind::Subtitle, text);
        assert_eq!(cores(&pieces), ["Bonjour tout le monde.", "Comment allez-vous ?", "Très bien, merci !"]);
        assert_eq!(pieces[2], line("<i>", "Bonjour tout le monde.", "</i>\n"));
        assert_eq!(pieces[7], line("{\\an8}", "Très bien, merci !", "\n"));
        assert_eq!(rebuild(&pieces), text);
    }

    #[test]
    fn vtt_headers_notes_styles_and_cue_ids_are_kept() {
        let text = "WEBVTT - Titre du fichier\n\nNOTE Une remarque du traducteur\nsur deux lignes\n\nSTYLE\n::cue { color: red }\n\nintro\n00:00:01.000 --> 00:00:02.000 align:start\nBienvenue !\n\n00:00:03.000 --> 00:00:04.000\nSans identifiant.\n";
        let pieces = plan(Kind::Subtitle, text);
        assert_eq!(cores(&pieces), ["Bienvenue !", "Sans identifiant."]);
        assert_eq!(rebuild(&pieces), text);
        // un bloc dont la deuxième ligne n'est pas un horaire reste intact par prudence
        assert!(cores(&plan(Kind::Subtitle, "titre\nautre ligne\nencore\n")).is_empty());
    }

    #[test]
    fn windows_1252_text_is_decoded_and_utf8_is_left_alone() {
        assert_eq!(decode_windows_1252(b"caf\xE9 \x93cit\xE9\x94 \x80 5"), "café “cité” € 5");
        let dir = std::env::temp_dir().join(format!("mt-batch-enc-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("vieux.srt"), b"1\r\n00:00:01,000 --> 00:00:02,000\r\nCaf\xE9\r\n").unwrap();
        let source = read_source(&dir.join("vieux.srt")).unwrap();
        assert!(source.legacy && !source.bom && source.text.contains("Café"));
        fs::write(dir.join("neuf.txt"), "\u{feff}Déjà en UTF-8".as_bytes()).unwrap();
        let source = read_source(&dir.join("neuf.txt")).unwrap();
        assert!(!source.legacy && source.bom && source.text == "Déjà en UTF-8");
        fs::write(dir.join("u16.txt"), [0xFF, 0xFE, b'a', 0]).unwrap();
        assert!(read_source(&dir.join("u16.txt")).unwrap_err().to_string().contains("UTF-16"));
        fs::write(dir.join("binaire.txt"), [1, 2, 0, 3]).unwrap();
        assert!(read_source(&dir.join("binaire.txt")).unwrap_err().to_string().contains("pas du texte"));
        fs::write(dir.join("long.txt"), "a".repeat(MAX_FILE_CHARS + 1)).unwrap();
        assert!(read_source(&dir.join("long.txt")).unwrap_err().to_string().contains("trop long"));
        assert!(read_source(&dir.join("absent.txt")).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn output_names_carry_the_target_language() {
        assert_eq!(output_path(Path::new("/a/film.srt"), None, "fr"), Path::new("/a/film.fr.srt"));
        assert_eq!(output_path(Path::new("/a/notes.md"), Some(Path::new("/sortie")), "zh-CN"), Path::new("/sortie/notes.zh-CN.md"));
        assert_eq!(output_path(Path::new("/a/README"), None, "de"), Path::new("/a/README.de"));
        assert!(is_translation_of(Path::new("/a/film.fr.srt"), "fr"));
        assert!(is_translation_of(Path::new("/a/film.FR.srt"), "fr"));
        assert!(!is_translation_of(Path::new("/a/film.fr.srt"), "en"));
        assert!(!is_translation_of(Path::new("/a/france.srt"), "fr"));
    }

    #[test]
    fn a_folder_lists_only_translatable_files_in_name_order() {
        let dir = std::env::temp_dir().join(format!("mt-batch-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sous")).unwrap();
        for name in ["b.txt", "a.md", "c.srt", "image.png", "d.docx"] {
            fs::write(dir.join(name), "x").unwrap();
        }
        fs::write(dir.join("sous").join("e.txt"), "x").unwrap();
        fs::write(dir.join("b.fr.txt"), "x").unwrap();
        fs::write(dir.join("c.EN.srt"), "x").unwrap();
        let listing = list_folder(&dir, "fr");
        let names: Vec<String> = listing.files.iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["a.md", "b.txt", "c.EN.srt", "c.srt"]);
        assert_eq!((listing.translations, listing.extra), (1, 0));
        let listing = list_folder(&dir, "en");
        assert_eq!(listing.files.len(), 4);
        assert_eq!(listing.translations, 1, "la casse du code de langue ne compte pas");
        fs::remove_dir_all(&dir).ok();
    }
}
