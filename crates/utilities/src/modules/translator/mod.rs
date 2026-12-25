//! « Traducteur » : traduit un texte ou des fichiers entre plus de 60 langues, parmi les plus parlées au monde.
//!
//! Le texte est envoyé au service gratuit MyMemory (internet requis, aucun compte).
//! Les longs textes sont découpés en morceaux (le service en accepte 500 octets à la fois)
//! et la barre de progression indique le morceau en cours. Une **mémoire de traduction** locale garde les phrases déjà
//! traduites (reprise gratuite d'une version à l'autre, et reprise d'une traduction interrompue), et la **traduction par lot**
//! traduit des fichiers `.txt`, `.md`, `.srt` et `.vtt` en conservant leur structure.
//!
//! - `languages.rs` : la liste des langues ;
//! - `chunks.rs`    : le découpage du texte, sans perte ;
//! - `api.rs`       : les appels au service et la lecture des réponses ;
//! - `memory.rs`    : la mémoire de traduction (fichier JSON local) ;
//! - `session.rs`   : mémoire d'abord, service ensuite, et compteurs ;
//! - `batch.rs`     : les fichiers : formats, lecture, écriture, arrêt propre.

mod api;
mod batch;
mod chunks;
mod detect;
mod languages;
mod memory;
mod session;

use std::path::{Path, PathBuf};

use multitool_core::{
    Field, Grid, Input, Output, ProgressUpdate, Registry, Utility, UtilityError, UtilityInfo,
};
use serde_json::json;

use batch::Status;
use languages::{name_of, AUTO, LANGUAGES};
use memory::Memory;
use session::Session;

/// Taille maximale d'un morceau envoyé au service (sa limite est de 500 octets).
const CHUNK_BYTES: usize = 450;
/// Longueur maximale d'un texte saisi, pour garder un traitement raisonnable (les fichiers ont leur propre limite).
const MAX_CHARS: usize = 10_000;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(Translator::new()));
}

pub struct Translator {
    base_url: String,
    /// Dossier de la mémoire de traduction.
    memory_dir: PathBuf,
}

impl Translator {
    fn new() -> Self {
        // Variable d'environnement réservée aux essais : pointer vers un autre serveur.
        let base_url =
            std::env::var("MULTITOOL_TRANSLATE_URL").unwrap_or_else(|_| api::DEFAULT_URL.into());
        Self { base_url, memory_dir: memory::default_dir() }
    }

    /// Mémoire demandée par le champ « memory » : `off` (aucune), `clear` (vidée puis utilisée) ou `use` (par défaut).
    fn open_memory(&self, input: &Input) -> Option<Memory> {
        match input.string("memory").as_str() {
            "off" => None,
            "clear" => {
                let mut memory = Memory::open(&self.memory_dir);
                memory.clear();
                Some(memory)
            }
            _ => Some(Memory::open(&self.memory_dir)),
        }
    }
}

impl Utility for Translator {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "translator",
            "Traducteur",
            "Traduit un texte, ou des fichiers entiers (.txt, .md, sous-titres .srt et .vtt), entre plus de 60 langues, avec une mémoire de traduction locale. Nécessite internet.",
            "Texte",
        ).order(10)
    }

    fn fields(&self) -> Vec<Field> {
        let mut source: Vec<(&str, &str)> = vec![(AUTO, "Détecter la langue")];
        source.extend(LANGUAGES.iter().copied());
        vec![
            Field::textarea("text", "Texte à traduire (ou un fichier ou un dossier ci-dessous)")
                .placeholder("Saisissez ou collez votre texte ici")
                .optional(),
            Field::file("file", "…ou un fichier à traduire (.txt, .md, .srt ou .vtt)").optional(),
            Field::folder("folder", "…ou un dossier de fichiers à traduire d'un coup (traduction par lot)")
                .default_value(json!(""))
                .optional(),
            Field::folder("output", "Dossier où enregistrer les traductions (vide = à côté des originaux)")
                .default_value(json!(""))
                .optional(),
            Field::select("from", "Langue d'origine", &source).default_value(json!(AUTO)),
            Field::select("to", "Traduire en", LANGUAGES).default_value(json!("fr")),
            Field::text("email", "Adresse e-mail (facultatif : relève la limite quotidienne gratuite)")
                .optional(),
            Field::select(
                "memory",
                "Mémoire de traduction locale (reprend les phrases déjà traduites)",
                &[
                    ("use", "Utiliser et enrichir"),
                    ("off", "Ne pas l'utiliser"),
                    ("clear", "La vider, puis l'utiliser"),
                ],
            )
            .default_value(json!("use")),
            Field::checkbox("overwrite", "Fichiers : écraser les traductions déjà enregistrées"),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(
        &self,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let given = given_source(input)?;
        let (from, to) = languages_of(input)?;
        let email = email_of(input)?;
        // Les fichiers à traduire sont vérifiés avant tout envoi.
        let source = load_source(given, &to)?;

        let client = api::Client::new(&self.base_url, email);
        let service_from = if from == AUTO { "Autodetect" } else { from.as_str() };
        let mut session = Session::new(&client, self.open_memory(input), &from, service_from, &to);
        let origin = if from == AUTO {
            "langue détectée automatiquement".to_string()
        } else {
            name_of(&from).to_string()
        };

        match source {
            Source::Files(files) => {
                let output = input.string("output");
                let output = output.trim().trim_matches('"');
                let out_dir = (!output.is_empty()).then(|| Path::new(output));
                let results = batch::run(&mut session, &files.paths, out_dir, &to, input.bool("overwrite"), progress);
                session.save();
                progress(ProgressUpdate::new(1.0, "Traduction terminée"));
                let counts = Counts { extra: files.extra, translations: files.translations };
                Ok(batch_report(&session, &results, counts, &origin, &to, out_dir))
            }
            Source::Text(text) => translate_text(&mut session, &text, &Languages { from: &from, to: &to, origin: &origin }, progress),
        }
    }
}

/// Ce que l'utilisateur a rempli : un seul des trois champs, déjà vérifié (longueur du texte comprise).
enum Given {
    Text(String),
    File(String),
    Folder(String),
}

fn given_source(input: &Input) -> Result<Given, UtilityError> {
    let text = input.string("text");
    let file = input.string("file");
    let file = file.trim().trim_matches('"');
    let folder = input.string("folder");
    let folder = folder.trim().trim_matches('"');
    let given = [!text.trim().is_empty(), !file.is_empty(), !folder.is_empty()];
    match given.iter().filter(|g| **g).count() {
        0 => {
            return Err(UtilityError::InvalidInput(
                "Saisissez le texte à traduire, ou choisissez un fichier ou un dossier.".into(),
            ))
        }
        1 => {}
        _ => {
            return Err(UtilityError::InvalidInput(
                "Remplissez un seul des trois champs : le texte, le fichier ou le dossier.".into(),
            ))
        }
    }
    if given[0] {
        let length = text.chars().count();
        if length > MAX_CHARS {
            return Err(UtilityError::InvalidInput(format!(
                "Texte trop long ({length} caractères) : le maximum est {MAX_CHARS}. Traduisez-le en plusieurs fois, ou enregistrez-le dans un fichier."
            )));
        }
        Ok(Given::Text(text))
    } else if given[1] {
        Ok(Given::File(file.to_string()))
    } else {
        Ok(Given::Folder(folder.to_string()))
    }
}

/// Langue d'origine (ou détection automatique) et langue de traduction, vérifiées.
fn languages_of(input: &Input) -> Result<(String, String), UtilityError> {
    let from = input.string("from");
    let from = if from.is_empty() { AUTO.to_string() } else { from };
    let to = input.string("to");
    if from != AUTO && !languages::is_known(&from) {
        return Err(UtilityError::InvalidInput(format!("Langue d'origine inconnue : « {from} »."))); 
    }
    if !languages::is_known(&to) {
        return Err(UtilityError::InvalidInput(
            "Choisissez la langue dans laquelle traduire.".into(),
        ));
    }
    if from == to {
        return Err(UtilityError::InvalidInput(
            "La langue d'origine et la langue de traduction sont identiques.".into(),
        ));
    }
    Ok((from, to))
}

/// Adresse e-mail facultative (elle relève la limite quotidienne du service).
fn email_of(input: &Input) -> Result<Option<String>, UtilityError> {
    let email = input.string("email");
    let email = email.trim();
    if !email.is_empty() && !email.contains('@') {
        return Err(UtilityError::InvalidInput(
            "L'adresse e-mail n'est pas valide (il manque le « @ »).".into(),
        ));
    }
    Ok((!email.is_empty()).then(|| email.to_string()))
}

/// Fichiers à traduire, avec ce qui a été laissé de côté.
struct Files {
    paths: Vec<PathBuf>,
    extra: usize,
    translations: usize,
}

/// Ce qu'il y a à traduire : le texte saisi, ou des fichiers dont l'existence et le format sont vérifiés.
enum Source {
    Text(String),
    Files(Files),
}

fn load_source(given: Given, to: &str) -> Result<Source, UtilityError> {
    match given {
        Given::Text(text) => Ok(Source::Text(text)),
        Given::File(file) => {
            let path = Path::new(&file);
            let meta = std::fs::metadata(path).map_err(|_| UtilityError::InvalidInput("Fichier introuvable : vérifiez le chemin.".into()))?;
            if !meta.is_file() {
                return Err(UtilityError::InvalidInput("Ce chemin est un dossier : utilisez le champ « dossier ».".into()));
            }
            if batch::kind_of(path).is_none() {
                return Err(UtilityError::InvalidInput("Format non géré : seuls les fichiers .txt, .md, .srt et .vtt se traduisent.".into()));
            }
            Ok(Source::Files(Files { paths: vec![path.to_path_buf()], extra: 0, translations: 0 }))
        }
        Given::Folder(folder) => {
            let path = Path::new(&folder);
            if !path.is_dir() {
                return Err(UtilityError::InvalidInput("Dossier introuvable : vérifiez le chemin.".into()));
            }
            let listing = batch::list_folder(path, to);
            if listing.files.is_empty() {
                return Err(UtilityError::InvalidInput(if listing.translations > 0 {
                    format!("Ce dossier ne contient que des traductions « {to} » déjà faites : aucun fichier à traduire.")
                } else {
                    "Aucun fichier .txt, .md, .srt ou .vtt dans ce dossier.".into()
                }));
            }
            Ok(Source::Files(Files { paths: listing.files, extra: listing.extra, translations: listing.translations }))
        }
    }
}

/// Langues de la traduction en cours, et comment les annoncer.
struct Languages<'a> {
    from: &'a str,
    to: &'a str,
    /// « langue détectée automatiquement » ou le nom de la langue d'origine.
    origin: &'a str,
}

/// Traduit le texte saisi et résume la traduction (parties envoyées, mémoire, langue estimée).
fn translate_text(session: &mut Session, text: &str, languages: &Languages, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let result = session.text(text, progress);
    session.save();
    let translated = result?;

    let guess = if languages.from == AUTO { detect::detect(text) } else { None };
    let mut rows = vec![
        ("Traduction".to_string(), format!("{} → {}", languages.origin, name_of(languages.to))),
        ("Caractères traduits".to_string(), text.chars().count().to_string()),
        ("Parties envoyées".to_string(), session.sent.to_string()),
    ];
    if session.has_memory() {
        rows.push(("Mémoire de traduction".to_string(), memory_line(session)));
    }
    if let Some((code, confidence)) = guess {
        let mut line = format!("{} (confiance estimée {confidence} %)", name_of(code));
        if code == languages.to {
            line.push_str(" : le texte semble déjà être dans la langue demandée");
        }
        rows.push(("Langue du texte (estimation locale)".to_string(), line));
    }
    if let Some(warning) = &session.memory_warning {
        rows.push(("Mémoire de traduction : avertissement".to_string(), warning.clone()));
    }
    Ok(Output::table(rows).with_text(translated))
}

/// « 3 reprise(s), 2 envoyée(s) au service ; 15 phrase(s) en mémoire (chemin) ».
fn memory_line(session: &Session) -> String {
    let place = session.memory_path().map(|p| format!(" ({p})")).unwrap_or_default();
    format!("{} phrase(s) reprise(s), {} envoyée(s) au service ; {} en mémoire{place}", session.reused, session.sent, session.memory_len())
}

/// Fichiers du dossier laissés de côté avant la traduction.
struct Counts {
    /// Fichiers au-delà de la limite par traduction.
    extra: usize,
    /// Fichiers qui sont déjà des traductions vers la langue demandée.
    translations: usize,
}

/// Rapport d'une traduction par lot : une ligne de résumé par sujet et un tableau fichier par fichier.
fn batch_report(session: &Session, results: &[batch::FileResult], counts: Counts, origin: &str, to: &str, out_dir: Option<&Path>) -> Output {
    let count = |wanted: fn(&Status) -> bool| results.iter().filter(|r| wanted(&r.status)).count();
    let done = count(|s| matches!(s, Status::Done));
    let skipped = count(|s| matches!(s, Status::Skipped(_)));
    let failed = count(|s| matches!(s, Status::Failed(_)));
    let mut rows = vec![
        ("Traduction".to_string(), format!("{origin} → {}", name_of(to))),
        ("Fichiers traduits".to_string(), format!("{done} sur {}", results.len())),
    ];
    if skipped > 0 {
        rows.push(("Fichiers ignorés".to_string(), skipped.to_string()));
    }
    if failed > 0 {
        rows.push(("Fichiers en erreur".to_string(), failed.to_string()));
    }
    if let Some(reason) = results.iter().find_map(|r| if let Status::Interrupted(why) = &r.status { Some(why.clone()) } else { None }) {
        rows.push(("Traduction interrompue".to_string(), reason));
        if session.has_memory() {
            rows.push(("Pour reprendre".to_string(), "relancez la même traduction : les lignes déjà traduites viennent de la mémoire, seul le reste est envoyé au service".to_string()));
        } else {
            rows.push(("Pour reprendre".to_string(), "la mémoire de traduction est désactivée : rien n'a été gardé. Activez-la pour pouvoir reprendre sans tout renvoyer".to_string()));
        }
    }
    if counts.translations > 0 {
        rows.push(("Traductions déjà présentes".to_string(), format!("{} fichier(s) déjà nommé(s) « .{to} » laissé(s) de côté", counts.translations)));
    }
    if counts.extra > 0 {
        rows.push(("Fichiers non traités".to_string(), format!("{} de plus : {} fichiers au plus par traduction, relancez pour les suivants", counts.extra, batch::MAX_FILES)));
    }
    rows.push(("Lignes reprises de la mémoire".to_string(), session.reused.to_string()));
    rows.push(("Lignes envoyées au service".to_string(), session.sent.to_string()));
    if session.has_memory() {
        rows.push(("Mémoire de traduction".to_string(), format!("{} phrase(s)", session.memory_len())));
    }
    if let Some(dir) = out_dir {
        rows.push(("Dossier d'enregistrement".to_string(), dir.display().to_string()));
    }
    if let Some(warning) = &session.memory_warning {
        rows.push(("Mémoire de traduction : avertissement".to_string(), warning.clone()));
    }
    let mut grid = Grid::new(&["Fichier", "Format", "Lignes", "Mémoire", "Service", "État", "Enregistré sous"]);
    for result in results {
        let state = match &result.status {
            Status::Done if result.note.is_empty() => "Traduit".to_string(),
            Status::Done => format!("Traduit ({})", result.note),
            Status::Skipped(why) => format!("Ignoré : {why}"),
            Status::Interrupted(why) => format!("Interrompu : {why}"),
            Status::Failed(why) => format!("Erreur : {why}"),
        };
        grid.push(vec![
            result.name.clone(),
            result.kind.map_or("—", batch::Kind::label).to_string(),
            result.segments.to_string(),
            result.reused.to_string(),
            result.sent.to_string(),
            state,
            result.output.as_ref().filter(|_| matches!(result.status, Status::Done)).map_or_else(|| "—".to_string(), |p| p.display().to_string()),
        ]);
    }
    let note = "Les fichiers originaux ne sont jamais modifiés. Les numéros, horaires et balises des sous-titres, le code et la mise en forme du Markdown sont conservés ; seules les lignes de texte sont envoyées au service MyMemory. \
La mémoire de traduction (fichier translation_memory.json, sur cet ordinateur seulement) contient en clair les phrases que vous avez traduites ; choisissez « La vider » pour l'effacer.";
    Output::table(rows).with_grid(grid).with_text(note)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(String, String, Option<String>)>>>;

    fn percent_decode(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'%' => {
                    out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap());
                    i += 3;
                }
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).unwrap()
    }

    /// Faux MyMemory : répond « <langue cible>texte ». Les mots-clés QUOTA et FAIL500
    /// dans le texte déclenchent les réponses d'erreur correspondantes.
    fn mock_server() -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/get", listener.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buffer[..n]),
                        }
                    }
                    let request = String::from_utf8_lossy(&request).to_string();
                    let target = request.lines().next().unwrap().split(' ').nth(1).unwrap().to_string();
                    let query = target.split_once('?').map_or("", |(_, q)| q);
                    let param = |name: &str| {
                        query
                            .split('&')
                            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
                            .map(percent_decode)
                    };
                    let q = param("q").unwrap_or_default();
                    let pair = param("langpair").unwrap_or_default();
                    log.lock().unwrap().push((q.clone(), pair.clone(), param("de")));
                    let (status, body) = if q.contains("FAIL500") {
                        ("500 Internal Server Error", String::from("oops"))
                    } else if q.contains("QUOTA") {
                        (
                            "200 OK",
                            json!({"responseData":{"translatedText":"MYMEMORY WARNING: YOU USED ALL AVAILABLE FREE TRANSLATIONS FOR TODAY."},"quotaFinished":true,"responseStatus":200}).to_string(),
                        )
                    } else {
                        let target = pair.split('|').nth(1).unwrap_or("?");
                        (
                            "200 OK",
                            json!({"responseData":{"translatedText":format!("<{target}>{q}")},"quotaFinished":false,"responseStatus":200}).to_string(),
                        )
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        (url, seen)
    }

    /// Traducteur de test : faux service et mémoire dans un dossier à lui (jamais celui de la personne).
    fn translator(url: &str) -> Translator {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mt-translator-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Translator { base_url: url.to_string(), memory_dir: dir }
    }

    fn input(text: &str, from: &str, to: &str) -> Input {
        Input::new().with("text", text).with("from", from).with("to", to)
    }

    #[test]
    fn translates_and_detects_the_language() {
        let (url, seen) = mock_server();
        let output = translator(&url).run(&input("Bonjour le monde", AUTO, "en")).unwrap();
        assert_eq!(output.text, "<en>Bonjour le monde");
        assert_eq!(output.table[0].value, "langue détectée automatiquement → Anglais");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, "Autodetect|en");
        assert_eq!(seen[0].2, None);
    }

    #[test]
    fn a_chosen_source_language_and_the_email_are_sent() {
        let (url, seen) = mock_server();
        let input = input("Hola", "es", "zh-CN").with("email", " moi@example.org ");
        translator(&url).run(&input).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].1, "es|zh-CN");
        assert_eq!(seen[0].2.as_deref(), Some("moi@example.org"));
    }

    #[test]
    fn special_characters_survive_the_trip() {
        let (url, seen) = mock_server();
        let text = "Café & thé à 100 % + « guillemets » #1 ?=;/ 😀 漢字 العربية";
        let output = translator(&url).run(&input(text, "fr", "ja")).unwrap();
        assert_eq!(seen.lock().unwrap()[0].0, text);
        assert_eq!(output.text, format!("<ja>{text}"));
    }

    #[test]
    fn a_long_text_is_split_translated_and_reassembled_with_its_layout() {
        let (url, seen) = mock_server();
        let paragraph = "Ceci est une phrase de test. Voici une autre phrase un peu plus longue que la précédente ! Et une question ?\n\n";
        let text = format!("  {}Fin.\n", paragraph.repeat(12));
        let updates = Mutex::new(Vec::new());
        let output = translator(&url)
            .run_with_progress(&input(&text, "fr", "de").with("memory", "off"), &|u| updates.lock().unwrap().push(u))
            .unwrap();
        let seen = seen.lock().unwrap();
        assert!(seen.len() > 2, "{} morceaux", seen.len());
        assert!(seen.iter().all(|(q, _, _)| q.len() <= 450));
        // Sans les marqueurs du faux serveur, on retrouve exactement le texte d'origine (mise en page comprise).
        assert_eq!(output.text.replace("<de>", ""), text);
        assert_eq!(output.table[2].value, seen.len().to_string());
        let updates = updates.lock().unwrap();
        let fractions: Vec<f64> = updates.iter().filter_map(|u| u.fraction).collect();
        assert!(fractions.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(fractions.last(), Some(&1.0));
        assert!(updates.iter().any(|u| u.message.contains("partie 2 sur")));
    }

    #[test]
    fn service_errors_are_explained() {
        let (url, _) = mock_server();
        let quota = translator(&url).run(&input("QUOTA", "fr", "en")).unwrap_err().to_string();
        assert!(quota.contains("limite gratuite"), "{quota}");
        let down = translator(&url).run(&input("FAIL500", "fr", "en")).unwrap_err().to_string();
        assert!(down.contains("indisponible"), "{down}");
    }

    #[test]
    fn an_unreachable_service_is_reported() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/get", closed.local_addr().unwrap());
        drop(closed);
        let error = translator(&url).run(&input("Salut", "fr", "en")).unwrap_err().to_string();
        assert!(error.contains("Impossible de joindre"), "{error}");
    }

    #[test]
    fn invalid_input_is_refused_before_any_request() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let message = |i: Input| t.run(&i).unwrap_err().to_string();
        assert!(message(input("   ", "fr", "en")).contains("Saisissez"));
        assert!(message(input("Salut", "fr", "en").with("file", "/tmp/x.txt")).contains("un seul des trois"));
        assert!(message(input("Salut", "fr", "fr")).contains("identiques"));
        assert!(message(input("Salut", AUTO, "xx")).contains("Choisissez"));
        assert!(message(input("Salut", "xx", "en")).contains("inconnue"));
        assert!(message(input("Salut", "fr", "en").with("email", "pas-un-email")).contains("@"));
        assert!(message(input(&"a".repeat(MAX_CHARS + 1), "fr", "en")).contains("trop long"));
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn the_form_offers_every_language() {
        let fields = Translator::new().fields();
        let ids: Vec<_> = fields.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["text", "file", "folder", "output", "from", "to", "email", "memory", "overwrite"]);
        let count = |index: usize| match &fields[index].kind {
            multitool_core::FieldKind::Select { options } => options.len(),
            _ => 0,
        };
        assert_eq!(count(4), LANGUAGES.len() + 1, "« détecter » + toutes les langues");
        assert_eq!(count(5), LANGUAGES.len());
        assert_eq!(count(7), 3);
        assert_eq!(fields[4].default, Some(json!("auto")));
        assert_eq!(fields[5].default, Some(json!("fr")));
        assert_eq!(fields[7].default, Some(json!("use")));
        // aucun des champs de choix de fichier ne propose une valeur par défaut qui remplirait deux champs à la fois
        assert_eq!(fields[2].default, Some(json!("")));
        assert_eq!(fields[3].default, Some(json!("")));
        assert!(fields[..4].iter().all(|f| !f.required));
        assert!(!fields[6].required);
    }

    fn row(output: &Output, label: &str) -> String {
        output.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default()
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-tr-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn requests(seen: &Seen) -> Vec<String> {
        seen.lock().unwrap().iter().map(|(q, _, _)| q.clone()).collect()
    }

    #[test]
    fn the_memory_reuses_known_lines_and_survives_a_restart() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let text = "Bonjour tout le monde.\nAu revoir.\n\nBonjour tout le monde.\n";
        let first = t.run(&input(text, "fr", "en")).unwrap();
        // la phrase répétée n'est demandée qu'une fois
        assert_eq!(requests(&seen), ["Bonjour tout le monde.", "Au revoir."]);
        assert_eq!(first.text, "<en>Bonjour tout le monde.\n<en>Au revoir.\n\n<en>Bonjour tout le monde.\n");
        assert_eq!(row(&first, "Parties envoyées"), "2");
        assert!(row(&first, "Mémoire de traduction").starts_with("1 phrase(s) reprise(s), 2 envoyée(s) au service ; 2 en mémoire"), "{}", row(&first, "Mémoire de traduction"));

        // « redémarrage » : un nouveau traducteur lit le fichier de la mémoire
        let again = Translator { base_url: url.clone(), memory_dir: t.memory_dir.clone() };
        let second = again.run(&input(&format!("{text}Une nouvelle ligne.\n"), "fr", "en")).unwrap();
        assert_eq!(requests(&seen).len(), 3, "{:?}", requests(&seen));
        assert_eq!(requests(&seen)[2], "Une nouvelle ligne.");
        assert!(row(&second, "Mémoire de traduction").starts_with("3 phrase(s) reprise(s), 1 envoyée(s)"), "{}", row(&second, "Mémoire de traduction"));

        // une autre paire de langues ne reprend rien
        again.run(&input("Au revoir.", "fr", "de")).unwrap();
        assert_eq!(requests(&seen).len(), 4);
        assert!(t.memory_dir.join(memory::FILE_NAME).exists());
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn the_memory_can_be_turned_off_or_emptied() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        t.run(&input("Salut.", "fr", "en")).unwrap();
        t.run(&input("Salut.", "fr", "en")).unwrap();
        assert_eq!(requests(&seen).len(), 1);
        let off = t.run(&input("Salut.", "fr", "en").with("memory", "off")).unwrap();
        assert_eq!(requests(&seen).len(), 2);
        assert_eq!(row(&off, "Mémoire de traduction"), "");
        t.run(&input("Salut.", "fr", "en").with("memory", "clear")).unwrap();
        assert_eq!(requests(&seen).len(), 3);
        // vidée puis utilisée : la phrase est de nouveau connue
        t.run(&input("Salut.", "fr", "en")).unwrap();
        assert_eq!(requests(&seen).len(), 3);
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn an_interrupted_translation_keeps_what_was_done_and_resumes() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let error = t.run(&input("Un.\nDeux.\nQUOTA\nQuatre.\n", "fr", "en")).unwrap_err().to_string();
        assert!(error.contains("limite gratuite"), "{error}");
        // les deux premières lignes sont gardées malgré l'échec
        assert_eq!(requests(&seen), ["Un.", "Deux.", "QUOTA"]);
        let memory = Memory::open(&t.memory_dir);
        assert_eq!(memory.get("fr", "en", "Un."), Some("<en>Un."));
        assert_eq!(memory.get("fr", "en", "Deux."), Some("<en>Deux."));
        assert_eq!(memory.get("fr", "en", "QUOTA"), None);
        // le lendemain : seul le reste est envoyé
        let output = t.run(&input("Un.\nDeux.\nTrois.\nQuatre.\n", "fr", "en")).unwrap();
        assert_eq!(requests(&seen)[3..], ["Trois.", "Quatre."]);
        assert!(row(&output, "Mémoire de traduction").starts_with("2 phrase(s) reprise(s)"));
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn a_long_line_is_cut_and_each_piece_is_remembered() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let line: String = (1..=24).map(|n| format!("Ceci est la phrase numéro {n}, assez longue pour remplir un morceau. ")).collect();
        let line = line.trim();
        t.run(&input(line, "fr", "es")).unwrap();
        let sent = requests(&seen).len();
        assert!(sent > 2 && requests(&seen).iter().all(|q| q.len() <= CHUNK_BYTES));
        let output = t.run(&input(line, "fr", "es")).unwrap();
        assert_eq!(requests(&seen).len(), sent, "tout est repris de la mémoire");
        assert_eq!(output.text.replace("<es>", ""), line);
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn a_folder_of_files_is_translated_keeping_each_structure() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let dir = scratch("batch");
        std::fs::write(dir.join("notes.txt"), "Bonjour.\n\nAu revoir.\n").unwrap();
        std::fs::write(dir.join("guide.md"), "# Titre\n\n- une puce\n\n```sh\nsalut --monde\n```\n").unwrap();
        std::fs::write(dir.join("film.srt"), "1\n00:00:01,000 --> 00:00:02,000\n<i>Bonjour.</i>\n\n2\n00:00:03,000 --> 00:00:04,000\nAu revoir.\n").unwrap();
        std::fs::write(dir.join("image.png"), "x").unwrap();
        let output = t.run(&Input::new().with("folder", dir.to_string_lossy().to_string()).with("from", "fr").with("to", "en")).unwrap();
        assert_eq!(row(&output, "Fichiers traduits"), "3 sur 3");
        assert_eq!(std::fs::read_to_string(dir.join("notes.en.txt")).unwrap(), "<en>Bonjour.\n\n<en>Au revoir.\n");
        assert_eq!(std::fs::read_to_string(dir.join("guide.en.md")).unwrap(), "# <en>Titre\n\n- <en>une puce\n\n```sh\nsalut --monde\n```\n");
        assert_eq!(
            std::fs::read_to_string(dir.join("film.en.srt")).unwrap(),
            "1\n00:00:01,000 --> 00:00:02,000\n<i><en>Bonjour.</i>\n\n2\n00:00:03,000 --> 00:00:04,000\n<en>Au revoir.\n"
        );
        // les originaux ne changent pas, et « Bonjour. » / « Au revoir. » ne sont demandés qu'une fois
        assert_eq!(std::fs::read_to_string(dir.join("notes.txt")).unwrap(), "Bonjour.\n\nAu revoir.\n");
        let asked = requests(&seen);
        assert_eq!(asked.iter().filter(|q| *q == "Bonjour.").count(), 1, "{asked:?}");
        assert_eq!(asked.iter().filter(|q| *q == "Au revoir.").count(), 1, "{asked:?}");
        assert!(!asked.iter().any(|q| q.contains("salut --monde")));
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.columns, ["Fichier", "Format", "Lignes", "Mémoire", "Service", "État", "Enregistré sous"]);
        assert_eq!(grid.rows.len(), 3);
        assert_eq!(grid.rows[0][0], "film.srt");
        assert_eq!(grid.rows[0][1], "Sous-titres");
        assert_eq!(grid.rows[0][5], "Traduit");
        assert!(output.text.contains("jamais modifiés"));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn existing_translations_are_kept_unless_overwriting_is_asked() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let dir = scratch("overwrite");
        std::fs::write(dir.join("a.txt"), "Salut.\n").unwrap();
        std::fs::write(dir.join("b.fr.txt"), "Déjà une traduction.\n").unwrap();
        let base = || Input::new().with("folder", dir.to_string_lossy().to_string()).with("from", "en").with("to", "fr");
        let first = t.run(&base()).unwrap();
        assert_eq!(row(&first, "Fichiers traduits"), "1 sur 1");
        assert_eq!(row(&first, "Traductions déjà présentes"), "1 fichier(s) déjà nommé(s) « .fr » laissé(s) de côté");
        assert_eq!(first.grid.as_ref().unwrap().rows.len(), 1, "les traductions existantes ne polluent pas le tableau");
        std::fs::write(dir.join("a.fr.txt"), "à la main").unwrap();
        let second = t.run(&base()).unwrap();
        assert_eq!(row(&second, "Fichiers traduits"), "0 sur 1");
        assert_eq!(std::fs::read_to_string(dir.join("a.fr.txt")).unwrap(), "à la main");
        assert!(second.grid.as_ref().unwrap().rows.iter().any(|r| r[0] == "a.txt" && r[5].contains("Écraser")));
        let third = t.run(&base().with("overwrite", true)).unwrap();
        assert_eq!(row(&third, "Fichiers traduits"), "1 sur 1");
        assert_eq!(std::fs::read_to_string(dir.join("a.fr.txt")).unwrap(), "<fr>Salut.\n");
        assert_eq!(requests(&seen).len(), 1, "la phrase vient de la mémoire aux relances");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn translations_can_go_to_another_folder() {
        let (url, _) = mock_server();
        let t = translator(&url);
        let dir = scratch("source");
        let out = scratch("sortie").join("sous").join("dossier");
        std::fs::write(dir.join("a.txt"), "Salut.\n").unwrap();
        let file = dir.join("a.txt").to_string_lossy().to_string();
        let output = t.run(&Input::new().with("file", file).with("output", out.to_string_lossy().to_string()).with("from", "en").with("to", "fr")).unwrap();
        assert_eq!(std::fs::read_to_string(out.join("a.fr.txt")).unwrap(), "<fr>Salut.\n");
        assert!(!dir.join("a.fr.txt").exists());
        assert_eq!(row(&output, "Dossier d'enregistrement"), out.display().to_string());
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(out.parent().unwrap().parent().unwrap()).ok();
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn a_daily_limit_stops_the_batch_cleanly_and_can_be_resumed() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let dir = scratch("quota");
        std::fs::write(dir.join("a.txt"), "Un.\nDeux.\n").unwrap();
        std::fs::write(dir.join("b.txt"), "Trois.\nQUOTA\nCinq.\n").unwrap();
        std::fs::write(dir.join("c.txt"), "Six.\n").unwrap();
        let base = || Input::new().with("folder", dir.to_string_lossy().to_string()).with("from", "fr").with("to", "en");
        let output = t.run(&base()).unwrap();
        assert_eq!(row(&output, "Fichiers traduits"), "1 sur 3");
        assert!(row(&output, "Traduction interrompue").contains("limite gratuite"), "{}", row(&output, "Traduction interrompue"));
        assert!(row(&output, "Pour reprendre").contains("relancez"));
        assert!(dir.join("a.en.txt").exists());
        assert!(!dir.join("b.en.txt").exists(), "un fichier à moitié traduit n'est jamais écrit");
        assert!(!dir.join("c.en.txt").exists());
        let rows = &output.grid.as_ref().unwrap().rows;
        assert!(rows[1][5].starts_with("Interrompu"), "{:?}", rows[1]);
        assert!(rows[2][5].starts_with("Ignoré : non traité"), "{:?}", rows[2]);
        // « Trois. » est déjà en mémoire : après correction du texte fautif, seul le reste est envoyé
        std::fs::write(dir.join("b.txt"), "Trois.\nQuatre.\nCinq.\n").unwrap();
        let before = requests(&seen).len();
        let output = t.run(&base()).unwrap();
        assert_eq!(row(&output, "Fichiers traduits"), "2 sur 3", "a.txt est déjà traduit, a.en.txt n'est pas à traduire");
        assert_eq!(requests(&seen)[before..], ["Quatre.", "Cinq.", "Six."]);
        assert!(dir.join("c.en.txt").exists());
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn a_batch_without_memory_says_nothing_was_kept_after_an_interruption() {
        let (url, _) = mock_server();
        let t = translator(&url);
        let dir = scratch("nomemory");
        std::fs::write(dir.join("a.txt"), "Un.\nQUOTA\n").unwrap();
        let output = t.run(&Input::new().with("folder", dir.to_string_lossy().to_string()).with("from", "fr").with("to", "en").with("memory", "off")).unwrap();
        assert!(row(&output, "Pour reprendre").contains("désactivée"), "{}", row(&output, "Pour reprendre"));
        assert_eq!(row(&output, "Mémoire de traduction"), "");
        assert!(!t.memory_dir.join(memory::FILE_NAME).exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn old_windows_1252_files_come_out_in_utf8() {
        let (url, _) = mock_server();
        let t = translator(&url);
        let dir = scratch("legacy");
        std::fs::write(dir.join("vieux.srt"), b"1\r\n00:00:01,000 --> 00:00:02,000\r\nCaf\xE9 noir\r\n").unwrap();
        let output = t.run(&Input::new().with("file", dir.join("vieux.srt").to_string_lossy().to_string()).with("from", "fr").with("to", "en")).unwrap();
        let written = std::fs::read(dir.join("vieux.en.srt")).unwrap();
        assert_eq!(String::from_utf8(written).unwrap(), "1\r\n00:00:01,000 --> 00:00:02,000\r\n<en>Café noir\r\n");
        assert!(output.grid.as_ref().unwrap().rows[0][5].contains("Windows-1252"));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&t.memory_dir).ok();
    }

    #[test]
    fn files_and_folders_are_checked_before_any_request() {
        let (url, seen) = mock_server();
        let t = translator(&url);
        let dir = scratch("checks");
        std::fs::write(dir.join("doc.docx"), "x").unwrap();
        let path = |name: &str| dir.join(name).to_string_lossy().to_string();
        let message = |i: Input| t.run(&i).unwrap_err().to_string();
        let base = || Input::new().with("from", "fr").with("to", "en");
        assert!(message(base()).contains("Saisissez le texte"));
        assert!(message(base().with("file", path("absent.txt"))).contains("introuvable"));
        assert!(message(base().with("file", dir.to_string_lossy().to_string())).contains("dossier"));
        assert!(message(base().with("file", path("doc.docx"))).contains("Format non géré"));
        assert!(message(base().with("folder", path("absent"))).contains("introuvable"));
        assert!(message(base().with("folder", dir.to_string_lossy().to_string())).contains("Aucun fichier"));
        assert!(message(base().with("folder", dir.to_string_lossy().to_string()).with("file", path("doc.docx"))).contains("un seul des trois"));
        std::fs::write(dir.join("deja.en.txt"), "x").unwrap();
        assert!(message(base().with("folder", dir.to_string_lossy().to_string())).contains("que des traductions « en »"));
        assert!(seen.lock().unwrap().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
