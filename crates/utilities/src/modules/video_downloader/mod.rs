//! Téléchargeur de vidéo à partir d'un ou plusieurs liens internet, avec barre d'avancement.
//!
//! Deux moteurs, choisis automatiquement :
//! - **lien direct** (fichier .mp4, .webm…) : téléchargé nativement (`direct.rs`), avec reprise après une coupure ;
//! - **page d'un site vidéo** (YouTube, etc.) : confié à yt-dlp s'il est installé (`ytdlp.rs`).
//!
//! Plusieurs liens forment une **file d'attente** (`queue.rs`) : chaque lien est traité à son tour, un échec
//! n'arrête pas les suivants, et un journal dans le dossier de destination permet de relancer la même liste
//! en ne refaisant que ce qui reste. Les téléchargements interrompus sont décrits par `partial.rs`.
//!
//! Ce module est un dossier (`mod.rs` + fichiers) : exemple d'utilitaire découpé en plusieurs fichiers.

mod direct;
mod files;
mod format;
mod partial;
mod queue;
mod ytdlp;

#[cfg(test)]
mod testserver;
#[cfg(test)]
mod resume_tests;

use std::path::{Path, PathBuf};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{
    Field, Grid, Input, Output, ProgressUpdate, Registry, Utility, UtilityError, UtilityInfo,
};
use serde_json::json;

/// Utilitaire « Téléchargeur de vidéo » : choisit entre téléchargement direct et yt-dlp
/// selon la nature du lien.
struct VideoDownloader;

impl Utility for VideoDownloader {
    /// Fiche de l'outil dans le catalogue (catégorie « Internet », rang 30).
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "video_downloader",
            tr("Téléchargeur de vidéo", "Video downloader"),
            tr("Télécharge une ou plusieurs vidéos à partir de liens internet (fichier direct ou page d'un site vidéo avec yt-dlp), avec file d'attente et reprise des téléchargements interrompus.", "Downloads one or more videos from internet links (direct file or a video-site page with yt-dlp), with a queue and resume of interrupted downloads."),
            "Internet",
        ).order(30)
    }

    /// Formulaire : liens (un par ligne), dossier de destination, qualité maximale, reprise et nouvelles
    /// tentatives. La qualité ne concerne que les pages de sites vidéo (yt-dlp) ; un fichier direct est téléchargé tel quel.
    fn fields(&self) -> Vec<Field> {
        vec![
            Field::textarea("url", tr("Lien(s) de la vidéo (un par ligne)", "Video link(s) (one per line)")).placeholder("https://…"),
            Field::folder("folder", tr("Dossier de destination", "Destination folder")),
            Field::select(
                "quality",
                tr("Qualité maximale (sites vidéo)", "Maximum quality (video sites)"),
                &[
                    ("best", tr("La meilleure disponible", "The best available")),
                    ("1080", "1080p"),
                    ("720", "720p"),
                    ("480", "480p"),
                ],
            ),
            Field::select(
                "resume",
                tr("Si un téléchargement a déjà eu lieu ou a été interrompu", "If a download has already taken place or was interrupted"),
                &[
                    ("yes", tr("Reprendre et sauter les vidéos terminées", "Resume and skip the finished videos")),
                    ("no", tr("Tout retélécharger", "Download everything again")),
                ],
            )
            .default_value(json!("yes")),
            Field::number("retries", tr("Nouvelles tentatives en cas de coupure en cours de téléchargement", "Retries when the connection drops during a download"))
                .range(0.0, MAX_RETRIES as f64)
                .default_value(json!(2)),
        ]
    }

    /// Exécution sans suivi de progression : délègue à [`Utility::run_with_progress`] avec un rappel vide.
    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    /// Exécution avec progression ; cherche yt-dlp dans le système via [`ytdlp::find`] si nécessaire.
    fn run_with_progress(
        &self,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        execute(input, progress, &ytdlp::find)
    }
}

/// Plus grand nombre de nouvelles tentatives proposé.
const MAX_RETRIES: u32 = 5;

/// Attente avant la première nouvelle tentative (3 s, puis 6 s, 9 s…) ; `MULTITOOL_DOWNLOAD_RETRY_MS` la
/// remplace pour les essais.
fn retry_delay() -> Duration {
    std::env::var("MULTITOOL_DOWNLOAD_RETRY_MS")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .map_or(Duration::from_secs(3), Duration::from_millis)
}

/// Recherche de yt-dlp, faite au plus une fois même pour une longue file d'attente.
struct YtdlpLookup<'a> {
    find: &'a dyn Fn() -> Option<PathBuf>,
    found: Option<Option<PathBuf>>,
}

impl YtdlpLookup<'_> {
    fn get(&mut self) -> Option<PathBuf> {
        let find = self.find;
        self.found.get_or_insert_with(find).clone()
    }
}

/// Fichier obtenu pour un lien, et comment.
struct Fetched {
    saved: direct::Saved,
    engine: &'static str,
}

/// Télécharge un lien : d'abord en direct, puis avec yt-dlp si le lien mène à une page.
fn fetch(
    url: &str,
    dir: &Path,
    quality: ytdlp::Quality,
    options: direct::Options,
    ytdlp: &mut YtdlpLookup,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Fetched, UtilityError> {
    // Le téléchargement direct est toujours essayé en premier : il ne demande aucun programme externe.
    match direct::download(url, dir, options, progress)? {
        direct::Outcome::Saved(saved) => Ok(Fetched { saved, engine: tr("lien direct", "direct link") }),
        direct::Outcome::NotAFile(reason) => match ytdlp.get() {
            Some(program) => Ok(Fetched {
                saved: ytdlp::download(&program, url, dir, quality, options.resume, progress)?,
                engine: "yt-dlp",
            }),
            None => Err(UtilityError::Failed(format!("{reason} {}", ytdlp::not_installed()))),
        },
    }
}

/// Issue du traitement d'un lien de la file d'attente.
enum Outcome {
    Downloaded(Fetched),
    AlreadyDone { path: PathBuf, bytes: u64 },
    Failed(String),
}

/// Cœur de l'utilitaire. `find_ytdlp` n'est appelé que si un lien n'est pas un
/// fichier direct ; il est injectable pour pouvoir tester sans yt-dlp installé.
fn execute(
    input: &Input,
    progress: &dyn Fn(ProgressUpdate),
    find_ytdlp: &dyn Fn() -> Option<PathBuf>,
) -> Result<Output, UtilityError> {
    execute_with_delay(input, progress, find_ytdlp, retry_delay())
}

/// Comme [`execute`], avec l'attente entre deux tentatives imposée (les essais la réduisent).
fn execute_with_delay(
    input: &Input,
    progress: &dyn Fn(ProgressUpdate),
    find_ytdlp: &dyn Fn() -> Option<PathBuf>,
    retry_delay: Duration,
) -> Result<Output, UtilityError> {
    let links = queue::parse_links(&input.string("url"));
    if links.urls.is_empty() {
        return Err(UtilityError::InvalidInput(tr("Saisissez le lien de la vidéo.", "Enter the video link.").into()));
    }
    if links.urls.len() > queue::MAX_LINKS {
        return Err(UtilityError::InvalidInput(tf!(
            "{} liens au plus par file d'attente ({} saisis) : relancez avec la suite après celle-ci.", "{} links at most per queue ({} entered): run again with the rest after this one.",
            queue::MAX_LINKS,
            links.urls.len()
        )));
    }
    // Un lien seul garde les messages d'erreur directs ; plusieurs liens : un lien invalide n'arrête pas les autres.
    let single = links.urls.len() == 1;
    let checked: Vec<Result<String, UtilityError>> = links.urls.iter().map(|url| validate_url(url)).collect();
    if single {
        if let Some(Err(error)) = checked.first() {
            return Err(UtilityError::InvalidInput(error.to_string()));
        }
    }
    let dir = prepare_folder(&input.string("folder"))?;
    let quality = ytdlp::Quality::parse(&input.string("quality"));
    let options = direct::Options {
        resume: input.string("resume") != "no",
        retries: (input.number("retries").unwrap_or(2.0).round().max(0.0) as u32).min(MAX_RETRIES),
        retry_delay,
    };
    let mut ytdlp = YtdlpLookup { find: find_ytdlp, found: None };
    // Le journal ne sert qu'aux files de plusieurs liens : un lien seul se retélécharge comme avant.
    let mut journal = (!single).then(|| queue::Journal::open(&dir));

    let count = links.urls.len();
    let mut results: Vec<(String, Outcome)> = Vec::with_capacity(count);
    for (index, (url, valid)) in links.urls.iter().zip(&checked).enumerate() {
        let scaled = |update: ProgressUpdate| {
            if single {
                progress(update);
            } else {
                let fraction = (index as f64 + update.fraction.unwrap_or(0.0)) / count as f64;
                progress(ProgressUpdate::new(fraction, tf!("Vidéo {} sur {count} : {}", "Video {} of {count}: {}", index + 1, update.message)));
            }
        };
        let outcome = match valid {
            Err(error) => Outcome::Failed(error.to_string()),
            Ok(url) => {
                let known = options.resume.then(|| journal.as_ref().and_then(|j| j.done(url))).flatten();
                match known {
                    Some((path, bytes)) => Outcome::AlreadyDone { path, bytes },
                    None => match fetch(url, &dir, quality, options, &mut ytdlp, &scaled) {
                        Ok(fetched) => {
                            if let Some(journal) = journal.as_mut() {
                                journal.record(url, &fetched.saved.path, fetched.saved.bytes);
                                // Écrit à chaque vidéo : une coupure ne fait pas perdre ce qui est terminé.
                                journal.save();
                            }
                            Outcome::Downloaded(fetched)
                        }
                        Err(error) if single => return Err(error),
                        Err(error) => Outcome::Failed(error.to_string()),
                    },
                }
            }
        };
        results.push((url.clone(), outcome));
    }

    progress(ProgressUpdate::new(1.0, tr("Téléchargement terminé", "Download complete")));
    Ok(if single {
        let (_, outcome) = results.remove(0);
        single_report(outcome)
    } else {
        queue_report(&dir, &results, links.duplicates)
    })
}

fn name_of(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Résultat d'un lien seul : fichier, dossier, taille, et ce qui est arrivé en route.
fn single_report(outcome: Outcome) -> Output {
    let (path, bytes, extra) = match outcome {
        Outcome::Downloaded(fetched) => {
            let mut extra = Vec::new();
            if fetched.saved.resumed_from > 0 {
                extra.push((
                    tr("Reprise", "Resumed").to_string(),
                    tf!("à {} : le début était déjà sur le disque (téléchargement interrompu précédemment)", "at {}: the start was already on the disk (download interrupted earlier)", format::bytes(fetched.saved.resumed_from)),
                ));
            }
            if fetched.saved.retries > 0 {
                extra.push((tr("Nouvelles tentatives", "Retries").to_string(), fetched.saved.retries.to_string()));
            }
            (fetched.saved.path, fetched.saved.bytes, extra)
        }
        Outcome::AlreadyDone { path, bytes } => (path, bytes, Vec::new()),
        // Un lien seul qui échoue est renvoyé en erreur avant d'arriver ici.
        Outcome::Failed(_) => unreachable!("un lien seul en échec est une erreur"),
    };
    let folder = path.parent().map(|parent| parent.display().to_string()).unwrap_or_default();
    let mut rows = vec![
        (tr("Fichier", "File").to_string(), name_of(&path)),
        (tr("Dossier", "Folder").to_string(), folder),
        (tr("Taille", "Size").to_string(), format::bytes(bytes)),
    ];
    rows.extend(extra);
    Output::table(rows)
}

/// Bilan d'une file d'attente : compteurs, puis un tableau lien par lien.
fn queue_report(dir: &Path, results: &[(String, Outcome)], duplicates: usize) -> Output {
    let count = |wanted: fn(&Outcome) -> bool| results.iter().filter(|(_, o)| wanted(o)).count();
    let downloaded = count(|o| matches!(o, Outcome::Downloaded(_)));
    let skipped = count(|o| matches!(o, Outcome::AlreadyDone { .. }));
    let interrupted = count(|o| matches!(o, Outcome::Failed(reason) if direct::is_kept(reason)));
    let failed = count(|o| matches!(o, Outcome::Failed(_))) - interrupted;
    let resumed = results
        .iter()
        .filter(|(_, o)| matches!(o, Outcome::Downloaded(f) if f.saved.resumed_from > 0))
        .count();
    let received: u64 = results
        .iter()
        .map(|(_, o)| match o {
            Outcome::Downloaded(f) => f.saved.bytes,
            _ => 0,
        })
        .sum();

    let mut rows = vec![
        (tr("Liens", "Links").to_string(), results.len().to_string()),
        (tr("Téléchargés", "Downloaded").to_string(), tf!("{downloaded} sur {}", "{downloaded} of {}", results.len())),
    ];
    if skipped > 0 {
        rows.push((tr("Déjà téléchargés (ignorés)", "Already downloaded (skipped)").to_string(), skipped.to_string()));
    }
    if interrupted > 0 {
        rows.push((tr("Interrompus (début conservé)", "Interrupted (start kept)").to_string(), interrupted.to_string()));
    }
    if failed > 0 {
        rows.push((tr("En échec", "Failed").to_string(), failed.to_string()));
    }
    if resumed > 0 {
        rows.push((tr("Repris après une interruption", "Resumed after an interruption").to_string(), resumed.to_string()));
    }
    if duplicates > 0 {
        rows.push((tr("Doublons ignorés", "Duplicates skipped").to_string(), duplicates.to_string()));
    }
    rows.push((tr("Taille téléchargée", "Size downloaded").to_string(), format::bytes(received)));
    rows.push((tr("Dossier", "Folder").to_string(), dir.display().to_string()));

    let mut grid = Grid::new(&[tr("Lien", "Link"), tr("État", "Status"), tr("Fichier", "File"), tr("Taille", "Size"), tr("Détail", "Details")]);
    for (url, outcome) in results {
        grid.push(match outcome {
            Outcome::Downloaded(f) => {
                let mut detail = vec![f.engine.to_string()];
                if f.saved.resumed_from > 0 {
                    detail.push(tf!("repris à {}", "resumed at {}", format::bytes(f.saved.resumed_from)));
                }
                if f.saved.retries > 0 {
                    detail.push(tf!("{} nouvelle(s) tentative(s)", "{} retry attempt(s)", f.saved.retries));
                }
                vec![
                    url.clone(),
                    if f.saved.resumed_from > 0 { tr("Repris puis terminé", "Resumed then finished") } else { tr("Téléchargé", "Downloaded") }.to_string(),
                    name_of(&f.saved.path),
                    format::bytes(f.saved.bytes),
                    detail.join(", "),
                ]
            }
            Outcome::AlreadyDone { path, bytes } => vec![
                url.clone(),
                tr("Déjà téléchargé", "Already downloaded").to_string(),
                name_of(path),
                format::bytes(*bytes),
                tr("ignoré (« Tout retélécharger » pour le refaire)", "skipped (“Download everything again” to redo it)").to_string(),
            ],
            Outcome::Failed(reason) => {
                let state = if direct::is_kept(reason) { tr("Interrompu", "Interrupted") } else { tr("Échec", "Failed") };
                vec![url.clone(), state.to_string(), "—".to_string(), "—".to_string(), reason.clone()]
            }
        });
    }
    let mut note = String::new();
    if failed + interrupted > 0 {
        note.push_str(tr("Pour réessayer les liens en échec ou interrompus, relancez la même liste : les vidéos terminées sont sautées et les téléchargements interrompus reprennent là où ils s'étaient arrêtés. ", "To retry the failed or interrupted links, run the same list again: finished videos are skipped and interrupted downloads resume where they stopped. "));
    }
    note.push_str(&tf!(
        "Le fichier {} du dossier de destination retient les vidéos terminées (liens et noms de fichiers) ; supprimez-le pour tout oublier.", "The {} file in the destination folder remembers the finished videos (links and file names); delete it to forget everything.",
        queue::JOURNAL_NAME
    ));
    Output::table(rows).with_grid(grid).with_text(note)
}

/// Vérifie sommairement le lien saisi (non vide, http/https, sans espace, avec un hôte) et le renvoie
/// sans espaces de bord. Le schéma est insensible à la casse ; l'adresse elle-même n'est pas résolue ici.
fn validate_url(raw: &str) -> Result<String, UtilityError> {
    let url = raw.trim();
    if url.is_empty() {
        return Err(UtilityError::InvalidInput(
            tr("Saisissez le lien de la vidéo.", "Enter the video link.").into(),
        ));
    }
    let lower = url.to_ascii_lowercase();
    let host = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .ok_or_else(|| {
            UtilityError::InvalidInput(tr("Le lien doit commencer par http:// ou https://.", "The link must start with http:// or https://.").into())
        })?;
    if url.chars().any(char::is_whitespace) {
        return Err(UtilityError::InvalidInput(
            tr("Le lien ne doit pas contenir d'espaces.", "The link must not contain spaces.").into(),
        ));
    }
    if host.is_empty() || host.starts_with('/') {
        return Err(UtilityError::InvalidInput(
            tr("Ce lien n'est pas une adresse valide.", "This link is not a valid address.").into(),
        ));
    }
    Ok(url.to_string())
}

/// Valide le dossier de destination et le crée (avec ses parents) s'il n'existe pas.
/// Refuse un chemin vide ou qui désigne déjà un fichier.
fn prepare_folder(raw: &str) -> Result<PathBuf, UtilityError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(UtilityError::InvalidInput(
            tr("Choisissez le dossier de destination.", "Choose the destination folder.").into(),
        ));
    }
    let dir = Path::new(raw);
    if dir.is_file() {
        return Err(UtilityError::InvalidInput(
            tr("Le dossier de destination est en réalité un fichier.", "The destination folder is actually a file.").into(),
        ));
    }
    std::fs::create_dir_all(dir).map_err(|err| {
        UtilityError::Failed(tf!("Impossible de créer le dossier de destination : {err}.", "Unable to create the destination folder: {err}."))
    })?;
    Ok(dir.to_path_buf())
}

/// Enregistre l'utilitaire dans le catalogue.
pub fn register(registry: &mut Registry) {
    registry.register(Box::new(VideoDownloader));
}

#[cfg(test)]
mod tests {
    use super::*;
    use multitool_core::FieldKind;
    use std::cell::RefCell;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;

    /// Sérialise les tests qui écrivent puis lancent un script, pour éviter la
    /// course « text file busy » quand un autre test crée un processus en parallèle.
    static PROCESS_LOCK: Mutex<()> = Mutex::new(());

    /// Contenu servi pour `/clip.mp4` : 600 Ko reconnaissables.
    fn clip() -> Vec<u8> {
        (0..600 * 1024).map(|i| (i % 251) as u8).collect()
    }

    /// Serveur HTTP local minimal ; renvoie son adresse (`http://127.0.0.1:port`).
    fn serve() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || handle(stream));
            }
        });
        address
    }

    fn handle(mut stream: TcpStream) {
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap_or(0) == 0 {
                return;
            }
            request.push(byte[0]);
        }
        let first_line = String::from_utf8_lossy(&request);
        let path = first_line
            .lines()
            .next()
            .unwrap_or_default()
            .split(' ')
            .nth(1)
            .unwrap_or("/")
            .to_string();

        let body = clip();
        match path.as_str() {
            "/clip.mp4" | "/slow-name" => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                for chunk in body.chunks(100 * 1024) {
                    if stream.write_all(chunk).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(60));
                }
            }
            "/no-length.mp4" => {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nConnection: close\r\n\r\n",
                );
                for chunk in body.chunks(150 * 1024) {
                    let _ = stream.write_all(chunk);
                    thread::sleep(Duration::from_millis(60));
                }
            }
            "/typed" => {
                // Aucun nom dans le lien ni l'en-tête : l'extension vient du type MIME.
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: video/webm\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
            "/attachment" => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=UTF-8''%C3%A9t%C3%A9.mp4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
            "/cut.mp4" => {
                // Annonce 1000 octets, n'en envoie que 400 puis coupe la connexion.
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.write_all(&[7u8; 400]);
            }
            "/page" => {
                let html = "<html><body>Une page</body></html>";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = stream.write_all(head.as_bytes());
            }
            "/redirect" => {
                let _ = stream.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /clip.mp4\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            "/..%2F..%2Fevil.mp4" => {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 10\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.write_all(&[1u8; 10]);
            }
            _ => {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-dl-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn input(url: &str, dir: &Path) -> Input {
        Input::new()
            .with("url", url)
            .with("folder", dir.to_str().unwrap())
            .with("quality", "best")
    }

    /// Exécute l'utilitaire en recueillant toutes les mises à jour de progression.
    fn run_collecting(
        input: &Input,
        find: &dyn Fn() -> Option<PathBuf>,
    ) -> (Result<Output, UtilityError>, Vec<ProgressUpdate>) {
        let updates = RefCell::new(Vec::new());
        let result = execute(input, &|update| updates.borrow_mut().push(update), find);
        (result, updates.into_inner())
    }

    fn no_ytdlp() -> Option<PathBuf> {
        None
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn downloads_a_direct_link_and_reports_progress() {
        let server = serve();
        let dir = temp_dir("direct");
        let (result, updates) =
            run_collecting(&input(&format!("{server}/clip.mp4"), &dir), &no_ytdlp);

        let output = result.unwrap();
        assert_eq!(output.table[0].value, "clip.mp4");
        assert_eq!(output.table[2].value, "600,0 Ko");
        assert_eq!(std::fs::read(dir.join("clip.mp4")).unwrap(), clip());
        assert_eq!(entries(&dir), ["clip.mp4"], "aucun fichier .part ne doit rester");

        // La barre avance, sans jamais reculer, et finit à 100 %.
        let fractions: Vec<f64> = updates.iter().filter_map(|u| u.fraction).collect();
        assert!(
            fractions.len() >= 3,
            "au moins 3 mises à jour attendues : {fractions:?}"
        );
        assert!(fractions.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(*fractions.last().unwrap(), 1.0);
        assert!(updates
            .iter()
            .any(|u| u.message.contains("Ko sur 600,0 Ko")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn never_overwrites_an_existing_file() {
        let server = serve();
        let dir = temp_dir("unique");
        let url = format!("{server}/clip.mp4");
        run_collecting(&input(&url, &dir), &no_ytdlp).0.unwrap();
        let second = run_collecting(&input(&url, &dir), &no_ytdlp).0.unwrap();
        assert_eq!(second.table[0].value, "clip (1).mp4");
        assert_eq!(entries(&dir), ["clip (1).mp4", "clip.mp4"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reports_an_indeterminate_bar_when_the_size_is_unknown() {
        let server = serve();
        let dir = temp_dir("nolen");
        let (result, updates) =
            run_collecting(&input(&format!("{server}/no-length.mp4"), &dir), &no_ytdlp);
        result.unwrap();
        assert_eq!(std::fs::read(dir.join("no-length.mp4")).unwrap(), clip());
        assert!(updates
            .iter()
            .any(|u| u.fraction.is_none() && u.message.contains("reçus")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn follows_redirects() {
        let server = serve();
        let dir = temp_dir("redirect");
        let output = run_collecting(&input(&format!("{server}/redirect"), &dir), &no_ytdlp)
            .0
            .unwrap();
        assert_eq!(output.table[0].value, "clip.mp4");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn uses_the_server_filename_or_the_mime_type() {
        let server = serve();
        let dir = temp_dir("names");
        let named = run_collecting(&input(&format!("{server}/attachment"), &dir), &no_ytdlp)
            .0
            .unwrap();
        assert_eq!(named.table[0].value, "été.mp4");
        let typed = run_collecting(&input(&format!("{server}/typed"), &dir), &no_ytdlp)
            .0
            .unwrap();
        assert_eq!(typed.table[0].value, "typed.webm");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_malicious_filename_cannot_escape_the_folder() {
        let server = serve();
        let base = temp_dir("escape");
        let dir = base.join("dest");
        run_collecting(&input(&format!("{server}/..%2F..%2Fevil.mp4"), &dir), &no_ytdlp)
            .0
            .unwrap();
        assert_eq!(entries(&dir), ["_.._evil.mp4"]);
        assert_eq!(entries(&base), ["dest"], "rien ne doit sortir du dossier");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn creates_the_destination_folder_when_missing() {
        let server = serve();
        let base = temp_dir("mkdir");
        let dir = base.join("a").join("b");
        run_collecting(&input(&format!("{server}/clip.mp4"), &dir), &no_ytdlp)
            .0
            .unwrap();
        assert!(dir.join("clip.mp4").is_file());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_truncated_download_fails_and_leaves_nothing_behind() {
        let server = serve();
        let dir = temp_dir("cut");
        let (result, _) = run_collecting(&input(&format!("{server}/cut.mp4"), &dir), &no_ytdlp);
        let message = result.unwrap_err().to_string();
        assert!(
            message.contains("interrompu") || message.contains("incomplet"),
            "{message}"
        );
        assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_web_page_without_ytdlp_explains_how_to_install_it() {
        let server = serve();
        let dir = temp_dir("page");
        let (result, _) = run_collecting(&input(&format!("{server}/page"), &dir), &no_ytdlp);
        let message = result.unwrap_err().to_string();
        assert!(message.contains("page web"), "{message}");
        assert!(message.contains("winget install yt-dlp"), "{message}");
        assert!(entries(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_link_is_reported_in_french_without_involving_ytdlp() {
        let server = serve();
        let dir = temp_dir("404");
        // yt-dlp ne pourrait rien pour un lien qui n'existe plus : il ne doit pas être appelé,
        // et l'utilisateur ne doit pas se voir proposer de l'installer.
        let (result, _) = run_collecting(
            &input(&format!("{server}/absent.mp4"), &dir),
            &|| -> Option<PathBuf> { panic!("yt-dlp ne doit pas être cherché pour un 404") },
        );
        let message = result.unwrap_err().to_string();
        assert!(message.contains("introuvable"), "{message}");
        assert!(message.contains("404"), "{message}");
        assert!(!message.contains("yt-dlp"), "{message}");
        assert!(entries(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unreachable_server_gives_a_clear_error() {
        let dir = temp_dir("down");
        // Port 1 : personne n'écoute.
        let (result, _) = run_collecting(&input("http://127.0.0.1:1/x.mp4", &dir), &no_ytdlp);
        let message = result.unwrap_err().to_string();
        assert!(message.contains("Connexion impossible"), "{message}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_invalid_input_before_any_network_access() {
        let dir = temp_dir("invalid");
        let check = |url: &str, folder: &str, expected: &str| {
            let input = Input::new().with("url", url).with("folder", folder);
            let message = execute(&input, &|_| {}, &no_ytdlp).unwrap_err().to_string();
            assert!(message.contains(expected), "{url:?} : {message}");
        };
        let folder = dir.to_str().unwrap();
        check("", folder, "Saisissez le lien");
        check("   ", folder, "Saisissez le lien");
        check("ftp://exemple.fr/a.mp4", folder, "http://");
        check("exemple.fr/a.mp4", folder, "http://");
        check("https://exemple.fr/a b.mp4", folder, "espaces");
        check("https:///a.mp4", folder, "adresse valide");
        check("https://exemple.fr/a.mp4", "", "dossier de destination");
        std::fs::write(dir.join("fichier"), b"x").unwrap();
        check(
            "https://exemple.fr/a.mp4",
            dir.join("fichier").to_str().unwrap(),
            "en réalité un fichier",
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn declares_a_folder_field_with_a_default() {
        let fields = VideoDownloader.fields();
        let folder = fields.iter().find(|field| field.id == "folder").unwrap();
        assert_eq!(folder.kind, FieldKind::Folder);
    }

    /// Faux yt-dlp : un script qui imite sa sortie, pour tester le pilotage du
    /// processus (arguments, lecture de la progression, erreurs) sans réseau.
    #[cfg(unix)]
    mod fake_ytdlp {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn script(dir: &Path, body: &str) -> PathBuf {
            let path = dir.join("fake-yt-dlp");
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        const SUCCESS: &str = r#"
dir=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-P" ]; then dir="$2"; fi
  shift
done
echo "[youtube] bruit ignoré"
echo "MTPROG|100000|400000|NA|50000|6|avc1|none"
sleep 0.2
echo "MTPROG|400000|400000|NA|50000|0|avc1|none"
sleep 0.2
echo "MTPROG|10000|20000|NA|NA|NA|none|mp4a"
sleep 0.2
echo "MTPOST|Merger|started"
printf 'donnees' > "$dir/Ma vidéo [abc].mp4"
echo "MTFILE|$dir/Ma vidéo [abc].mp4"
"#;

        #[test]
        fn drives_a_ytdlp_process_and_reports_its_progress() {
            let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = temp_dir("fake-ok");
            let fake = script(&dir, SUCCESS);
            let server = serve();
            let target = dir.join("out");
            let (result, updates) = run_collecting(
                &input(&format!("{server}/page"), &target),
                &|| Some(fake.clone()),
            );

            let output = result.unwrap();
            assert_eq!(output.table[0].value, "Ma vidéo [abc].mp4");
            assert_eq!(output.table[2].value, "7 o");

            let messages: Vec<&str> = updates.iter().map(|u| u.message.as_str()).collect();
            assert!(messages.iter().any(|m| m.contains("Analyse du lien")));
            assert!(messages
                .iter()
                .any(|m| m.starts_with("Vidéo : 97,7 Ko sur 390,6 Ko")));
            assert!(messages.iter().any(|m| m.starts_with("Audio : ")));
            assert!(messages.iter().any(|m| m.contains("Assemblage")));
            let last = updates.last().unwrap();
            assert_eq!(last.fraction, Some(1.0));
            std::fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn a_queue_mixes_direct_links_and_ytdlp_pages_and_passes_the_resume_choice() {
            let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = temp_dir("fake-queue");
            let log = dir.join("args.log");
            let fake = script(&dir, &format!("echo \"$@\" >> '{}'\n{SUCCESS}", log.display()));
            let server = serve();
            let target = dir.join("out");
            let searches = std::cell::Cell::new(0);
            let find = || {
                searches.set(searches.get() + 1);
                Some(fake.clone())
            };
            let links = format!("{server}/clip.mp4\n{server}/page");
            let base = Input::new().with("url", links.as_str()).with("folder", target.to_str().unwrap()).with("quality", "best");
            let output = execute(&base, &|_| {}, &find).unwrap();
            let grid = output.grid.unwrap();
            assert_eq!(grid.rows[0][4], "lien direct");
            assert_eq!(grid.rows[1][4], "yt-dlp");
            assert_eq!(grid.rows[1][2], "Ma vidéo [abc].mp4");
            assert_eq!(searches.get(), 1);
            let args = std::fs::read_to_string(&log).unwrap();
            assert!(args.contains("--continue") && !args.contains("--no-continue"), "{args}");

            // « Tout retélécharger » : yt-dlp reçoit --no-continue
            std::fs::remove_file(&log).unwrap();
            execute(&base.with("resume", "no"), &|_| {}, &find).unwrap();
            let args = std::fs::read_to_string(&log).unwrap();
            assert!(args.contains("--no-continue"), "{args}");
            assert_eq!(searches.get(), 2, "une recherche par exécution, pas par lien");
            std::fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn translates_a_ytdlp_failure() {
            let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = temp_dir("fake-fail");
            let fake = script(&dir, "echo 'ERROR: Video unavailable' >&2\nexit 1");
            let server = serve();
            let (result, _) = run_collecting(
                &input(&format!("{server}/page"), &dir.join("out")),
                &|| Some(fake.clone()),
            );
            let message = result.unwrap_err().to_string();
            assert!(message.contains("Video unavailable"), "{message}");
            std::fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn fails_when_ytdlp_succeeds_without_producing_a_file() {
            let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = temp_dir("fake-empty");
            let fake = script(&dir, "exit 0");
            let server = serve();
            let (result, _) = run_collecting(
                &input(&format!("{server}/page"), &dir.join("out")),
                &|| Some(fake.clone()),
            );
            assert!(result.unwrap_err().to_string().contains("aucun fichier"));
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Test avec le vrai yt-dlp, uniquement s'il est installé sur la machine.
    /// Son extracteur générique sait télécharger un lien de fichier vidéo.
    #[test]
    fn works_with_the_real_ytdlp_when_installed() {
        let _guard = PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ytdlp) = ytdlp::find() else {
            eprintln!("yt-dlp absent : test ignoré");
            return;
        };
        let server = serve();
        let dir = temp_dir("real-ytdlp");
        let updates = RefCell::new(Vec::new());
        let saved = ytdlp::download(
            &ytdlp,
            &format!("{server}/clip.mp4"),
            &dir,
            ytdlp::Quality::Best,
            true,
            &|update| updates.borrow_mut().push(update),
        )
        .unwrap();
        assert!(saved.path.is_file());
        assert_eq!(saved.bytes, clip().len() as u64);
        assert!(updates
            .borrow()
            .iter()
            .any(|u| u.fraction.is_some() && u.message.contains("sur")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn english_report_sizes_errors_and_queue_table() {
        use multitool_core::i18n::{with_lang, Lang};
        let server = serve();
        let dir = temp_dir("english");
        let folder = dir.to_str().unwrap().to_string();
        let single = with_lang(Lang::En, || run_collecting(&input(&format!("{server}/clip.mp4"), &dir), &no_ytdlp).0.unwrap());
        assert_eq!(single.table[0].label, "File");
        assert_eq!(single.table[2].label, "Size");
        assert_eq!(single.table[2].value, "600.0 KB");
        let dir2 = temp_dir("english-queue");
        let list = format!("{server}/clip.mp4\n{server}/clip.mp4\n{server}/missing.mp4");
        let queue = with_lang(Lang::En, || run_collecting(&input(&list, &dir2), &no_ytdlp).0.unwrap());
        let label = |l: &str| queue.table.iter().find(|e| e.label == l).map(|e| e.value.clone());
        assert_eq!(label("Links").as_deref(), Some("2"), "{:?}", queue.table);
        assert_eq!(label("Duplicates skipped").as_deref(), Some("1"), "{:?}", queue.table);
        let grid = queue.grid.unwrap();
        assert_eq!(grid.columns, ["Link", "Status", "File", "Size", "Details"]);
        assert_eq!(grid.rows[0][1], "Downloaded");
        assert_eq!(grid.rows[0][4], "direct link");
        assert_eq!(grid.rows[1][1], "Failed");
        let rerun = with_lang(Lang::En, || run_collecting(&input(&list, &dir2), &no_ytdlp).0.unwrap());
        assert_eq!(rerun.grid.unwrap().rows[0][1], "Already downloaded");
        let check = |url: &str, folder: &str, expected: &str| {
            let message = with_lang(Lang::En, || execute(&Input::new().with("url", url).with("folder", folder), &|_| {}, &no_ytdlp).unwrap_err().to_string());
            assert!(message.contains(expected), "{url:?}: {message}");
        };
        check("", &folder, "Enter the video link");
        check("ftp://example.com/a.mp4", &folder, "must start with http://");
        check("https://example.com/a b.mp4", &folder, "must not contain spaces");
        check("https://example.com/a.mp4", "", "Choose the destination folder");
        assert!(with_lang(Lang::En, ytdlp::not_installed).contains("not found"), "the English message is available");
        assert!(direct::is_kept("x 12 KB already received are kept: run it again") && direct::is_kept("x sont conservés"));
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&dir2).unwrap();
    }
}
