//! Téléchargement depuis une page de site vidéo, en pilotant le programme externe yt-dlp.
//!
//! yt-dlp n'est pas embarqué : il est cherché (dans l'ordre) via la variable
//! `MULTITOOL_YTDLP`, à côté de l'exécutable de Multitool, puis dans le PATH.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{ProgressUpdate, UtilityError};

use super::direct::Saved;
use super::format;

/// Intervalle minimal entre deux notifications de progression : yt-dlp émet une ligne par
/// fraction de seconde, inutile (et coûteux pour l'interface) de toutes les relayer.
const REPORT_EVERY: Duration = Duration::from_millis(120);

/// Préfixes des lignes que nous demandons à yt-dlp d'écrire (voir `build_args`).
const PROGRESS_TAG: &str = "MTPROG";
const POST_TAG: &str = "MTPOST";
const FILE_TAG: &str = "MTFILE";

/// Message affiché quand yt-dlp n'est trouvé nulle part (voir [`find`]) ; il indique comment l'installer
/// selon le système.
pub fn not_installed() -> &'static str {
    tr("yt-dlp est introuvable. Installez-le (Windows : « winget install yt-dlp » ; macOS : « brew install yt-dlp » ; Linux : « pip install yt-dlp »), ou placez yt-dlp à côté de l'application, puis relancez.", "yt-dlp not found. Install it (Windows: “winget install yt-dlp”; macOS: “brew install yt-dlp”; Linux: “pip install yt-dlp”), or put yt-dlp next to the application, then run again.")
}

/// Qualité maximale demandée (en hauteur d'image) ; `best` = pas de limite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quality {
    Best,
    Max(u32),
}

impl Quality {
    /// Interprète la qualité saisie dans l'interface : un entier strictement positif devient
    /// `Max(hauteur)`, tout le reste (« best », vide, 0, texte invalide) retombe sur `Best`.
    pub fn parse(value: &str) -> Self {
        match value.trim().parse::<u32>() {
            Ok(height) if height > 0 => Self::Max(height),
            _ => Self::Best,
        }
    }
}

/// Nom du fichier exécutable pour `base` : ajoute `.exe` sous Windows uniquement.
fn binary_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// Dossier contenant l'exécutable de Multitool (où l'on peut déposer yt-dlp/ffmpeg) ;
/// `None` si le système ne sait pas le dire.
fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

/// Vrai si `program arg` se lance et se termine avec succès. Sert à tester la présence d'un
/// outil (`--version`) sans polluer la sortie : tout est redirigé vers le néant, fenêtre masquée.
fn runs(program: &Path, arg: &str) -> bool {
    multitool_core::hidden_command(program.as_os_str())
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Chemin de yt-dlp s'il est utilisable.
pub fn find() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(custom) = std::env::var_os("MULTITOOL_YTDLP").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(custom));
    }
    if let Some(dir) = exe_dir() {
        candidates.push(dir.join(binary_name("yt-dlp")));
    }
    candidates.push(PathBuf::from(binary_name("yt-dlp"))); // résolu par le PATH
    candidates
        .into_iter()
        .find(|candidate| runs(candidate, "--version"))
}

/// ffmpeg est nécessaire pour assembler la vidéo et l'audio, que les sites
/// fournissent souvent séparément. `Some(Some(dossier))` : trouvé à côté de
/// l'application (à indiquer à yt-dlp) ; `Some(None)` : dans le PATH ; `None` : absent.
fn find_ffmpeg() -> Option<Option<PathBuf>> {
    if let Some(dir) = exe_dir() {
        if runs(&dir.join(binary_name("ffmpeg")), "-version") {
            return Some(Some(dir));
        }
    }
    runs(Path::new(&binary_name("ffmpeg")), "-version").then_some(None)
}

/// Sélecteur de format yt-dlp. Sans ffmpeg, on ne demande que des fichiers
/// déjà complets (image et son ensemble), quitte à perdre en qualité.
fn format_selector(quality: Quality, has_ffmpeg: bool) -> String {
    match (quality, has_ffmpeg) {
        (Quality::Best, true) => "bv*+ba/b".into(),
        (Quality::Best, false) => "b".into(),
        (Quality::Max(h), true) => format!("bv*[height<={h}]+ba/b[height<={h}]/b"),
        (Quality::Max(h), false) => format!("b[height<={h}]/b"),
    }
}

/// Construit la ligne de commande de yt-dlp : sortie nommée `titre [id].ext` dans `dir`, une seule
/// vidéo (pas de liste de lecture) et modèles de progression lisibles par [`parse_line`].
/// `ffmpeg_dir` n'est passé que si ffmpeg a été trouvé à côté de l'application. `resume` demande de compléter
/// un fichier `.part` laissé par une interruption (sinon yt-dlp le recommence).
fn build_args(
    url: &str,
    dir: &Path,
    selector: &str,
    ffmpeg_dir: Option<&Path>,
    resume: bool,
) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    let mut push = |value: &str| args.push(value.into());

    push("--no-playlist");
    // Reprise d'un fichier partiel : yt-dlp la fait par défaut, mais un fichier de configuration peut l'avoir coupée.
    push(if resume { "--continue" } else { "--no-continue" });
    // Le fichier garde la date du téléchargement, pas celle de mise en ligne du site.
    push("--no-mtime");
    push("--no-colors");
    push("--newline");
    push("--progress");
    push("--socket-timeout");
    // Délai réseau de 30 s : évite qu'une connexion muette bloque le téléchargement indéfiniment.
    push("30");
    push("-f");
    push(selector);
    push("-o");
    // « .150B » tronque le titre à 150 octets pour rester sous la limite de nom de fichier (255).
    push("%(title).150B [%(id)s].%(ext)s");
    push("--progress-template");
    push(&format!(
        "download:{PROGRESS_TAG}|%(progress.downloaded_bytes)s|%(progress.total_bytes)s|%(progress.total_bytes_estimate)s|%(progress.speed)s|%(progress.eta)s|%(info.vcodec)s|%(info.acodec)s"
    ));
    push("--progress-template");
    push(&format!(
        "postprocess:{POST_TAG}|%(progress.postprocessor)s|%(progress.status)s"
    ));
    push("--print");
    push(&format!("after_move:{FILE_TAG}|%(filepath)s"));

    args.push("-P".into());
    args.push(dir.as_os_str().to_os_string());
    if let Some(ffmpeg_dir) = ffmpeg_dir {
        args.push("--ffmpeg-location".into());
        args.push(ffmpeg_dir.as_os_str().to_os_string());
    }
    // « -- » : ce qui suit est toujours une adresse, jamais une option.
    args.push("--".into());
    args.push(url.into());
    args
}

/// Ce que contient un flux téléchargé (yt-dlp récupère image et son à part).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Track {
    Video,
    Audio,
    Both,
}

/// Ligne utile émise par yt-dlp, après analyse par [`parse_line`].
#[derive(Debug, PartialEq)]
enum Line {
    /// Avancement d'un flux : octets reçus, taille totale (réelle ou estimée) si connue,
    /// vitesse en octets/s, secondes restantes et nature du flux.
    Progress {
        downloaded: u64,
        total: Option<u64>,
        speed: Option<f64>,
        eta: Option<u64>,
        track: Track,
    },
    /// Début d'une étape de post-traitement (assemblage, extraction audio…), avec le nom du processeur.
    PostProcess(String),
    /// Chemin final du fichier, une fois déplacé à sa destination.
    File(String),
}

/// Lit un nombre dans un champ de yt-dlp ; « NA », « None » et le vide (valeur inconnue)
/// donnent `None`, de même qu'un texte non numérique.
fn number<T: std::str::FromStr>(text: &str) -> Option<T> {
    match text.trim() {
        "" | "NA" | "None" => None,
        other => other.parse().ok(),
    }
}

/// yt-dlp écrit parfois des nombres à virgule flottante (`1234.0`) pour des octets.
fn whole(text: &str) -> Option<u64> {
    number::<u64>(text).or_else(|| number::<f64>(text).map(|value| value.max(0.0) as u64))
}

/// Analyse une ligne de la sortie standard de yt-dlp. Ne reconnaît que nos trois balises
/// (`MTPROG`, `MTPOST`, `MTFILE`) ; toute autre ligne, ou une ligne de progression
/// incomplète ou sans octets reçus, donne `None`.
fn parse_line(line: &str) -> Option<Line> {
    let line = line.trim();
    let mut parts = line.split('|');
    match parts.next()? {
        PROGRESS_TAG => {
            let fields: Vec<&str> = parts.collect();
            if fields.len() < 7 {
                return None;
            }
            // Codec « none » = ce flux ne contient pas cette piste : on en déduit s'il s'agit de l'image, du son ou des deux.
            let video = !matches!(fields[5].trim(), "none" | "NA" | "");
            let audio = !matches!(fields[6].trim(), "none" | "NA" | "");
            let track = match (video, audio) {
                (true, false) => Track::Video,
                (false, true) => Track::Audio,
                _ => Track::Both,
            };
            Some(Line::Progress {
                downloaded: whole(fields[0])?,
                total: whole(fields[1])
                    .filter(|&t| t > 0)
                    .or_else(|| whole(fields[2]).filter(|&t| t > 0)),
                speed: number::<f64>(fields[3]),
                eta: whole(fields[4]),
                track,
            })
        }
        POST_TAG => {
            let fields: Vec<&str> = parts.collect();
            (fields.get(1).map(|s| s.trim()) == Some("started"))
                .then(|| Line::PostProcess(fields[0].trim().to_string()))
        }
        FILE_TAG => {
            // Le chemin peut contenir « | » : on reprend tout ce qui suit la balise.
            let path = line[FILE_TAG.len() + 1..].trim();
            (!path.is_empty()).then(|| Line::File(path.to_string()))
        }
        _ => None,
    }
}

/// Transforme une ligne d'avancement en message lisible (« Vidéo : 1,0 Mo sur 4,0 Mo, … »).
/// La fraction n'est connue que si le total l'est ; sinon la progression est indéterminée.
fn progress_for(
    downloaded: u64,
    total: Option<u64>,
    speed: Option<f64>,
    eta: Option<u64>,
    track: Track,
) -> ProgressUpdate {
    let prefix = match track {
        Track::Video => tr("Vidéo : ", "Video: "),
        Track::Audio => tr("Audio : ", "Audio: "),
        Track::Both => "",
    };
    let mut message = match total {
        Some(total) => tf!(
            "{prefix}{} sur {}", "{prefix}{} of {}",
            format::bytes(downloaded),
            format::bytes(total)
        ),
        None => tf!("{prefix}{} reçus", "{prefix}{} received", format::bytes(downloaded)),
    };
    if let Some(speed) = speed.filter(|s| *s > 0.0) {
        message.push_str(&format!(", {}", format::speed(speed)));
    }
    // yt-dlp renvoie 0 à la toute fin du transfert : inutile à afficher.
    if let Some(eta) = eta.filter(|&seconds| seconds > 0) {
        message.push_str(&tf!(", {} restantes", ", {} left", format::duration(eta)));
    }
    match total {
        Some(total) => ProgressUpdate::new(downloaded as f64 / total as f64, message),
        None => ProgressUpdate::indeterminate(message),
    }
}

/// Message d'attente affiché pendant un post-traitement ; les processeurs inconnus
/// reçoivent un texte générique.
fn postprocess_message(processor: &str) -> &'static str {
    match processor {
        "Merger" => tr("Assemblage de la vidéo et de l'audio…", "Merging video and audio…"),
        "ExtractAudio" => tr("Extraction de l'audio…", "Extracting the audio…"),
        _ => tr("Finalisation du fichier…", "Finalising the file…"),
    }
}

/// Convertit le message d'erreur de yt-dlp (en anglais) en conseil clair.
fn explain_error(stderr: &str, code: Option<i32>) -> String {
    let message = stderr
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("ERROR:"))
        .map(|text| text.trim().to_string());

    match message {
        Some(text) if text.contains("Unsupported URL") => {
            tr("Ce lien n'est ni un fichier vidéo ni une page prise en charge par yt-dlp.", "This link is neither a video file nor a page supported by yt-dlp.").into()
        }
        Some(text) if text.to_lowercase().contains("ffmpeg") => tf!(
            "yt-dlp a besoin de ffmpeg pour cette vidéo. Installez ffmpeg (Windows : « winget install ffmpeg »), puis réessayez. Détail : {text}", "yt-dlp needs ffmpeg for this video. Install ffmpeg (Windows: “winget install ffmpeg”), then try again. Detail: {text}"
        ),
        // Le site a changé sa façon de servir les vidéos : une version récente de yt-dlp suffit souvent.
        Some(text)
            if text.contains("No video formats found")
                || text.contains("latest version")
                || text.contains("Unable to extract") =>
        {
            tf!(
                "yt-dlp n'arrive plus à lire ce site, ce qui arrive quand le site change : mettez yt-dlp à jour (Windows : « yt-dlp -U » ou « winget upgrade yt-dlp » ; macOS : « brew upgrade yt-dlp » ; Linux : « pip install -U yt-dlp »), puis réessayez. Si l'erreur persiste après la mise à jour, le site n'est pas (ou plus) pris en charge. Détail : {text}", "yt-dlp can no longer read this site, which happens when the site changes: update yt-dlp (Windows: “yt-dlp -U” or “winget upgrade yt-dlp”; macOS: “brew upgrade yt-dlp”; Linux: “pip install -U yt-dlp”), then try again. If the error persists after the update, the site is not (or no longer) supported. Detail: {text}"
            )
        }
        Some(text) => tf!("yt-dlp n'a pas pu télécharger cette vidéo : {text}", "yt-dlp could not download this video: {text}"),
        None => match code {
            Some(code) => tf!("yt-dlp s'est arrêté avec le code {code}.", "yt-dlp stopped with code {code}."),
            None => tr("yt-dlp a été interrompu.", "yt-dlp was interrupted.").into(),
        },
    }
}

/// Télécharge `url` dans `dir` avec le yt-dlp situé à `ytdlp`, en relayant la progression via `progress`.
/// Bloque jusqu'à la fin du processus. Renvoie le fichier final, ou une erreur en français
/// (échec de lancement, code de sortie non nul expliqué par [`explain_error`], fichier absent).
pub fn download(
    ytdlp: &Path,
    url: &str,
    dir: &Path,
    quality: Quality,
    resume: bool,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Saved, UtilityError> {
    progress(ProgressUpdate::indeterminate(tr("Analyse du lien avec yt-dlp…", "Analysing the link with yt-dlp…")));

    let ffmpeg = find_ffmpeg();
    let selector = format_selector(quality, ffmpeg.is_some());
    let ffmpeg_dir = ffmpeg.as_ref().and_then(|location| location.as_deref());
    let args = build_args(url, dir, &selector, ffmpeg_dir, resume);

    let mut child = multitool_core::hidden_command(ytdlp.as_os_str())
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| UtilityError::Failed(tf!("Impossible de lancer yt-dlp : {err}.", "Unable to start yt-dlp: {err}.")))?;

    // stderr est lu à part : s'il se remplissait sans être vidé, yt-dlp se bloquerait.
    let mut stderr_pipe = child.stderr.take().expect("stderr redirigé");
    let stderr_reader = thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr_pipe.read_to_string(&mut text);
        text
    });

    let stdout = child.stdout.take().expect("stdout redirigé");
    let mut final_path: Option<String> = None;
    // Antidaté pour que la toute première ligne de progression soit relayée immédiatement.
    let mut last_report = Instant::now() - REPORT_EVERY;

    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        match parse_line(&line) {
            Some(Line::Progress {
                downloaded,
                total,
                speed,
                eta,
                track,
            }) => {
                if last_report.elapsed() >= REPORT_EVERY {
                    last_report = Instant::now();
                    progress(progress_for(downloaded, total, speed, eta, track));
                }
            }
            Some(Line::PostProcess(processor)) => {
                progress(ProgressUpdate::indeterminate(postprocess_message(
                    &processor,
                )));
            }
            Some(Line::File(path)) => final_path = Some(path),
            None => {}
        }
    }

    let status = child
        .wait()
        .map_err(|err| UtilityError::Failed(tf!("yt-dlp s'est arrêté brutalement : {err}.", "yt-dlp stopped abruptly: {err}.")))?;
    let stderr = stderr_reader.join().unwrap_or_default();

    if !status.success() {
        return Err(UtilityError::Failed(explain_error(&stderr, status.code())));
    }

    let path = final_path
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .ok_or_else(|| UtilityError::Failed(tr("yt-dlp n'a produit aucun fichier.", "yt-dlp produced no file.").into()))?;
    let bytes = path.metadata().map(|meta| meta.len()).unwrap_or(0);
    progress(ProgressUpdate::new(1.0, tr("Terminé", "Done")));
    Ok(Saved { path, bytes, resumed_from: 0, retries: 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_progress_line() {
        let line = "MTPROG|1048576|4194304|NA|524288.5|6|avc1.64001F|none";
        assert_eq!(
            parse_line(line),
            Some(Line::Progress {
                downloaded: 1_048_576,
                total: Some(4_194_304),
                speed: Some(524_288.5),
                eta: Some(6),
                track: Track::Video,
            })
        );
    }

    #[test]
    fn falls_back_to_the_estimated_total_and_tolerates_missing_values() {
        let line = "MTPROG|2048.0|NA|9000|NA|NA|none|mp4a.40.2";
        assert_eq!(
            parse_line(line),
            Some(Line::Progress {
                downloaded: 2048,
                total: Some(9000),
                speed: None,
                eta: None,
                track: Track::Audio,
            })
        );
    }

    #[test]
    fn ignores_lines_that_are_not_ours() {
        assert_eq!(parse_line("[youtube] Extracting URL"), None);
        assert_eq!(parse_line("MTPROG|abc|NA|NA|NA|NA|x|y"), None);
        assert_eq!(parse_line("MTPROG|1|2"), None);
    }

    #[test]
    fn parses_the_final_path_even_with_a_pipe_in_it() {
        assert_eq!(
            parse_line("MTFILE|/tmp/a | b [id].mp4"),
            Some(Line::File("/tmp/a | b [id].mp4".into()))
        );
    }

    #[test]
    fn only_started_postprocessing_is_reported() {
        assert_eq!(
            parse_line("MTPOST|Merger|started"),
            Some(Line::PostProcess("Merger".into()))
        );
        assert_eq!(parse_line("MTPOST|Merger|finished"), None);
    }

    #[test]
    fn picks_the_format_selector() {
        assert_eq!(format_selector(Quality::Best, true), "bv*+ba/b");
        assert_eq!(format_selector(Quality::Best, false), "b");
        assert_eq!(
            format_selector(Quality::Max(720), true),
            "bv*[height<=720]+ba/b[height<=720]/b"
        );
        assert_eq!(format_selector(Quality::Max(480), false), "b[height<=480]/b");
        assert_eq!(Quality::parse("1080"), Quality::Max(1080));
        assert_eq!(Quality::parse("best"), Quality::Best);
    }

    #[test]
    fn the_url_always_comes_after_the_option_separator() {
        let args = build_args("https://ex.com/--version", Path::new("/d"), "b", None, true);
        let n = args.len();
        assert_eq!(args[n - 2], "--");
        assert_eq!(args[n - 1], "https://ex.com/--version");
    }

    #[test]
    fn resuming_is_asked_for_explicitly_either_way() {
        let has = |args: &[std::ffi::OsString], flag: &str| args.iter().any(|a| a == flag);
        let on = build_args("https://ex.com/v", Path::new("/d"), "b", None, true);
        assert!(has(&on, "--continue") && !has(&on, "--no-continue"));
        let off = build_args("https://ex.com/v", Path::new("/d"), "b", None, false);
        assert!(has(&off, "--no-continue") && !has(&off, "--continue"));
    }

    #[test]
    fn explains_ytdlp_errors() {
        assert!(explain_error("ERROR: Unsupported URL: x", Some(1)).contains("prise en charge"));
        assert!(explain_error("ERROR: ffmpeg not found", Some(1)).contains("ffmpeg"));
        let outdated = explain_error("ERROR: [XNXX] abc: No video formats found!; please report this issue", Some(1));
        assert!(outdated.contains("mettez yt-dlp à jour") && outdated.contains("No video formats found"));
        assert!(explain_error("WARNING: x\nERROR: Video unavailable", Some(1))
            .contains("Video unavailable"));
        assert!(explain_error("", Some(3)).contains("code 3"));
    }

    #[test]
    fn progress_message_combines_size_speed_and_eta() {
        let update = progress_for(
            1024 * 1024,
            Some(4 * 1024 * 1024),
            Some(512.0 * 1024.0),
            Some(6),
            Track::Video,
        );
        assert_eq!(update.fraction, Some(0.25));
        assert_eq!(
            update.message,
            "Vidéo : 1,0 Mo sur 4,0 Mo, 512,0 Ko/s, 6 s restantes"
        );
    }
}
