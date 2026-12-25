//! Téléchargement d'un lien qui pointe directement vers un fichier vidéo ou audio.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{ProgressUpdate, UtilityError};
use ureq::ResponseExt;

use super::partial::{self, Partial};
use super::{files, format};

/// Fichier enregistré avec succès.
#[derive(Debug)]
pub struct Saved {
    /// Chemin définitif du fichier créé.
    pub path: PathBuf,
    /// Taille du fichier en octets.
    pub bytes: u64,
    /// Octets déjà reçus lors d'un essai précédent et conservés (0 si tout vient d'être téléchargé).
    pub resumed_from: u64,
    /// Nouvelles tentatives faites après une coupure pendant ce téléchargement.
    pub retries: u32,
}

/// Résultat d'une tentative de téléchargement direct.
pub enum Outcome {
    /// Le fichier a été entièrement reçu et enregistré.
    Saved(Saved),
    /// Le lien ne mène pas à un fichier (page web, liste de lecture, erreur HTTP) :
    /// seul un extracteur comme yt-dlp peut peut-être en tirer une vidéo.
    /// Le texte explique pourquoi, en français.
    NotAFile(String),
}

/// Fragment du message d'erreur quand le début d'un téléchargement interrompu est conservé pour être repris.
pub const KEPT_MARK: &str = "sont conservés";
/// Même repère dans le message anglais.
pub const KEPT_MARK_EN: &str = "are kept";

/// Vrai si ce message d'échec précise que le début déjà reçu a été conservé (le téléchargement pourra reprendre).
pub fn is_kept(reason: &str) -> bool {
    reason.contains(KEPT_MARK) || reason.contains(KEPT_MARK_EN)
}

/// Réglages d'un téléchargement direct.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Reprendre un téléchargement interrompu et conserver celui-ci s'il est interrompu à son tour.
    pub resume: bool,
    /// Nouvelles tentatives après une coupure en cours de téléchargement (reprise là où il s'est arrêté).
    pub retries: u32,
    /// Attente avant la première nouvelle tentative (doublée à la suivante, etc. : 1×, 2×, 3×…).
    pub retry_delay: Duration,
}

/// Délai minimal entre deux mises à jour envoyées à l'interface.
const REPORT_EVERY: Duration = Duration::from_millis(120);

/// Pourquoi une tentative s'arrête.
enum Fail {
    /// Rien à reprendre : lien introuvable, erreur d'écriture, réponse inattendue.
    Fatal(UtilityError),
    /// Connexion perdue ou fichier incomplet : le début reçu peut servir à reprendre.
    Cut(UtilityError),
}

/// Tente de télécharger `url` comme un fichier ordinaire dans `dir`, en relayant la progression.
///
/// Le contenu est écrit dans un fichier `.part` renommé seulement une fois complet. Quand le serveur
/// fournit un `ETag` ou une date de modification, une fiche `.part.json` permet de **reprendre** après une
/// coupure (même exécution : `options.retries` nouvelles tentatives ; exécution suivante : si `options.resume`),
/// avec une requête `Range` + `If-Range` : si le fichier a changé entre-temps, le téléchargement repart de zéro.
/// Sans validateur, ou sans reprise demandée, un téléchargement interrompu ne laisse rien derrière lui.
/// Renvoie `NotAFile` si le lien semble être une page web ou une erreur HTTP récupérable par yt-dlp
/// (≥ 400 sauf 404/410), et `Err` pour une erreur réseau, un lien introuvable ou un fichier tronqué.
pub fn download(
    url: &str,
    dir: &Path,
    options: Options,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Outcome, UtilityError> {
    let config = ureq::Agent::config_builder()
        // Les codes 4xx/5xx sont traités ici : ils orientent vers yt-dlp.
        .http_status_as_error(false)
        .user_agent("Multitool/0.1")
        .timeout_connect(Some(Duration::from_secs(15)))
        // Coupure d'une connexion qui ne répond plus ; ne limite pas la durée totale.
        .timeout_per_read(Some(Duration::from_secs(30)))
        .build();
    let agent = ureq::Agent::new_with_config(config);

    let mut partial = if options.resume {
        partial::find(dir, url)
    } else {
        partial::discard_all(dir, url);
        None
    };
    // Le fichier final existe déjà (terminé par ailleurs) : le début conservé ne sert plus à rien.
    if partial.as_ref().is_some_and(|p| p.target.exists()) {
        if let Some(old) = partial.take() {
            old.discard();
        }
    }

    let mut retries = 0u32;
    loop {
        match attempt(&agent, url, dir, &mut partial, progress) {
            Ok(Outcome::Saved(mut saved)) => {
                saved.retries = retries;
                return Ok(Outcome::Saved(saved));
            }
            Ok(other) => return Ok(other),
            Err(Fail::Fatal(error)) => {
                if let Some(old) = partial.take() {
                    old.discard();
                }
                return Err(error);
            }
            Err(Fail::Cut(error)) => {
                let received = partial.as_ref().map_or(0, Partial::len);
                if received == 0 {
                    if let Some(old) = partial.take() {
                        old.discard();
                    }
                    return Err(error);
                }
                if retries < options.retries {
                    retries += 1;
                    let wait = options.retry_delay * retries;
                    progress(ProgressUpdate::indeterminate(tf!(
                        "Connexion perdue ({} reçus). Nouvelle tentative {retries} sur {} dans {}…", "Connection lost ({} received). Retry {retries} of {} in {}…",
                        format::bytes(received),
                        options.retries,
                        format::duration(wait.as_secs().max(1)),
                    )));
                    std::thread::sleep(wait);
                    continue;
                }
                if options.resume {
                    return Err(UtilityError::Failed(tf!(
                        "{error} {} déjà reçus {KEPT_MARK} : relancez le même lien pour reprendre.", "{error} {} already received {KEPT_MARK_EN}: run the same link again to resume.",
                        format::bytes(received)
                    )));
                }
                if let Some(old) = partial.take() {
                    old.discard();
                }
                return Err(error);
            }
        }
    }
}

/// Une tentative : requête (avec `Range` si un début est conservé), lecture de la réponse, copie.
fn attempt(
    agent: &ureq::Agent,
    url: &str,
    dir: &Path,
    partial: &mut Option<Partial>,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Outcome, Fail> {
    loop {
        let offset = partial.as_ref().map_or(0, Partial::len);
        if offset == 0 {
            if let Some(empty) = partial.take() {
                empty.discard();
            }
        }
        announce(partial.as_ref(), offset, progress);
        let mut response = send(agent, url, partial.as_ref(), offset)?;
        let status = response.status().as_u16();
        match resume(&mut response, status, partial, offset, progress) {
            Resume::Done(result) => return result,
            Resume::Retry => continue,
            Resume::Fresh => {}
        }
        return fresh(&mut response, status, url, dir, partial, progress);
    }
}

/// Annonce la connexion, ou la reprise d'un téléchargement interrompu.
fn announce(partial: Option<&Partial>, offset: u64, progress: &dyn Fn(ProgressUpdate)) {
    match partial {
        Some(old) => progress(match old.meta.total.filter(|t| *t > 0) {
            Some(total) => ProgressUpdate::new(
                offset as f64 / total as f64,
                tf!("Reprise : {} déjà reçus sur {}", "Resuming: {} already received of {}", format::bytes(offset), format::bytes(total)),
            ),
            None => ProgressUpdate::indeterminate(tf!("Reprise : {} déjà reçus", "Resuming: {} already received", format::bytes(offset))),
        }),
        None => progress(ProgressUpdate::indeterminate(tr("Connexion au serveur…", "Connecting to the server…"))),
    }
}

/// Envoie la requête, avec `Range` et `If-Range` si un début est conservé. Une erreur réseau pendant une reprise
/// est une coupure (on réessaie) ; sinon elle est définitive.
fn send(agent: &ureq::Agent, url: &str, partial: Option<&Partial>, offset: u64) -> Result<ureq::http::Response<ureq::Body>, Fail> {
    let mut request = agent.get(url);
    if let Some(old) = partial {
        request = request
            .header("Range", format!("bytes={offset}-"))
            .header("If-Range", old.meta.validator.clone());
    }
    request.call().map_err(|err| {
        let error = network_error(err);
        if partial.is_some() {
            Fail::Cut(error)
        } else {
            Fail::Fatal(error)
        }
    })
}

/// Ce qu'on fait d'une réponse quand un début de fichier est conservé.
enum Resume {
    /// La reprise est terminée (réussie ou non) : voici le résultat.
    Done(Result<Outcome, Fail>),
    /// Le début conservé est jeté : on relance une requête depuis zéro.
    Retry,
    /// Le début conservé est jeté (ou il n'y en avait pas) : la réponse est celle d'un téléchargement neuf.
    Fresh,
}

fn resume(
    response: &mut ureq::http::Response<ureq::Body>,
    status: u16,
    partial: &mut Option<Partial>,
    offset: u64,
    progress: &dyn Fn(ProgressUpdate),
) -> Resume {
    let Some(old) = partial.as_ref() else { return Resume::Fresh };
    let (target, part, known_total) = (old.target.clone(), old.part.clone(), old.meta.total);
    match status {
        206 => {
            // Réponse qui ne continue pas là où l'on s'est arrêté : on repart de zéro.
            if let Some((_, _, total)) = content_range(response).filter(|range| range.0 == offset) {
                return Resume::Done(copy_response(response, target, partial, offset, total.or(known_total), progress));
            }
        }
        // « Plage non satisfaisante » : soit le fichier est déjà complet, soit il a changé.
        416 if known_total == Some(offset) => return Resume::Done(finish(part, target, offset, offset, partial)),
        _ => {}
    }
    // Le serveur n'a pas pu ou voulu reprendre (fichier modifié, plage ignorée, erreur) : on recommence.
    if let Some(old) = partial.take() {
        old.discard();
    }
    if status == 206 || status == 416 {
        Resume::Retry
    } else {
        Resume::Fresh
    }
}

/// Réponse d'un téléchargement neuf : erreurs, page web à confier à yt-dlp, ou fichier à enregistrer.
fn fresh(
    response: &mut ureq::http::Response<ureq::Body>,
    status: u16,
    url: &str,
    dir: &Path,
    partial: &mut Option<Partial>,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Outcome, Fail> {
    // 404 et 410 : la page n'existe pas, aucun extracteur n'y trouvera de vidéo.
    if status == 404 || status == 410 {
        return Err(Fail::Fatal(UtilityError::Failed(tf!(
            "Lien introuvable : le serveur a répondu avec l'erreur {status}. Vérifiez l'adresse.", "Link not found: the server answered with error {status}. Check the address."
        ))));
    }
    // Autres erreurs (403, 429, 5xx…) : certains sites refusent les programmes
    // mais restent accessibles à yt-dlp, qui prend alors le relais.
    if status >= 400 {
        return Ok(Outcome::NotAFile(tf!("Le serveur a répondu avec l'erreur {status}.", "The server answered with error {status}.")));
    }

    // Le type MIME sert deux fois : repérer une page web (avant tout téléchargement), puis deviner l'extension.
    let mime = response
        .body()
        .mime_type()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if needs_extractor(&mime) {
        return Ok(Outcome::NotAFile(tr("Ce lien mène à une page web et non à un fichier vidéo.", "This link leads to a web page, not to a video file.").into()));
    }

    let total = response.body().content_length().filter(|&len| len > 0);
    let header = |name: &str| response.headers().get(name).and_then(|value| value.to_str().ok()).map(str::to_string);
    let disposition = header("content-disposition")
        .as_deref()
        .and_then(files::name_from_content_disposition);
    // Adresse finale : un lien court qui redirige vers « …/video.mp4 » doit donner ce nom.
    let final_url = response.get_uri().to_string();
    let name = choose_name(disposition, files::name_from_url(&final_url), &mime);
    // Jamais d'écrasement : un fichier du même nom reçoit un suffixe « (1) », « (2) »…
    let target = files::unique_path(dir, &name);
    let validator = partial::validator(header("etag").as_deref(), header("last-modified").as_deref());
    if let Some(validator) = validator {
        let tracker = Partial::new(
            target.clone(),
            partial::Meta {
                url: url.to_string(),
                name: target.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
                validator,
                total,
            },
        );
        // La fiche est écrite avant le premier octet : une coupure ne la perd jamais.
        tracker.save();
        *partial = Some(tracker);
    }
    copy_response(response, target, partial, 0, total, progress)
}

/// Copie le corps de `response` dans le fichier `.part` (à la suite de `offset` octets conservés, ou depuis
/// le début si `offset` vaut 0), puis le renomme.
fn copy_response(
    response: &mut ureq::http::Response<ureq::Body>,
    target: PathBuf,
    partial: &mut Option<Partial>,
    offset: u64,
    total: Option<u64>,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Outcome, Fail> {
    let part = files::part_path(&target);
    match copy_with_progress(response.body_mut().as_reader(), &part, offset, total, progress) {
        Ok(bytes) => finish(part, target, bytes, offset, partial),
        Err(CopyError::Cut(error)) => {
            // Sans fiche (pas de validateur), rien ne permettrait de reprendre : on ne garde rien.
            if partial.is_none() {
                let _ = fs::remove_file(&part);
            }
            Err(Fail::Cut(error))
        }
        Err(CopyError::Fatal(error)) => {
            let _ = fs::remove_file(&part);
            Err(Fail::Fatal(error))
        }
    }
}

/// Renomme le fichier terminé (sans jamais écraser un fichier apparu entre-temps) et supprime sa fiche.
fn finish(part: PathBuf, target: PathBuf, bytes: u64, resumed_from: u64, partial: &mut Option<Partial>) -> Result<Outcome, Fail> {
    let target = if target.exists() {
        let name = target.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        files::unique_path(target.parent().unwrap_or(Path::new(".")), &name)
    } else {
        target
    };
    fs::rename(&part, &target).map_err(|err| {
        let _ = fs::remove_file(&part);
        if let Some(old) = partial.take() {
            old.discard();
        }
        Fail::Fatal(UtilityError::Failed(tf!("Impossible de finaliser le fichier : {err}.", "Unable to finalise the file: {err}.")))
    })?;
    if let Some(old) = partial.take() {
        old.finish();
    }
    Ok(Outcome::Saved(Saved { path: target, bytes, resumed_from, retries: 0 }))
}

/// Lit `Content-Range: bytes début-fin/total` (total `*` = inconnu).
fn content_range(response: &ureq::http::Response<ureq::Body>) -> Option<(u64, u64, Option<u64>)> {
    let value = response.headers().get("content-range")?.to_str().ok()?;
    parse_content_range(value)
}

/// Analyse la valeur d'un en-tête `Content-Range`.
fn parse_content_range(value: &str) -> Option<(u64, u64, Option<u64>)> {
    let range = value.trim().strip_prefix("bytes ")?;
    let (span, total) = range.split_once('/')?;
    let (start, end) = span.split_once('-')?;
    Some((start.trim().parse().ok()?, end.trim().parse().ok()?, total.trim().parse().ok()))
}

/// Type de contenu qui désigne une page ou un manifeste plutôt qu'un fichier média.
fn needs_extractor(mime: &str) -> bool {
    mime.starts_with("text/")
        || ["html", "xml", "json", "mpegurl"]
            .iter()
            .any(|marker| mime.contains(marker))
}

/// Nom du fichier : en-tête du serveur, sinon nom présent dans le lien, sinon « video ».
/// Une extension déduite du type MIME complète un nom qui n'en a pas.
fn choose_name(disposition: Option<String>, from_url: Option<String>, mime: &str) -> String {
    let raw = disposition.or(from_url).unwrap_or_else(|| "video".into());
    let mut name = files::sanitize(&raw);
    if files::split_extension(&name).1.is_empty() {
        if let Some(extension) = files::extension_for_mime(mime) {
            name = format!("{name}.{extension}");
        }
    }
    name
}

/// Pourquoi une copie s'arrête.
enum CopyError {
    /// Flux interrompu ou incomplet : le début reçu reste valable.
    Cut(UtilityError),
    /// Écriture impossible (disque plein, droits) : inutile de réessayer.
    Fatal(UtilityError),
}

/// Copie `reader` dans le fichier `part` par blocs de 64 Kio en signalant la progression (au plus
/// toutes les 120 ms). Avec `offset` > 0, le fichier est complété (les `offset` premiers octets sont déjà là) ;
/// sinon il est recréé. Renvoie la taille du fichier ; échoue si le flux s'arrête avant `total`
/// octets annoncés par le serveur (téléchargement incomplet).
fn copy_with_progress(
    mut reader: impl Read,
    part: &Path,
    offset: u64,
    total: Option<u64>,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<u64, CopyError> {
    let mut options = OpenOptions::new();
    if offset > 0 {
        options.append(true);
    } else {
        options.write(true).create(true).truncate(true);
    }
    let mut file = options.open(part).map_err(|err| {
        CopyError::Fatal(UtilityError::Failed(tf!(
            "Impossible de créer le fichier dans ce dossier : {err}.", "Unable to create the file in this folder: {err}."
        )))
    })?;

    let started = Instant::now();
    let mut last_report = started;
    let mut buffer = vec![0u8; 64 * 1024];
    let mut done: u64 = offset;

    loop {
        let read = match reader.read(&mut buffer) {
            Ok(read) => read,
            Err(err) => {
                let _ = file.flush();
                return Err(CopyError::Cut(UtilityError::Failed(tf!("Téléchargement interrompu : {err}.", "Download interrupted: {err}."))));
            }
        };
        if read == 0 {
            break;
        }
        file.write_all(&buffer[..read])
            .map_err(|err| CopyError::Fatal(UtilityError::Failed(tf!("Écriture impossible : {err}.", "Writing impossible: {err}."))))?;
        done += read as u64;

        if last_report.elapsed() >= REPORT_EVERY {
            last_report = Instant::now();
            progress(update(done, total, offset, started.elapsed()));
        }
    }
    file.flush()
        .map_err(|err| CopyError::Fatal(UtilityError::Failed(tf!("Écriture impossible : {err}.", "Writing impossible: {err}."))))?;

    if let Some(expected) = total {
        if done < expected {
            return Err(CopyError::Cut(UtilityError::Failed(tf!(
                "Téléchargement incomplet : {} reçus sur {}.", "Incomplete download: {} received of {}.",
                format::bytes(done),
                format::bytes(expected)
            ))));
        }
    }
    progress(update(done, total.or(Some(done)), offset, started.elapsed()));
    Ok(done)
}

/// Barre et message pour `done` octets reçus au total (sur `total` si connu), dont `offset` déjà là au départ :
/// la vitesse ne compte que ce qui est reçu depuis `elapsed`.
fn update(done: u64, total: Option<u64>, offset: u64, elapsed: Duration) -> ProgressUpdate {
    // Sous 0,2 s la vitesse mesurée est trop instable pour être affichée.
    let seconds = elapsed.as_secs_f64();
    let speed = if seconds > 0.2 {
        Some(done.saturating_sub(offset) as f64 / seconds)
    } else {
        None
    };

    match total {
        Some(total) => {
            let mut message = tf!("{} sur {}", "{} of {}", format::bytes(done), format::bytes(total));
            if let Some(speed) = speed.filter(|s| *s > 0.0) {
                message.push_str(&format!(", {}", format::speed(speed)));
                if done < total {
                    let remaining = ((total - done) as f64 / speed).ceil() as u64;
                    message.push_str(&tf!(", {} restantes", ", {} left", format::duration(remaining)));
                }
            }
            ProgressUpdate::new(done as f64 / total as f64, message)
        }
        None => {
            let mut message = tf!("{} reçus", "{} received", format::bytes(done));
            if let Some(speed) = speed {
                message.push_str(&format!(", {}", format::speed(speed)));
            }
            ProgressUpdate::indeterminate(message)
        }
    }
}

/// Traduit une erreur de la bibliothèque HTTP en message français, selon la cause
/// (hôte introuvable, serveur injoignable, délai dépassé, connexion coupée, redirections…).
fn network_error(err: ureq::Error) -> UtilityError {
    use std::io::ErrorKind;

    let message = match err {
        ureq::Error::Io(ref io) => match io.kind() {
            ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::AddrNotAvailable => {
                tr("Connexion impossible : le serveur est injoignable.", "Connection impossible: the server is unreachable.").to_string()
            }
            ErrorKind::TimedOut | ErrorKind::WouldBlock => {
                tr("Le serveur ne répond pas (délai dépassé).", "The server does not answer (timed out).").to_string()
            }
            ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe => {
                tr("La connexion a été coupée par le serveur.", "The connection was cut by the server.").to_string()
            }
            _ => tf!("Erreur réseau : {io}.", "Network error: {io}."),
        },
        ureq::Error::HostNotFound => {
            tr("Adresse introuvable : vérifiez le lien et votre connexion internet.", "Address not found: check the link and your internet connection.").to_string()
        }
        ureq::Error::ConnectionFailed => {
            tr("Connexion impossible : le serveur est injoignable.", "Connection impossible: the server is unreachable.").to_string()
        }
        ureq::Error::Timeout(_) => tr("Le serveur ne répond pas (délai dépassé).", "The server does not answer (timed out).").to_string(),
        ureq::Error::BadUri(_) => tr("Ce lien n'est pas une adresse valide.", "This link is not a valid address.").to_string(),
        ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed => {
            tr("Le lien redirige trop de fois ou vers une adresse invalide.", "The link redirects too many times or to an invalid address.").to_string()
        }
        other => tf!("Erreur réseau : {other}.", "Network error: {other}."),
    };
    UtilityError::Failed(message)
}
