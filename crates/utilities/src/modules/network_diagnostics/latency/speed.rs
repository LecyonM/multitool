//! Débits descendant et montant du « Test de latence et de débit », avec un ou plusieurs flux en parallèle,
//! et latence mesurée pendant le transfert (bufferbloat).

use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
use multitool_core::{format_size, ProgressUpdate};

use super::{bufferbloat_grade, ms, Stats};

const UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";
const UPLOAD_BYTES: usize = 8_000_000;
const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=25000000";
/// Hôte dont on observe la latence pendant le téléchargement (c'est aussi l'un des serveurs mesurés au repos).
pub const LOAD_PROBE: &str = "1.1.1.1:443";
/// Durée maximale du téléchargement, quel que soit le nombre de flux.
const DOWNLOAD_MAX: Duration = Duration::from_secs(15);
/// Durée maximale de la mesure à un seul flux faite pour comparer.
const SINGLE_MAX: Duration = Duration::from_secs(8);
const UPLOAD_MAX: Duration = Duration::from_secs(20);
/// Nombre maximal de flux en parallèle (au-delà, on mesure surtout la machine et non plus la ligne).
pub const MAX_STREAMS: usize = 8;

/// Adresses utilisées pour les mesures. Les variables `MULTITOOL_SPEED_DOWN` et `MULTITOOL_SPEED_UP` les remplacent :
/// elles servent aux essais de bout en bout contre un faux serveur local.
pub struct Endpoints {
    pub download: String,
    pub upload: String,
    pub probe: String,
}

impl Endpoints {
    pub fn from_environment() -> Self {
        let pick = |name: &str, default: &str| {
            std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
        };
        Endpoints {
            download: pick("MULTITOOL_SPEED_DOWN", DOWNLOAD_URL),
            upload: pick("MULTITOOL_SPEED_UP", UPLOAD_URL),
            probe: pick("MULTITOOL_SPEED_PROBE", LOAD_PROBE),
        }
    }
}

/// Résultat d'un transfert fait par un ou plusieurs flux en parallèle.
#[derive(Debug)]
pub struct Transfer {
    /// Un résultat par flux : (octets, secondes) ou la raison de l'échec.
    pub streams: Vec<Result<(u64, f64), String>>,
}

impl Transfer {
    fn successes(&self) -> impl Iterator<Item = (u64, f64)> + '_ {
        self.streams.iter().filter_map(|s| s.as_ref().ok().copied())
    }

    /// Octets transférés par tous les flux qui ont abouti.
    pub fn bytes(&self) -> u64 {
        self.successes().map(|(bytes, _)| bytes).sum()
    }

    /// Durée du transfert : celle du flux le plus long (les flux démarrent ensemble).
    pub fn secs(&self) -> f64 {
        self.successes().map(|(_, secs)| secs).fold(0.0, f64::max)
    }

    /// Débit cumulé en Mbit/s ; `None` si aucun flux n'a abouti.
    pub fn mbit(&self) -> Option<f64> {
        let secs = self.secs();
        (secs > 0.0).then(|| self.bytes() as f64 * 8.0 / secs / 1_000_000.0)
    }

    /// Débit de chaque flux qui a abouti, en Mbit/s.
    pub fn per_stream_mbit(&self) -> Vec<f64> {
        self.successes().map(|(bytes, secs)| bytes as f64 * 8.0 / secs / 1_000_000.0).collect()
    }

    /// Première raison d'échec parmi les flux, s'il y en a.
    pub fn first_error(&self) -> Option<&str> {
        self.streams.iter().find_map(|s| s.as_ref().err().map(String::as_str))
    }

    pub fn failures(&self) -> usize {
        self.streams.iter().filter(|s| s.is_err()).count()
    }
}

/// Lance `count` flux en parallèle ; `work` reçoit le compteur d'octets du flux (pour la progression) et renvoie
/// (octets, secondes). `report(octets cumulés, secondes écoulées)` est appelé depuis le fil appelant.
fn run_parallel(
    count: usize,
    mut report: impl FnMut(u64, f64),
    work: impl Fn(&AtomicU64) -> Result<(u64, f64), String> + Sync,
) -> Transfer {
    let counters: Vec<AtomicU64> = (0..count.max(1)).map(|_| AtomicU64::new(0)).collect();
    let start = Instant::now();
    let streams = thread::scope(|scope| {
        let handles: Vec<_> = counters
            .iter()
            .map(|counter| {
                let work = &work;
                scope.spawn(move || work(counter))
            })
            .collect();
        while !handles.iter().all(|h| h.is_finished()) {
            report(counters.iter().map(|c| c.load(Ordering::Relaxed)).sum(), start.elapsed().as_secs_f64());
            thread::sleep(Duration::from_millis(150));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err(tr("flux interrompu", "stream interrupted").to_string())))
            .collect()
    });
    Transfer { streams }
}

/// Télécharge `url` avec `streams` flux en parallèle, chacun jusqu'à `max` de durée.
pub fn download_streams(url: &str, streams: usize, max: Duration, report: impl FnMut(u64, f64)) -> Transfer {
    run_parallel(streams, report, |counter| {
        measure_download(url, max, |bytes, _| counter.store(bytes, Ordering::Relaxed))
    })
}

/// Envoie `size` octets par flux vers `url`, avec `streams` flux en parallèle.
pub fn upload_streams(url: &str, streams: usize, size: usize, max: Duration, report: impl FnMut(u64, f64)) -> Transfer {
    run_parallel(streams, report, |_| measure_upload(url, size, max))
}

/// Télécharge `url` jusqu'à `max` de durée ; renvoie (octets reçus, secondes).
pub fn measure_download(
    url: &str,
    max: Duration,
    mut report: impl FnMut(u64, f64),
) -> Result<(u64, f64), String> {
    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(Some(max + Duration::from_secs(5)))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent.get(url).call().map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(tf!("le serveur répond {}", "the server answers {}", response.status().as_u16()));
    }
    let mut reader = response.body_mut().as_reader();
    let start = Instant::now();
    let (mut total, mut buffer) = (0u64, vec![0u8; 64 * 1024]);
    let mut last_report = Instant::now();
    loop {
        let read = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if last_report.elapsed() > Duration::from_millis(150) {
            report(total, start.elapsed().as_secs_f64());
            last_report = Instant::now();
        }
        if start.elapsed() >= max {
            break;
        }
    }
    report(total, start.elapsed().as_secs_f64());
    let secs = start.elapsed().as_secs_f64();
    if total == 0 || secs <= 0.0 {
        return Err(tr("aucune donnée reçue", "no data received").into());
    }
    Ok((total, secs))
}

/// Envoie `size` octets en POST ; renvoie (octets envoyés, secondes).
pub fn measure_upload(url: &str, size: usize, max: Duration) -> Result<(u64, f64), String> {
    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(Some(max))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let body = vec![0x55u8; size];
    let start = Instant::now();
    let response = agent.post(url).send(&body[..]).map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(tf!("le serveur répond {}", "the server answers {}", response.status().as_u16()));
    }
    let secs = start.elapsed().as_secs_f64();
    if secs <= 0.0 {
        return Err(tr("durée nulle", "zero duration").into());
    }
    Ok((size as u64, secs))
}

/// Mesures en boucle (jusqu'à `stop`) : sert à observer la latence pendant un transfert.
fn probe_until(address: &str, stop: &AtomicBool) -> Vec<Option<f64>> {
    let resolved: Option<SocketAddr> = address.to_socket_addrs().ok().and_then(|mut a| a.next());
    let mut samples = Vec::new();
    while !stop.load(Ordering::Relaxed) && samples.len() < 200 {
        samples.push(resolved.and_then(|socket_address| {
            let start = Instant::now();
            TcpStream::connect_timeout(&socket_address, Duration::from_millis(3000))
                .ok()
                .map(|_| start.elapsed().as_secs_f64() * 1000.0)
        }));
        thread::sleep(Duration::from_millis(150));
    }
    samples
}

/// Débit en Mbit/s avec la virgule française (deux décimales sous 10, une au-delà).
fn format_mbit(value: f64) -> String {
    if value < 10.0 {
        format!("{value:.2}").local_decimal()
    } else {
        format!("{value:.1}").local_decimal()
    }
}

/// Durée en secondes avec la virgule française.
fn seconds(value: f64) -> String {
    format!("{value:.1} s").local_decimal()
}

fn rate(mbit: f64, bytes: u64, secs: f64) -> String {
    format!("{} Mb/s ({}/s)", format_mbit(mbit), format_size((bytes as f64 / secs.max(0.001)) as u64))
}

/// « 1 flux » ou « 4 flux » : libellé placé entre parenthèses après le nom de la mesure.
fn streams_label(streams: usize) -> String {
    if multitool_core::i18n::is_en() {
        if streams == 1 { "1 stream".to_string() } else { format!("{streams} streams") }
    } else {
        format!("{streams} flux")
    }
}

/// Les flux se partagent-ils la ligne de façon équilibrée ? Compare le plus lent au plus rapide.
pub fn balance_verdict(rates: &[f64]) -> String {
    let fastest = rates.iter().copied().fold(0.0, f64::max);
    let slowest = rates.iter().copied().fold(f64::MAX, f64::min);
    if rates.len() < 2 || fastest <= 0.0 {
        return String::new();
    }
    let share = slowest / fastest;
    if share >= 0.7 {
        tr("équilibrés (le plus lent atteint au moins 70 % du plus rapide)", "balanced (the slowest reaches at least 70 % of the fastest)").into()
    } else if share >= 0.4 {
        tf!("assez inégaux (le plus lent n'atteint que {} % du plus rapide)", "rather uneven (the slowest only reaches {} % of the fastest)", (share * 100.0).round())
    } else {
        tf!(
            "très inégaux (le plus lent n'atteint que {} % du plus rapide) : une connexion est bridée ou subit des pertes", "very uneven (the slowest only reaches {} % of the fastest): one connection is throttled or suffers losses",
            (share * 100.0).round()
        )
    }
}

/// Gain obtenu en passant d'un flux à plusieurs : dit ce qui limite le débit.
pub fn scaling_verdict(single: f64, multi: f64, streams: usize) -> String {
    if single <= 0.0 {
        return String::new();
    }
    let ratio = multi / single;
    let factor = format!("× {}", format!("{ratio:.1}").local_decimal());
    if ratio < 1.15 {
        tf!("{factor} : un seul flux remplit déjà la ligne, c'est la bande passante qui limite", "{factor}: a single stream already fills the line, bandwidth is the limit")
    } else if ratio < 1.6 {
        tf!("{factor} : léger gain, un flux seul ne remplit pas tout à fait la ligne", "{factor}: slight gain, a single stream does not quite fill the line")
    } else {
        tf!(
            "{factor} avec {streams} flux : un seul flux ne remplit pas la ligne (latence élevée, fenêtre TCP trop petite ou serveur qui bride chaque connexion) ; les téléchargements en parallèle iront plus vite", "{factor} with {streams} streams: a single stream does not fill the line (high latency, TCP window too small or a server that throttles each connection); parallel downloads will be faster"
        )
    }
}

/// Lignes du résumé pour le débit descendant. `stats` et `targets` servent à retrouver la latence au repos de `endpoints.probe`.
pub fn download_rows(
    endpoints: &Endpoints,
    streams: usize,
    compare: bool,
    stats: &[Stats],
    targets: &[(String, String)],
    progress: &dyn Fn(ProgressUpdate),
) -> Vec<(String, String)> {
    let streams = streams.clamp(1, MAX_STREAMS);
    let mut rows = Vec::new();

    let single = (compare && streams >= 2).then(|| {
        download_streams(&endpoints.download, 1, SINGLE_MAX, |bytes, secs| {
            progress(ProgressUpdate::new(
                0.66 + 0.12 * (secs / SINGLE_MAX.as_secs_f64()).min(1.0),
                tf!("Débit avec un seul flux : {} reçus", "Speed with a single stream: {} received", format_size(bytes)),
            ));
        })
    });
    let first = if single.is_some() { 0.78 } else { 0.66 };

    let stop = AtomicBool::new(false);
    let (transfer, loaded) = thread::scope(|scope| {
        let loaded = scope.spawn(|| probe_until(&endpoints.probe, &stop));
        let transfer = download_streams(&endpoints.download, streams, DOWNLOAD_MAX, |bytes, secs| {
            progress(ProgressUpdate::new(
                first + (0.99 - first) * (secs / DOWNLOAD_MAX.as_secs_f64()).min(1.0),
                tf!(
                    "Débit ({}) : {} reçus ({}/s)", "Speed ({}): {} received ({}/s)",
                    streams_label(streams),
                    format_size(bytes),
                    format_size((bytes as f64 / secs.max(0.1)) as u64)
                ),
            ));
        });
        stop.store(true, Ordering::Relaxed);
        (transfer, loaded.join().unwrap_or_default())
    });

    let loaded_stats = Stats::from(loaded.clone(), loaded.len());
    if loaded_stats.received >= 3 {
        let idle = stats
            .iter()
            .zip(targets)
            .find(|(s, (_, address))| *address == endpoints.probe && s.received > 0)
            .map(|(s, _)| s.mean);
        if let Some(idle) = idle {
            rows.push((
                tr("Latence en charge (pendant le téléchargement)", "Latency under load (during the download)").into(),
                tf!("{} (au repos : {})", "{} (idle: {})", ms(loaded_stats.mean), ms(idle)),
            ));
            rows.push((tr("Bufferbloat", "Bufferbloat").into(), bufferbloat_grade(idle, loaded_stats.mean).into()));
        }
    }

    let label = if streams > 1 { tf!("Débit descendant ({})", "Download speed ({})", streams_label(streams)) } else { tr("Débit descendant", "Download speed").to_string() };
    match transfer.mbit() {
        Some(mbit) => {
            rows.push((label, rate(mbit, transfer.bytes(), transfer.secs())));
            rows.push((tr("Données reçues", "Data received").into(), tf!("{} en {}", "{} in {}", format_size(transfer.bytes()), seconds(transfer.secs()))));
            let per_stream = transfer.per_stream_mbit();
            if streams > 1 {
                let listed: Vec<String> = per_stream.iter().map(|m| format_mbit(*m)).collect();
                rows.push((tr("Débit par flux", "Speed per stream").into(), format!("{} Mb/s", listed.join(" · "))));
                let balance = balance_verdict(&per_stream);
                if !balance.is_empty() {
                    rows.push((tr("Répartition entre les flux", "Split between the streams").into(), balance));
                }
                if transfer.failures() > 0 {
                    rows.push((
                        tr("Flux en échec", "Failed streams").into(),
                        tf!("{} sur {} ({})", "{} of {} ({})", transfer.failures(), streams, transfer.first_error().unwrap_or(tr("raison inconnue", "unknown reason"))),
                    ));
                }
            }
            if let Some(one) = single.as_ref() {
                match one.mbit() {
                    Some(single_mbit) => {
                        rows.push((tr("Débit descendant (1 flux)", "Download speed (1 stream)").into(), rate(single_mbit, one.bytes(), one.secs())));
                        rows.push((tr("Gain du multi-flux", "Multi-stream gain").into(), scaling_verdict(single_mbit, mbit, streams)));
                    }
                    None => rows.push((
                        tr("Gain du multi-flux", "Multi-stream gain").into(),
                        tr("comparaison impossible : la mesure avec un seul flux a échoué", "comparison impossible: the single-stream measurement failed").into(),
                    )),
                }
            }
        }
        None => rows.push((
            label,
            tf!("mesure impossible : {}", "measurement impossible: {}", transfer.first_error().unwrap_or(tr("aucune donnée reçue", "no data received"))),
        )),
    }
    if compare && streams < 2 {
        rows.push((tr("Gain du multi-flux", "Multi-stream gain").into(), tr("choisissez au moins 2 flux pour comparer", "choose at least 2 streams to compare").into()));
    }
    rows
}

/// Lignes du résumé pour le débit montant : chaque flux envoie `UPLOAD_BYTES` octets.
pub fn upload_rows(endpoints: &Endpoints, streams: usize, progress: &dyn Fn(ProgressUpdate)) -> Vec<(String, String)> {
    let streams = streams.clamp(1, MAX_STREAMS);
    progress(ProgressUpdate::new(0.95, tr("Mesure du débit montant…", "Measuring the upload speed…")));
    let transfer = upload_streams(&endpoints.upload, streams, UPLOAD_BYTES, UPLOAD_MAX, |_, secs| {
        progress(ProgressUpdate::new(
            0.95 + 0.04 * (secs / UPLOAD_MAX.as_secs_f64()).min(1.0),
            tf!("Débit montant ({}) : envoi en cours…", "Upload speed ({}): sending…", streams_label(streams)),
        ));
    });
    let label = if streams > 1 { tf!("Débit montant ({})", "Upload speed ({})", streams_label(streams)) } else { tr("Débit montant", "Upload speed").to_string() };
    let mut rows = Vec::new();
    match transfer.mbit() {
        Some(mbit) => {
            rows.push((label, rate(mbit, transfer.bytes(), transfer.secs())));
            if streams > 1 {
                let per_stream = transfer.per_stream_mbit();
                let listed: Vec<String> = per_stream.iter().map(|m| format_mbit(*m)).collect();
                rows.push((tr("Débit montant par flux", "Upload speed per stream").into(), format!("{} Mb/s", listed.join(" · "))));
                if transfer.failures() > 0 {
                    rows.push((
                        tr("Flux montants en échec", "Failed upload streams").into(),
                        tf!("{} sur {} ({})", "{} of {} ({})", transfer.failures(), streams, transfer.first_error().unwrap_or(tr("raison inconnue", "unknown reason"))),
                    ));
                }
            }
        }
        None => rows.push((label, tf!("mesure impossible : {}", "measurement impossible: {}", transfer.first_error().unwrap_or(tr("aucune donnée envoyée", "no data sent"))))),
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    /// Serveur HTTP minimal : répond à `connections` requêtes GET avec `body` octets ; les `failing` premières reçoivent 503.
    fn serve_downloads(connections: usize, body: usize, failing: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for index in 0..connections {
                let Ok((mut stream, _)) = listener.accept() else { return };
                thread::spawn(move || {
                    let mut request = [0u8; 2048];
                    let _ = stream.read(&mut request);
                    if index < failing {
                        let _ = write!(stream, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    } else {
                        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {body}\r\nConnection: close\r\n\r\n");
                        let _ = stream.write_all(&vec![7u8; body]);
                    }
                });
            }
        });
        format!("http://127.0.0.1:{port}/down")
    }

    /// Serveur qui reçoit `connections` envois POST complets et compte les octets de corps reçus.
    fn serve_uploads(connections: usize) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&received);
        thread::spawn(move || {
            for _ in 0..connections {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let counter = Arc::clone(&counter);
                thread::spawn(move || {
                    let mut data = Vec::new();
                    let mut chunk = [0u8; 65536];
                    loop {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        data.extend_from_slice(&chunk[..n]);
                        let head = String::from_utf8_lossy(&data[..data.len().min(400)]).to_lowercase();
                        if let (Some(split), Some(at)) = (data.windows(4).position(|w| w == b"\r\n\r\n"), head.find("content-length: ")) {
                            let len: usize = head[at + 16..].split("\r\n").next().unwrap().trim().parse().unwrap();
                            if data.len() >= split + 4 + len {
                                counter.fetch_add(len, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                });
            }
        });
        (format!("http://127.0.0.1:{port}/up"), received)
    }

    fn local(download: &str, upload: &str) -> Endpoints {
        Endpoints { download: download.into(), upload: upload.into(), probe: "127.0.0.1:1".into() }
    }

    fn labels(rows: &[(String, String)]) -> Vec<&str> {
        rows.iter().map(|(label, _)| label.as_str()).collect()
    }

    #[test]
    fn a_single_download_is_measured_against_a_local_server() {
        let url = serve_downloads(1, 2_000_000, 0);
        let (bytes, secs) = measure_download(&url, Duration::from_secs(5), |_, _| {}).unwrap();
        assert_eq!(bytes, 2_000_000);
        assert!(secs > 0.0);
        assert!(measure_download("http://127.0.0.1:1/x", Duration::from_secs(1), |_, _| {}).is_err());
    }

    #[test]
    fn several_streams_download_in_parallel_and_add_up() {
        let url = serve_downloads(3, 400_000, 0);
        let transfer = download_streams(&url, 3, Duration::from_secs(5), |_, _| {});
        assert_eq!(transfer.streams.len(), 3);
        assert_eq!(transfer.failures(), 0);
        assert_eq!(transfer.bytes(), 1_200_000);
        assert_eq!(transfer.per_stream_mbit().len(), 3);
        let total = transfer.mbit().unwrap();
        assert!(total > 0.0);
        // Le débit cumulé n'est jamais inférieur à celui du plus lent des flux (même quantité de données pour
        // tous) ; il peut l'être à celui d'un flux bien plus rapide que les autres, d'où ce seul contrôle.
        let slowest = transfer.per_stream_mbit().into_iter().fold(f64::INFINITY, f64::min);
        assert!(total >= slowest * 0.99, "cumulé {total}, plus lent {slowest}");
    }

    #[test]
    fn a_failing_stream_is_reported_and_the_others_still_count() {
        let url = serve_downloads(2, 100_000, 1);
        let transfer = download_streams(&url, 2, Duration::from_secs(5), |_, _| {});
        assert_eq!(transfer.failures(), 1);
        assert_eq!(transfer.bytes(), 100_000);
        assert!(transfer.first_error().unwrap().contains("503"));
        assert!(transfer.mbit().is_some());
    }

    #[test]
    fn when_every_stream_fails_there_is_no_speed() {
        let transfer = download_streams("http://127.0.0.1:1/x", 2, Duration::from_secs(1), |_, _| {});
        assert_eq!(transfer.failures(), 2);
        assert!(transfer.mbit().is_none());
        assert!(transfer.first_error().is_some());
        assert_eq!(transfer.bytes(), 0);
    }

    #[test]
    fn progress_is_reported_while_the_streams_run() {
        let url = serve_downloads(2, 3_000_000, 0);
        let mut last = 0;
        let transfer = download_streams(&url, 2, Duration::from_secs(5), |bytes, _| last = last.max(bytes));
        assert_eq!(transfer.bytes(), 6_000_000);
        // Le compteur n'est jamais supérieur au total (il peut rester à 0 si tout est allé très vite).
        assert!(last <= 6_000_000);
    }

    #[test]
    fn uploads_run_in_parallel_too() {
        let (url, received) = serve_uploads(2);
        let transfer = upload_streams(&url, 2, 300_000, Duration::from_secs(5), |_, _| {});
        assert_eq!(transfer.failures(), 0);
        assert_eq!(transfer.bytes(), 600_000);
        assert!(transfer.mbit().unwrap() > 0.0);
        assert_eq!(received.load(Ordering::Relaxed), 600_000);

        let (url, received) = serve_uploads(1);
        let (bytes, secs) = measure_upload(&url, 500_000, Duration::from_secs(5)).unwrap();
        assert_eq!((bytes, received.load(Ordering::Relaxed)), (500_000, 500_000));
        assert!(secs > 0.0);
        assert!(measure_upload("http://127.0.0.1:1/up", 10, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn the_balance_between_streams_is_judged_on_the_slowest() {
        assert!(balance_verdict(&[40.0, 38.0, 44.0, 41.0]).starts_with("équilibrés"));
        let uneven = balance_verdict(&[40.0, 20.0]);
        assert!(uneven.starts_with("assez inégaux") && uneven.contains("50 %"), "{uneven}");
        let bad = balance_verdict(&[40.0, 8.0]);
        assert!(bad.starts_with("très inégaux") && bad.contains("20 %"), "{bad}");
        assert_eq!(balance_verdict(&[40.0]), "");
        assert_eq!(balance_verdict(&[]), "");
    }

    #[test]
    fn the_gain_of_several_streams_says_what_limits_the_line() {
        assert!(scaling_verdict(40.0, 42.0, 4).contains("bande passante"));
        assert!(scaling_verdict(40.0, 52.0, 4).contains("léger gain"));
        let big = scaling_verdict(40.0, 120.0, 4);
        assert!(big.starts_with("× 3,0 avec 4 flux") && big.contains("fenêtre TCP"), "{big}");
        assert_eq!(scaling_verdict(0.0, 10.0, 4), "");
    }

    #[test]
    fn the_download_report_compares_one_stream_with_several() {
        // 1 connexion pour la mesure à un seul flux, 2 pour la mesure en parallèle.
        let url = serve_downloads(3, 300_000, 0);
        let rows = download_rows(&local(&url, ""), 2, true, &[], &[], &|_| {});
        let names = labels(&rows);
        for expected in [
            "Débit descendant (2 flux)",
            "Données reçues",
            "Débit par flux",
            "Répartition entre les flux",
            "Débit descendant (1 flux)",
            "Gain du multi-flux",
        ] {
            assert!(names.contains(&expected), "{expected} manque dans {names:?}");
        }
        let per_stream = &rows.iter().find(|(l, _)| l == "Débit par flux").unwrap().1;
        assert!(per_stream.contains(" · ") && per_stream.ends_with("Mb/s"), "{per_stream}");
    }

    #[test]
    fn a_single_stream_report_has_no_per_stream_detail() {
        let url = serve_downloads(1, 300_000, 0);
        let rows = download_rows(&local(&url, ""), 1, false, &[], &[], &|_| {});
        assert_eq!(labels(&rows), ["Débit descendant", "Données reçues"]);
        assert!(rows[0].1.contains("Mb/s"));
    }

    #[test]
    fn comparing_needs_at_least_two_streams_and_failures_are_explained() {
        let url = serve_downloads(1, 100_000, 0);
        let rows = download_rows(&local(&url, ""), 1, true, &[], &[], &|_| {});
        assert!(rows.iter().any(|(l, v)| l == "Gain du multi-flux" && v.contains("au moins 2 flux")), "{rows:?}");

        let rows = download_rows(&local("http://127.0.0.1:1/x", ""), 2, false, &[], &[], &|_| {});
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "Débit descendant (2 flux)");
        assert!(rows[0].1.starts_with("mesure impossible"), "{rows:?}");
    }

    #[test]
    fn a_failed_single_stream_comparison_is_said_without_hiding_the_main_result() {
        // La première connexion (mesure à un seul flux) échoue, les deux suivantes réussissent.
        let url = serve_downloads(3, 200_000, 1);
        let rows = download_rows(&local(&url, ""), 2, true, &[], &[], &|_| {});
        assert!(rows.iter().any(|(l, _)| l == "Débit descendant (2 flux)"));
        assert!(rows.iter().any(|(l, v)| l == "Gain du multi-flux" && v.contains("a échoué")), "{rows:?}");
    }

    #[test]
    fn the_upload_report_lists_each_stream() {
        let (url, _) = serve_uploads(2);
        let rows = upload_rows(&local("", &url), 2, &|_| {});
        assert_eq!(labels(&rows), ["Débit montant (2 flux)", "Débit montant par flux"]);
        let (url, _) = serve_uploads(1);
        let rows = upload_rows(&local("", &url), 1, &|_| {});
        assert_eq!(labels(&rows), ["Débit montant"]);
        let rows = upload_rows(&local("", "http://127.0.0.1:1/up"), 1, &|_| {});
        assert!(rows[0].1.starts_with("mesure impossible"), "{rows:?}");
    }

    #[test]
    fn the_speed_numbers_use_the_french_comma() {
        assert_eq!(format_mbit(4.5), "4,50");
        assert_eq!(format_mbit(123.456), "123,5");
        assert_eq!(seconds(2.34), "2,3 s");
    }
}
