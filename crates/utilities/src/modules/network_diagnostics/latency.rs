//! « Test de latence et de débit » : temps de connexion TCP vers plusieurs serveurs (sans droits
//! administrateur, donc sans `ping`) et, si demandé, débit descendant.

use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use multitool_core::{
    format_size, Field, Grid, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo,
};
use serde_json::json;

pub struct LatencyTest;

const HOSTS: [(&str, &str); 4] = [
    ("Cloudflare", "1.1.1.1:443"),
    ("Google DNS", "8.8.8.8:443"),
    ("Google", "www.google.com:443"),
    ("Wikipédia", "www.wikipedia.org:443"),
];
const UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";
const UPLOAD_BYTES: usize = 8_000_000;
const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=25000000";
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const PAUSE: Duration = Duration::from_millis(120);

impl Utility for LatencyTest {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "latency_test",
            "Test de latence et de débit",
            "Mesure le temps de réponse vers plusieurs serveurs (min, médiane, moyenne, max, instabilité, pertes, profil) et, au choix, les débits descendant et montant et la latence en charge (bufferbloat).",
            "Réseau",
        ).order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("custom", "Autre serveur à tester")
                .placeholder("Adresse ou nom, avec un port si besoin : 192.168.1.1:80")
                .optional(),
            Field::number("count", "Nombre de mesures par serveur")
                .range(3.0, 50.0)
                .default_value(json!(10)),
            Field::checkbox("speed", "Mesurer aussi le débit descendant (télécharge environ 25 Mo) et la latence en charge (bufferbloat)"),
            Field::checkbox("upload", "Mesurer aussi le débit montant (envoie environ 8 Mo)"),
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
        let count = input.number("count").unwrap_or(10.0).clamp(3.0, 50.0) as usize;
        let mut targets: Vec<(String, String)> = HOSTS
            .iter()
            .map(|(label, address)| ((*label).to_string(), (*address).to_string()))
            .collect();
        let custom = input.string("custom");
        if !custom.trim().is_empty() {
            targets.insert(0, ("Votre serveur".into(), with_default_port(custom.trim())?));
        }
        let want_speed = input.bool("speed");

        let done = AtomicUsize::new(0);
        let total = targets.len() * count;
        let stats: Vec<Stats> = thread::scope(|scope| {
            let handles: Vec<_> = targets
                .iter()
                .map(|(_, address)| {
                    let done = &done;
                    scope.spawn(move || {
                        let samples = probe(address, count, || {
                            done.fetch_add(1, Ordering::Relaxed);
                        });
                        Stats::from(samples, count)
                    })
                })
                .collect();
            while !handles.iter().all(|h| h.is_finished()) {
                let finished = done.load(Ordering::Relaxed);
                progress(ProgressUpdate::new(
                    finished as f64 / (total as f64 * if want_speed { 1.5 } else { 1.0 }),
                    format!("Mesure de la latence : {finished} sur {total}"),
                ));
                thread::sleep(Duration::from_millis(100));
            }
            handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
        });

        let mut grid = Grid::new(&["Serveur", "Adresse", "Min", "Moyenne", "Max", "Instabilité", "Gigue", "Pertes", "Médiane", "Profil"]);
        for ((label, address), s) in targets.iter().zip(&stats) {
            grid.push(if s.received == 0 {
                vec![label.clone(), address.clone(), "—".into(), "—".into(), "—".into(), "—".into(), "—".into(), format!("{} %", s.loss_percent()), "—".into(), s.profile.clone()]
            } else {
                vec![
                    label.clone(),
                    address.clone(),
                    ms(s.min),
                    ms(s.mean),
                    ms(s.max),
                    ms(s.jitter),
                    ms(s.step_jitter),
                    format!("{} %", s.loss_percent()),
                    ms(s.median),
                    s.profile.clone(),
                ]
            });
        }

        let reachable: Vec<&Stats> = stats.iter().filter(|s| s.received > 0).collect();
        let mut rows = vec![("Mesures par serveur".to_string(), count.to_string())];
        if reachable.is_empty() {
            rows.push(("Verdict".into(), "aucun serveur n'a répondu : pas d'accès à internet ?".into()));
        } else {
            let best = reachable.iter().map(|s| s.mean).fold(f64::MAX, f64::min);
            rows.push(("Meilleure latence moyenne".into(), ms(best)));
            rows.push(("Verdict".into(), verdict(best, &reachable).into()));
            if let Some(calls) = reachable.iter().min_by(|a, b| a.mean.total_cmp(&b.mean)).map(|s| video_call_verdict(s)) {
                rows.push(("Visioconférence (Teams, Zoom, Meet)".into(), calls));
            }
        }

        if want_speed {
            let stop = AtomicBool::new(false);
            let (outcome, loaded) = thread::scope(|scope| {
                let loaded = scope.spawn(|| probe_until("1.1.1.1:443", &stop));
                let outcome = measure_download(DOWNLOAD_URL, Duration::from_secs(15), |bytes, secs| {
                    progress(ProgressUpdate::new(
                        0.66 + 0.33 * (secs / 15.0).min(1.0),
                        format!("Débit : {} reçus ({}/s)", format_size(bytes), format_size((bytes as f64 / secs.max(0.1)) as u64)),
                    ));
                });
                stop.store(true, Ordering::Relaxed);
                (outcome, loaded.join().unwrap_or_default())
            });
            let loaded_stats = Stats::from(loaded.clone(), loaded.len());
            if loaded_stats.received >= 3 {
                if let Some(idle) = stats.iter().zip(&targets).find(|(s, (_, a))| a == "1.1.1.1:443" && s.received > 0).map(|(s, _)| s.mean) {
                    rows.push(("Latence en charge (pendant le téléchargement)".into(), format!("{} (au repos : {})", ms(loaded_stats.mean), ms(idle))));
                    rows.push(("Bufferbloat".into(), bufferbloat_grade(idle, loaded_stats.mean).into()));
                }
            }
            match outcome {
                Ok((bytes, secs)) => {
                    let mbit = bytes as f64 * 8.0 / secs / 1_000_000.0;
                    rows.push(("Débit descendant".into(), format!("{} Mb/s ({}/s)", format_mbit(mbit), format_size((bytes as f64 / secs) as u64))));
                    rows.push(("Données reçues".into(), format!("{} en {}", format_size(bytes), seconds(secs))));
                }
                Err(error) => rows.push(("Débit descendant".into(), format!("mesure impossible : {error}"))),
            }
        }
        if input.bool("upload") {
            progress(ProgressUpdate::new(0.95, "Mesure du débit montant…"));
            match measure_upload(UPLOAD_URL, UPLOAD_BYTES, Duration::from_secs(20)) {
                Ok((bytes, secs)) => {
                    let mbit = bytes as f64 * 8.0 / secs / 1_000_000.0;
                    rows.push(("Débit montant".into(), format!("{} Mb/s ({}/s)", format_mbit(mbit), format_size((bytes as f64 / secs) as u64))));
                }
                Err(error) => rows.push(("Débit montant".into(), format!("mesure impossible : {error}"))),
            }
        }
        Ok(Output::table(rows)
            .with_grid(grid)
            .with_text("La latence est mesurée par des connexions TCP (port 443 par défaut) : elle est proche d'un ping mais n'en est pas un. « Instabilité » = écart entre les mesures ; plus il est faible, plus la connexion est régulière. « Gigue » = écart moyen entre deux mesures qui se suivent : c'est elle qui hache le son et l'image d'un appel. « Profil » dessine les mesures successives (▁ = rapide, █ = lent). « Bufferbloat » : de combien la latence grimpe quand la ligne est saturée ; une forte hausse gêne les jeux et les appels vidéo."))
    }
}

/// La ligne tient-elle une visioconférence ? Seuils usuels des éditeurs : aller-retour sous 100 ms, gigue sous 30 ms, moins de 1 % de pertes
/// (« correct » jusqu'à 200 ms, 50 ms et 5 %). Le critère le plus mauvais décide, et on dit lequel.
pub fn video_call_verdict(best: &Stats) -> String {
    let loss = best.loss_percent() as f64;
    let checks = [
        ("latence", best.mean, 100.0, 200.0, "ms"),
        ("gigue", best.step_jitter, 30.0, 50.0, "ms"),
        ("pertes", loss, 1.0, 5.0, "%"),
    ];
    let mut level = 0; // 0 bon, 1 correct, 2 mauvais
    let mut cause = "";
    for (name, value, good, fair, _) in checks {
        let here = if value < good { 0 } else if value < fair { 1 } else { 2 };
        if here > level {
            level = here;
            cause = name;
        }
    }
    match level {
        0 => "oui : latence, gigue et pertes sont dans les seuils d'une bonne visioconférence".into(),
        1 => format!("correct, avec des à-coups possibles ({cause} limite)"),
        _ => format!("difficile : {cause} trop élevée pour une visioconférence fluide"),
    }
}

/// Appréciation de la latence : instable si des mesures se perdent (10 % ou plus), sinon excellente, bonne, moyenne ou élevée selon la meilleure moyenne.
fn verdict(best_mean: f64, reachable: &[&Stats]) -> &'static str {
    let lossy = reachable.iter().any(|s| s.loss_percent() >= 10);
    if lossy {
        "connexion instable : des mesures se perdent"
    } else if best_mean < 30.0 {
        "excellente latence"
    } else if best_mean < 80.0 {
        "bonne latence"
    } else if best_mean < 150.0 {
        "latence moyenne"
    } else {
        "latence élevée"
    }
}

/// Durée en millisecondes avec la virgule française (une décimale sous 10 ms, arrondie au-delà).
fn ms(value: f64) -> String {
    if value < 10.0 {
        format!("{value:.1} ms").replace('.', ",")
    } else {
        format!("{} ms", value.round() as u64)
    }
}

/// Durée en secondes avec la virgule française.
fn seconds(value: f64) -> String {
    format!("{value:.1} s").replace('.', ",")
}

/// Débit en Mbit/s avec la virgule française (deux décimales sous 10, une au-delà).
fn format_mbit(value: f64) -> String {
    if value < 10.0 {
        format!("{value:.2}").replace('.', ",")
    } else {
        format!("{value:.1}").replace('.', ",")
    }
}

/// Adresse du serveur à mesurer : retire `https://` et le chemin, et ajoute le port 443 s'il manque ; erreur si le nom est invalide.
fn with_default_port(text: &str) -> Result<String, UtilityError> {
    let text = text.trim_start_matches("https://").trim_start_matches("http://");
    let host = text.split('/').next().unwrap_or("");
    let with_port = if host.contains(':') { host.to_string() } else { format!("{host}:443") };
    let valid = with_port
        .rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0))
        && !host.contains(' ');
    if valid {
        Ok(with_port)
    } else {
        Err(UtilityError::InvalidInput(
            "Serveur invalide : saisissez une adresse ou un nom, avec éventuellement un port (192.168.1.1:80).".into(),
        ))
    }
}

/// Évalue la hausse de latence sous charge : plus elle est forte, plus le routeur « gonfle » ses files d'attente.
pub fn bufferbloat_grade(idle_ms: f64, loaded_ms: f64) -> &'static str {
    let extra = (loaded_ms - idle_ms).max(0.0);
    if extra < 30.0 {
        "aucun (A) : la latence reste stable sous charge"
    } else if extra < 60.0 {
        "léger (B)"
    } else if extra < 200.0 {
        "notable (C) : visioconférences et jeux peuvent saccader pendant un gros transfert"
    } else {
        "fort (D) : la ligne sature ; activer le SQM / la gestion de file de la box aiderait"
    }
}

/// Dessine les mesures successives avec des blocs ; `·` pour une mesure perdue.
pub fn sparkline(samples: &[Option<f64>]) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let values: Vec<f64> = samples.iter().flatten().copied().collect();
    let (low, high) = (
        values.iter().copied().fold(f64::MAX, f64::min),
        values.iter().copied().fold(0.0, f64::max),
    );
    samples
        .iter()
        .map(|s| match s {
            None => '·',
            Some(v) if high - low < 1.0 => BLOCKS[1],
            Some(v) => BLOCKS[(((v - low) / (high - low)) * 7.0).round() as usize],
        })
        .collect()
}

/// Médiane d'une liste de valeurs.
fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) { (sorted[mid - 1] + sorted[mid]) / 2.0 } else { sorted[mid] }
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
        return Err(format!("le serveur répond {}", response.status().as_u16()));
    }
    let secs = start.elapsed().as_secs_f64();
    if secs <= 0.0 {
        return Err("durée nulle".into());
    }
    Ok((size as u64, secs))
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub median: f64,
    pub profile: String,
    pub sent: usize,
    pub received: usize,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub jitter: f64,
    /// Gigue « par paquet » : écart moyen entre deux mesures successives (comme dans la RFC 3550).
    pub step_jitter: f64,
}

impl Stats {
    pub fn from(samples: Vec<Option<f64>>, sent: usize) -> Self {
        let profile = sparkline(&samples);
        let values: Vec<f64> = samples.into_iter().flatten().collect();
        let step_jitter = if values.len() < 2 {
            0.0
        } else {
            values.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (values.len() - 1) as f64
        };
        if values.is_empty() {
            return Self { sent, profile, ..Self::default() };
        }
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        let variance = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / values.len() as f64;
        Self {
            sent,
            median: median(&values),
            profile,
            received: values.len(),
            min: values.iter().copied().fold(f64::MAX, f64::min),
            max: values.iter().copied().fold(0.0, f64::max),
            mean,
            jitter: variance.sqrt(),
            step_jitter,
        }
    }

    /// Pourcentage de mesures perdues (0 s'il n'y en a eu aucune).
    pub fn loss_percent(&self) -> usize {
        (self.sent - self.received)
            .saturating_mul(100)
            .checked_div(self.sent)
            .unwrap_or(0)
    }
}

/// `count` connexions TCP successives ; `None` pour une mesure perdue. `tick` après chaque mesure.
pub fn probe(address: &str, count: usize, tick: impl Fn()) -> Vec<Option<f64>> {
    let resolved: Option<SocketAddr> = address.to_socket_addrs().ok().and_then(|mut a| a.next());
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let sample = resolved.and_then(|socket_address| {
            let start = Instant::now();
            TcpStream::connect_timeout(&socket_address, PROBE_TIMEOUT)
                .ok()
                .map(|_| start.elapsed().as_secs_f64() * 1000.0)
        });
        samples.push(sample);
        tick();
        thread::sleep(PAUSE);
    }
    samples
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
        return Err(format!("le serveur répond {}", response.status().as_u16()));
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
    let secs = start.elapsed().as_secs_f64();
    if total == 0 || secs <= 0.0 {
        return Err("aucune donnée reçue".into());
    }
    Ok((total, secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn jitter_is_the_mean_gap_between_successive_samples() {
        let s = Stats::from(vec![Some(10.0), Some(20.0), None, Some(15.0)], 4);
        assert!((s.step_jitter - 7.5).abs() < 1e-9); // |20-10| = 10 puis |15-20| = 5
        assert_eq!(Stats::from(vec![Some(5.0)], 1).step_jitter, 0.0);
    }

    #[test]
    fn video_calls_are_judged_on_the_worst_criterion() {
        let stats = |mean: f64, jitter: f64, received: usize| Stats { mean, step_jitter: jitter, sent: 100, received, ..Stats::default() };
        assert!(video_call_verdict(&stats(25.0, 3.0, 100)).starts_with("oui"));
        assert!(video_call_verdict(&stats(120.0, 3.0, 100)).contains("latence limite"));
        assert!(video_call_verdict(&stats(25.0, 3.0, 96)).contains("pertes limite"));
        assert!(video_call_verdict(&stats(25.0, 80.0, 100)).starts_with("difficile : gigue"));
    }

    #[test]
    fn stats_handle_losses_and_empty_series() {
        let s = Stats::from(vec![Some(10.0), None, Some(30.0), Some(20.0)], 4);
        assert_eq!((s.received, s.min, s.max, s.mean), (3, 10.0, 30.0, 20.0));
        assert_eq!(s.loss_percent(), 25);
        assert!((s.jitter - 8.165).abs() < 0.01);
        let none = Stats::from(vec![None, None], 2);
        assert_eq!((none.received, none.loss_percent()), (0, 100));
    }

    #[test]
    fn probing_a_local_server_measures_fast_and_a_closed_port_is_lost() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        thread::spawn(move || for _ in listener.incoming() {});
        let samples = probe(&address, 3, || {});
        assert!(samples.iter().all(|s| s.is_some_and(|v| v < 500.0)));
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = closed.local_addr().unwrap().to_string();
        drop(closed);
        assert!(probe(&dead, 2, || {}).iter().all(Option::is_none));
    }

    #[test]
    fn download_speed_is_measured_against_a_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                let body = vec![7u8; 2_000_000];
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(&body);
            }
        });
        let (bytes, secs) = measure_download(&format!("http://127.0.0.1:{port}/x"), Duration::from_secs(5), |_, _| {}).unwrap();
        assert_eq!(bytes, 2_000_000);
        assert!(secs > 0.0);
        assert!(measure_download("http://127.0.0.1:1/x", Duration::from_secs(1), |_, _| {}).is_err());
    }

    #[test]
    fn the_report_for_a_custom_server_and_input_validation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        thread::spawn(move || for _ in listener.incoming() {});
        let output = LatencyTest.run(&Input::new().with("custom", address.as_str()).with("count", 3)).unwrap();
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows[0][0], "Votre serveur");
        assert_eq!(grid.rows[0][7], "0 %");
        assert!(output.table.iter().any(|e| e.label == "Verdict"));
        assert_eq!(with_default_port("example.com").unwrap(), "example.com:443");
        assert_eq!(with_default_port("https://10.0.0.1:8080/x").unwrap(), "10.0.0.1:8080");
        assert!(with_default_port("a b").is_err());
        assert!(with_default_port(":80").is_err());
        assert_eq!(ms(3.2), "3,2 ms");
        assert_eq!(ms(42.4), "42 ms");
    }

    #[test]
    fn median_profile_and_bufferbloat_are_computed() {
        let s = Stats::from(vec![Some(10.0), None, Some(30.0), Some(20.0), Some(100.0)], 5);
        assert_eq!(s.median, 25.0);
        assert_eq!(s.profile.chars().count(), 5);
        assert!(s.profile.starts_with('▁') && s.profile.ends_with('█') && s.profile.contains('·'));
        assert_eq!(sparkline(&[Some(5.0), Some(5.2)]), "▂▂");
        assert!(bufferbloat_grade(20.0, 35.0).starts_with("aucun"));
        assert!(bufferbloat_grade(20.0, 70.0).starts_with("léger"));
        assert!(bufferbloat_grade(20.0, 150.0).starts_with("notable"));
        assert!(bufferbloat_grade(20.0, 900.0).starts_with("fort"));
        assert!(bufferbloat_grade(50.0, 20.0).starts_with("aucun"));
    }

    #[test]
    fn upload_speed_is_measured_against_a_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut data = Vec::new();
            let mut chunk = [0u8; 65536];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&data[..data.len().min(400)]).to_lowercase();
                if let (Some(split), Some(at)) = (data.windows(4).position(|w| w == b"\r\n\r\n"), text.find("content-length: ")) {
                    let len: usize = text[at + 16..].split("\r\n").next().unwrap().trim().parse().unwrap();
                    if data.len() >= split + 4 + len {
                        break;
                    }
                }
            }
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            data.len()
        });
        let (bytes, secs) = measure_upload(&format!("http://127.0.0.1:{port}/up"), 500_000, Duration::from_secs(5)).unwrap();
        assert_eq!(bytes, 500_000);
        assert!(secs > 0.0);
        assert!(received.join().unwrap() >= 500_000);
        assert!(measure_upload("http://127.0.0.1:1/up", 10, Duration::from_secs(1)).is_err());
    }
}
