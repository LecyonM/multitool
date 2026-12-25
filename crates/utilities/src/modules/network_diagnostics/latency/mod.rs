//! « Test de latence et de débit » : temps de connexion TCP vers plusieurs serveurs (sans droits
//! administrateur, donc sans `ping`) et, si demandé, débits descendant et montant (voir `speed`).

mod speed;

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
use multitool_core::{
    Field, Grid, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo,
};
use serde_json::json;

pub struct LatencyTest;

const HOSTS: [(&str, &str); 4] = [
    ("Cloudflare", "1.1.1.1:443"),
    ("Google DNS", "8.8.8.8:443"),
    ("Google", "www.google.com:443"),
    ("Wikipédia", "www.wikipedia.org:443"),
];
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const PAUSE: Duration = Duration::from_millis(120);

impl Utility for LatencyTest {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "latency_test",
            tr("Test de latence et de débit", "Latency and speed test"),
            tr("Mesure le temps de réponse vers plusieurs serveurs (min, médiane, moyenne, max, instabilité, pertes, profil) et, au choix, les débits descendant et montant et la latence en charge (bufferbloat).", "Measures the response time to several servers (min, median, mean, max, instability, loss, profile) and, optionally, the download and upload speeds and the latency under load (bufferbloat)."),
            "Réseau",
        ).order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("custom", tr("Autre serveur à tester", "Another server to test"))
                .placeholder(tr("Adresse ou nom, avec un port si besoin : 192.168.1.1:80", "Address or name, with a port if needed: 192.168.1.1:80"))
                .optional(),
            Field::number("count", tr("Nombre de mesures par serveur", "Number of measurements per server"))
                .range(3.0, 50.0)
                .default_value(json!(10)),
            Field::checkbox("speed", tr("Mesurer aussi le débit descendant (télécharge environ 25 Mo par flux) et la latence en charge (bufferbloat)", "Also measure the download speed (downloads about 25 MB per stream) and the latency under load (bufferbloat)")),
            Field::checkbox("upload", tr("Mesurer aussi le débit montant (envoie environ 8 Mo par flux)", "Also measure the upload speed (sends about 8 MB per stream)")),
            Field::number("streams", tr("Flux en parallèle pour les débits", "Parallel streams for the speeds"))
                .range(1.0, speed::MAX_STREAMS as f64)
                .default_value(json!(1)),
            Field::checkbox("compare_streams", tr("Comparer avec un seul flux d'abord (donne le gain du multi-flux ; télécharge davantage)", "Compare with a single stream first (gives the multi-stream gain; downloads more)")),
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
            .map(|(label, address)| ((if *label == "Wikipédia" { tr("Wikipédia", "Wikipedia") } else { label }).to_string(), (*address).to_string()))
            .collect();
        let custom = input.string("custom");
        if !custom.trim().is_empty() {
            targets.insert(0, (tr("Votre serveur", "Your server").into(), with_default_port(custom.trim())?));
        }
        let want_speed = input.bool("speed");
        let streams = (input.number("streams").unwrap_or(1.0).round() as usize).clamp(1, speed::MAX_STREAMS);
        let endpoints = speed::Endpoints::from_environment();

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
                    tf!("Mesure de la latence : {finished} sur {total}", "Latency measurement: {finished} of {total}"),
                ));
                thread::sleep(Duration::from_millis(100));
            }
            handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
        });

        let mut grid = Grid::new(&[tr("Serveur", "Server"), tr("Adresse", "Address"), tr("Min", "Min"), tr("Moyenne", "Mean"), tr("Max", "Max"), tr("Instabilité", "Instability"), tr("Gigue", "Jitter"), tr("Pertes", "Loss"), tr("Médiane", "Median"), tr("Profil", "Profile")]);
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
        let mut rows = vec![(tr("Mesures par serveur", "Measurements per server").to_string(), count.to_string())];
        if reachable.is_empty() {
            rows.push((tr("Verdict", "Verdict").into(), tr("aucun serveur n'a répondu : pas d'accès à internet ?", "no server answered: no internet access?").into()));
        } else {
            let best = reachable.iter().map(|s| s.mean).fold(f64::MAX, f64::min);
            rows.push((tr("Meilleure latence moyenne", "Best mean latency").into(), ms(best)));
            rows.push((tr("Verdict", "Verdict").into(), verdict(best, &reachable).into()));
            if let Some(calls) = reachable.iter().min_by(|a, b| a.mean.total_cmp(&b.mean)).map(|s| video_call_verdict(s)) {
                rows.push((tr("Visioconférence (Teams, Zoom, Meet)", "Video call (Teams, Zoom, Meet)").into(), calls));
            }
        }

        if want_speed {
            rows.extend(speed::download_rows(&endpoints, streams, input.bool("compare_streams"), &stats, &targets, progress));
        }
        if input.bool("upload") {
            rows.extend(speed::upload_rows(&endpoints, streams, progress));
        }
        Ok(Output::table(rows)
            .with_grid(grid)
            .with_text(tr("La latence est mesurée par des connexions TCP (port 443 par défaut) : elle est proche d'un ping mais n'en est pas un. « Instabilité » = écart entre les mesures ; plus il est faible, plus la connexion est régulière. « Gigue » = écart moyen entre deux mesures qui se suivent : c'est elle qui hache le son et l'image d'un appel. « Profil » dessine les mesures successives (▁ = rapide, █ = lent). « Bufferbloat » : de combien la latence grimpe quand la ligne est saturée ; une forte hausse gêne les jeux et les appels vidéo.", "Latency is measured with TCP connections (port 443 by default): it is close to a ping but is not one. “Instability” = spread between the measurements; the lower it is, the steadier the connection. “Jitter” = average gap between two consecutive measurements: it is what makes the sound and picture of a call choppy. “Profile” draws the successive measurements (▁ = fast, █ = slow). “Bufferbloat”: how much the latency climbs when the line is saturated; a large rise hurts games and video calls.")))
    }
}

/// La ligne tient-elle une visioconférence ? Seuils usuels des éditeurs : aller-retour sous 100 ms, gigue sous 30 ms, moins de 1 % de pertes
/// (« correct » jusqu'à 200 ms, 50 ms et 5 %). Le critère le plus mauvais décide, et on dit lequel.
pub fn video_call_verdict(best: &Stats) -> String {
    let loss = best.loss_percent() as f64;
    let checks = [
        (tr("latence", "latency"), best.mean, 100.0, 200.0, "ms"),
        (tr("gigue", "jitter"), best.step_jitter, 30.0, 50.0, "ms"),
        (tr("pertes", "loss"), loss, 1.0, 5.0, "%"),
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
        0 => tr("oui : latence, gigue et pertes sont dans les seuils d'une bonne visioconférence", "yes: latency, jitter and loss are within the limits of a good video call").into(),
        1 => tf!("correct, avec des à-coups possibles ({cause} limite)", "acceptable, with possible stutters ({cause} borderline)"),
        _ => tf!("difficile : {cause} trop élevée pour une visioconférence fluide", "difficult: {cause} too high for a smooth video call"),
    }
}

/// Appréciation de la latence : instable si des mesures se perdent (10 % ou plus), sinon excellente, bonne, moyenne ou élevée selon la meilleure moyenne.
fn verdict(best_mean: f64, reachable: &[&Stats]) -> &'static str {
    let lossy = reachable.iter().any(|s| s.loss_percent() >= 10);
    if lossy {
        tr("connexion instable : des mesures se perdent", "unstable connection: some measurements are lost")
    } else if best_mean < 30.0 {
        tr("excellente latence", "excellent latency")
    } else if best_mean < 80.0 {
        tr("bonne latence", "good latency")
    } else if best_mean < 150.0 {
        tr("latence moyenne", "average latency")
    } else {
        tr("latence élevée", "high latency")
    }
}

/// Durée en millisecondes avec la virgule française (une décimale sous 10 ms, arrondie au-delà).
fn ms(value: f64) -> String {
    if value < 10.0 {
        format!("{value:.1} ms").local_decimal()
    } else {
        format!("{} ms", value.round() as u64)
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
            tr("Serveur invalide : saisissez une adresse ou un nom, avec éventuellement un port (192.168.1.1:80).", "Invalid server: enter an address or a name, with an optional port (192.168.1.1:80).").into(),
        ))
    }
}

/// Évalue la hausse de latence sous charge : plus elle est forte, plus le routeur « gonfle » ses files d'attente.
pub fn bufferbloat_grade(idle_ms: f64, loaded_ms: f64) -> &'static str {
    let extra = (loaded_ms - idle_ms).max(0.0);
    if extra < 30.0 {
        tr("aucun (A) : la latence reste stable sous charge", "none (A): latency stays steady under load")
    } else if extra < 60.0 {
        tr("léger (B)", "slight (B)")
    } else if extra < 200.0 {
        tr("notable (C) : visioconférences et jeux peuvent saccader pendant un gros transfert", "noticeable (C): video calls and games may stutter during a big transfer")
    } else {
        tr("fort (D) : la ligne sature ; activer le SQM / la gestion de file de la box aiderait", "strong (D): the line saturates; enabling SQM / the router's queue management would help")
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

#[cfg(test)]
mod tests {
    use super::*;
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
    fn verdicts_follow_the_language() {
        use multitool_core::i18n::{with_lang, Lang};
        let stats = |mean: f64, jitter: f64, received: usize| Stats { mean, step_jitter: jitter, sent: 100, received, ..Stats::default() };
        with_lang(Lang::En, || {
            assert!(video_call_verdict(&stats(25.0, 3.0, 100)).starts_with("yes"));
            assert!(video_call_verdict(&stats(120.0, 3.0, 100)).contains("latency borderline"));
            assert!(video_call_verdict(&stats(25.0, 80.0, 100)).starts_with("difficult: jitter"));
            assert_eq!(verdict(10.0, &[&stats(10.0, 1.0, 100)]), "excellent latency");
        });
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
}
