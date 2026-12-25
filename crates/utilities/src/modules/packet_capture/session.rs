//! Session de capture : un fil de lecture qui alimente la mémoire (`Store`) pendant que l'interface
//! vient chercher les nouveautés. Arrêter ne vide rien : les paquets restent consultables et exportables.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, LiveDetail, LiveExport, LiveFeatures, LivePoll, LiveSession, Output};

use super::filter::Filter;
use super::pcap::{Capture, Next};
use super::store::Store;

/// Une capture en cours (ou terminée) sur une interface. Les champs sont partagés (`Arc`) avec le fil de lecture.
pub struct CaptureSession {
    /// Paquets conservés en mémoire, alimentés par le fil de lecture.
    store: Arc<Store>,
    /// `true` tant que le fil de lecture doit continuer ; repassé à `false` à l'arrêt ou en cas d'erreur.
    running: Arc<AtomicBool>,
    /// Paquets abandonnés par le noyau (tampon plein), relevés environ chaque seconde.
    drops: Arc<AtomicU64>,
    /// Message d'une interruption inattendue de la capture, repris dans la ligne d'état.
    error: Arc<Mutex<Option<String>>>,
    /// Nom lisible de l'interface, pour la ligne d'état.
    interface: String,
    /// Fil de lecture, repris par `stop` pour l'attendre.
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl CaptureSession {
    /// Ouvre l'interface (mode espion, filtre BPF) et lance le fil de lecture. Renvoie l'erreur de libpcap
    /// si l'ouverture échoue (droits, interface absente, filtre BPF invalide) ; aucun fil n'est alors créé.
    pub fn start(interface: &str, promiscuous: bool, bpf: &str) -> Result<Arc<Self>, String> {
        let mut capture = Capture::open(interface, promiscuous, bpf)?;
        let store = Arc::new(Store::new(capture.link_type));
        let session = Arc::new(CaptureSession {
            store: Arc::clone(&store),
            running: Arc::new(AtomicBool::new(true)),
            drops: Arc::new(AtomicU64::new(0)),
            error: Arc::new(Mutex::new(None)),
            interface: super::pcap::list_interfaces()
                .ok()
                .and_then(|list| list.into_iter().find(|i| i.name == interface))
                .map(|i| i.label())
                .unwrap_or_else(|| interface.to_string()),
            worker: Mutex::new(None),
        });
        let (running, drops, error) = (Arc::clone(&session.running), Arc::clone(&session.drops), Arc::clone(&session.error));
        // Fil de lecture : sonde la capture en continu ; `Timeout` = rien reçu, on dort 5 ms pour ne pas tourner à vide.
        let handle = std::thread::spawn(move || {
            let mut last_stats = Instant::now();
            while running.load(Ordering::Relaxed) {
                match capture.next() {
                    Next::Packet(raw) => store.push(raw),
                    Next::Timeout => std::thread::sleep(Duration::from_millis(5)),
                    Next::End => break,
                    Next::Failed(message) => {
                        if let Ok(mut e) = error.lock() {
                            *e = Some(tf!("La capture s'est interrompue : {message}", "The capture stopped: {message}"));
                        }
                        break;
                    }
                }
                if last_stats.elapsed() >= Duration::from_secs(1) {
                    drops.store(capture.kernel_drops(), Ordering::Relaxed);
                    last_stats = Instant::now();
                }
            }
            drops.store(capture.kernel_drops(), Ordering::Relaxed);
            running.store(false, Ordering::Relaxed);
        });
        if let Ok(mut w) = session.worker.lock() {
            *w = Some(handle);
        }
        Ok(session)
    }

    /// Ligne d'état : état de la capture, compteurs, pertes du noyau, paquets écartés par la limite de
    /// mémoire et éventuelle erreur.
    fn status(&self) -> String {
        let (total, bytes, kept) = self.store.counters();
        let state = if self.running.load(Ordering::Relaxed) { tr("Capture en cours", "Capture running") } else { tr("Capture arrêtée", "Capture stopped") };
        let drops = self.drops.load(Ordering::Relaxed);
        let mut text = tf!("{state} sur {} : {total} paquet(s), {}", "{state} on {}: {total} packet(s), {}", self.interface, format_size(bytes));
        if drops > 0 {
            text.push_str(&tf!(", {drops} perdu(s) par le système (trafic trop rapide)", ", {drops} dropped by the system (traffic too fast)"));
        }
        if kept < total as usize {
            text.push_str(&tf!(" · seuls les {kept} derniers sont conservés", " · only the last {kept} are kept"));
        }
        if let Some(e) = self.error.lock().ok().and_then(|e| e.clone()) {
            text.push_str(&format!(" · {e}"));
        }
        text
    }
}

impl LiveSession for CaptureSession {
    /// Filtre d'affichage, exports pcap/CSV et bouton de synthèse.
    fn features(&self) -> LiveFeatures {
        LiveFeatures {
            filter_hint: Some(tr("ex. dns, tcp.port == 443, ip.addr == 192.168.1.0/24, contient \"google\"", "e.g. dns, tcp.port == 443, ip.addr == 192.168.1.0/24, contains \"google\"").into()),
            exports: vec![
                LiveExport::new("pcap", tr("Capture réseau (.pcap)", "Network capture (.pcap)"), "pcap"),
                LiveExport::new("csv", tr("Tableau CSV (.csv)", "CSV table (.csv)"), "csv"),
            ],
            summary: true,
            empty: tr("En attente de paquets…", "Waiting for packets…").into(),
            ..LiveFeatures::default()
        }
    }

    fn columns(&self) -> Vec<String> {
        [tr("N°", "No."), tr("Temps (s)", "Time (s)"), tr("Source", "Source"), tr("Destination", "Destination"), tr("Protocole", "Protocol"), tr("Longueur", "Length"), tr("Info", "Info")].map(String::from).to_vec()
    }

    fn poll(&self, cursor: u64, filter: &str) -> Result<LivePoll, String> {
        let filter = Filter::parse(filter)?;
        let mut poll = self.store.poll(cursor, &filter);
        poll.running = self.running.load(Ordering::Relaxed);
        poll.status = self.status();
        Ok(poll)
    }

    fn detail(&self, id: u64) -> Option<LiveDetail> {
        self.store.detail(id)
    }

    fn summary(&self, filter: &str) -> Output {
        match Filter::parse(filter) {
            Ok(f) => self.store.summary(&f, &self.status()),
            Err(e) => Output::text(e),
        }
    }

    fn export(&self, format: &str, filter: &str, path: &str) -> Result<String, String> {
        self.store.export(format, &Filter::parse(filter)?, path)
    }

    fn clear(&self) {
        self.store.clear();
    }

    fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        let handle = self.worker.lock().ok().and_then(|mut w| w.take());
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

impl Drop for CaptureSession {
    /// Demande l'arrêt du fil de lecture sans l'attendre (un `join` dans `drop` pourrait bloquer l'interface).
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    /// Capture réelle sur la boucle locale ; ignorée proprement si libpcap ou les droits manquent.
    #[test]
    fn live_capture_on_loopback_sees_generated_traffic() {
        let session = match CaptureSession::start("lo", false, "udp port 47123") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("capture réelle ignorée : {e}");
                return;
            }
        };
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..5 {
            sock.send_to(b"bonjour multitool", "127.0.0.1:47123").unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut rows = 0;
        while Instant::now() < deadline && rows < 5 {
            std::thread::sleep(Duration::from_millis(100));
            rows = session.poll(0, "udp").unwrap().rows.len();
        }
        assert!(rows >= 5, "seulement {rows} paquet(s) vus");
        let first = session.poll(0, "").unwrap().rows[0][0].parse().unwrap();
        let detail = session.detail(first).unwrap();
        assert!(detail.hex.contains("bonjou"), "{}", detail.hex);
        assert!(session.poll(0, "port ==").is_err());
        session.stop();
        let after = session.poll(0, "").unwrap();
        assert!(!after.running);
        assert!(after.status.contains("arrêtée"));
        assert_eq!(after.rows.len(), rows);
    }
}
