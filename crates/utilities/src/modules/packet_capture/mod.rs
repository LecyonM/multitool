//! « Capture de paquets » : écoute en direct une interface réseau, comme Wireshark, et **traduit** chaque
//! paquet en clair (couches décodées, phrase d'explication en français, noms vus, conversations).
//!
//! - `pcap.rs` : accès à libpcap / Npcap chargé à l'exécution, écriture de fichiers `.pcap` ;
//! - `dissect.rs`, `apps.rs`, `model.rs` : décodage (Ethernet, IP, ARP, ICMP, TCP, UDP, DNS, DHCP, HTTP, TLS, SSH…) ;
//! - `filter.rs` : filtre d'affichage ; `store.rs` : mémoire, synthèse, export ; `session.rs` : fil de capture ;
//! - `flow.rs` : lecture légère des paquets et remontage d'un flux TCP (« suivre le flux ») ; `anomalies.rs` : détections (balayages, ARP, mots de passe en clair).

mod anomalies;
mod apps;
mod dissect;
mod filter;
pub(crate) mod flow;
mod ifnames;
mod model;
pub(crate) mod pcap;
mod session;
mod store;

use std::sync::Arc;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, LiveSession, Output, Registry, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(PacketCapture));
}

pub struct PacketCapture;

impl Utility for PacketCapture {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "packet_capture",
            tr("Capture de paquets en direct", "Live packet capture"),
            tr("Écoute une interface réseau en direct, comme Wireshark : chaque paquet est décodé et expliqué en français (qui parle à qui, pour faire quoi). Filtre, synthèse, export .pcap.", "Listens to a network interface live, like Wireshark: each packet is decoded and explained in plain English (who talks to whom, and why). Filter, summary, .pcap export."),
            "Réseau",
        ).order(140)
        .live(multitool_core::LiveWords::new(
tr("Démarrer la capture", "Start the capture"),
tr("Fermer la capture", "Close the capture"),
tr("Capture en direct", "Live capture"),
tr("Paquets capturés", "Captured packets"),
tr("Capture arrêtée. Les paquets restent consultables.", "Capture stopped. The packets remain available."),
tr("Capture fermée.", "Capture closed."),
tr("Ce paquet n'est plus en mémoire (trop ancien).", "This packet is no longer in memory (too old)."),
"capture",
))
    }

    fn fields(&self) -> Vec<Field> {
        let interfaces = pcap::list_interfaces().map(|list| pcap::arrange(list, pcap::outgoing_address()));
        let (options, default): (Vec<(String, String)>, Option<String>) = match &interfaces {
            Ok((list, default)) if !list.is_empty() => (list.iter().map(|i| (i.name.clone(), i.label())).collect(), default.clone()),
            _ => (vec![(String::new(), tr("(aucune interface : libpcap / Npcap manquant ou droits insuffisants)", "(no interface: libpcap / Npcap missing or insufficient rights)").into())], None),
        };
        let refs: Vec<(&str, &str)> = options.iter().map(|(v, l)| (v.as_str(), l.as_str())).collect();
        let mut interface = Field::select("interface", tr("Interface à écouter", "Interface to listen on"), &refs);
        if let Some(d) = default {
            interface = interface.default_value(json!(d));
        }
        vec![
            interface,
            Field::checkbox("promisc", tr("Mode espion : voir aussi le trafic destiné aux autres machines (selon le réseau)", "Promiscuous mode: also see the traffic meant for other machines (depending on the network)")).default_value(json!(true)),
            Field::text("bpf", tr("Filtre de capture (syntaxe tcpdump, facultatif, ex. « port 53 » ou « host 192.168.1.1 »)", "Capture filter (tcpdump syntax, optional, e.g. “port 53” or “host 192.168.1.1”)")).optional(),
        ]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Err(UtilityError::Failed(tr("Cet outil fonctionne en direct : utilisez « Démarrer la capture ».", "This tool works live: use “Start the capture”.").into()))
    }

    fn start_live(&self, input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        let interface = input.string("interface");
        if interface.is_empty() {
            return Err(UtilityError::InvalidInput(match pcap::list_interfaces() {
                Err(e) => e,
                Ok(_) => tf!("Aucune interface disponible. {}", "No interface available. {}", pcap::install_hint()),
            }));
        }
        let session = session::CaptureSession::start(&interface, input.bool("promisc"), input.string("bpf").trim())
            .map_err(UtilityError::Failed)?;
        Ok(session)
    }
}
