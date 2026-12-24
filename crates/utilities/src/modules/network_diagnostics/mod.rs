//! Outils de diagnostic réseau : informations de connexion, test DNS, latence et débit, traceroute,
//! Wake-on-LAN. Aucun ne demande de droits administrateur.
//!
//! - `connection_info.rs` : cartes réseau, passerelle, DNS, adresse publique ;
//! - `diagnosis.rs` : diagnostic en un clic (maillon par maillon, avec conclusion) ;
//! - `dns_test.rs` : interroge plusieurs serveurs DNS (requête UDP écrite à la main) ;
//! - `latency.rs` : latence par connexions TCP et débit descendant ;
//! - `traceroute.rs` : enveloppe de `tracert` / `traceroute` / `tracepath` ;
//! - `wake_on_lan.rs` : paquet magique.

pub(crate) mod connection_info;
pub(crate) mod diagnosis;
pub(crate) mod dns_test;
pub(crate) mod latency;
pub(crate) mod traceroute;
mod wake_on_lan;


use multitool_core::Registry;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(connection_info::ConnectionInfo));
    registry.register(Box::new(diagnosis::NetworkDiagnosis));
    registry.register(Box::new(dns_test::DnsTest));
    registry.register(Box::new(latency::LatencyTest));
    registry.register(Box::new(traceroute::Traceroute));
    registry.register(Box::new(wake_on_lan::WakeOnLan));
}
