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
mod diagnosis;
mod dns_test;
mod latency;
pub(crate) mod traceroute;
mod wake_on_lan;

use std::process::Command;

use multitool_core::Registry;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(connection_info::ConnectionInfo));
    registry.register(Box::new(diagnosis::NetworkDiagnosis));
    registry.register(Box::new(dns_test::DnsTest));
    registry.register(Box::new(latency::LatencyTest));
    registry.register(Box::new(traceroute::Traceroute));
    registry.register(Box::new(wake_on_lan::WakeOnLan));
}

/// Lance une commande système sans fenêtre noire sous Windows et renvoie sa sortie texte
/// (sortie standard, sinon rien). Les accents des consoles Windows peuvent être abîmés : on n'en
/// extrait que des chiffres et des adresses.
pub(crate) fn command_text(program: &str, args: &[&str]) -> Option<String> {
    let mut command = Command::new(program);
    command.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let output = command.output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}
