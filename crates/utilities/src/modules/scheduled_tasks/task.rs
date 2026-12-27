//! Ce que l'outil range dans son inventaire : une tâche planifiée, d'où qu'elle vienne.

use std::collections::BTreeSet;

use multitool_core::i18n::tr;
use serde::{Deserialize, Serialize};

use super::change::Handle;

/// D'où vient une tâche. L'ordre sert aussi au tri du tableau.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Source {
    Windows,
    Cron,
    Periodic,
    Systemd,
    SystemdUser,
    LaunchDaemon,
    LaunchAgent,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Windows => tr("Planificateur Windows", "Windows Task Scheduler"),
            Source::Cron => "cron",
            Source::Periodic => tr("cron périodique", "periodic cron"),
            Source::Systemd => tr("minuterie systemd", "systemd timer"),
            Source::SystemdUser => tr("minuterie systemd (utilisateur)", "systemd timer (user)"),
            Source::LaunchDaemon => tr("démon launchd", "launchd daemon"),
            Source::LaunchAgent => tr("agent launchd", "launchd agent"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub source: Source,
    /// Fichier et ligne (cron), nom de l'unité (systemd) ou chemin de la tâche (Windows).
    pub name: String,
    /// Le déclenchement, en clair.
    pub when: String,
    /// Ce qui est lancé, tel qu'on l'affiche.
    pub command: String,
    /// Toutes les commandes lancées (examinées une à une ; `command` n'en montre qu'une).
    pub commands: Vec<String>,
    /// Compte sous lequel la tâche s'exécute (vide si inconnu).
    pub account: String,
    /// `None` : on ne sait pas.
    pub enabled: Option<bool>,
    /// Lancée par `root` ou `SYSTEM`.
    pub privileged: bool,
    /// Remarques sans gravité (programme introuvable, tâche masquée…).
    pub notes: Vec<String>,
    /// De quoi la retrouver pour la désactiver, la réactiver ou la supprimer (`None` : non modifiable).
    pub handle: Option<Handle>,
}

impl Task {
    pub fn new(source: Source, name: impl Into<String>) -> Self {
        Self { source, name: name.into(), when: String::new(), command: String::new(), commands: Vec::new(), account: String::new(), enabled: Some(true), privileged: false, notes: Vec::new(), handle: None }
    }
}

/// Tout ce qu'on a pu lire sur la machine.
#[derive(Debug, Default)]
pub struct Inventory {
    pub tasks: Vec<Task>,
    /// Sources dont on a pu lire quelque chose (même vide).
    pub read: BTreeSet<Source>,
    /// Ce qu'on n'a pas pu lire : (où, pourquoi).
    pub unreadable: Vec<(String, String)>,
}

impl Inventory {
    pub fn denied(&mut self, place: &str) {
        self.unreadable.push((place.to_string(), tr("droits insuffisants", "insufficient rights").to_string()));
    }
}
