//! Une session de traduction : le client du service, la mémoire de traduction facultative et les compteurs.
//! Sert au texte saisi comme aux fichiers traduits par lot.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{ProgressUpdate, UtilityError};

use super::api::Client;
use super::chunks::split_chunks;
use super::memory::Memory;
use super::CHUNK_BYTES;

/// Une phrase de plus d'octets que le service n'en accepte est découpée ; la mémoire est écrite toutes les N phrases nouvelles.
const SAVE_EVERY: usize = 20;

pub struct Session<'a> {
    client: &'a Client,
    memory: Option<Memory>,
    /// Langue d'origine choisie (`auto` ou un code) : fait partie de la clé de la mémoire.
    from: &'a str,
    /// Langue d'origine transmise au service (`Autodetect` ou un code).
    service_from: &'a str,
    to: &'a str,
    /// Phrases reprises de la mémoire.
    pub reused: usize,
    /// Phrases envoyées au service.
    pub sent: usize,
    /// Alerte à montrer si la mémoire n'a pas pu être écrite.
    pub memory_warning: Option<String>,
}

impl<'a> Session<'a> {
    pub fn new(client: &'a Client, memory: Option<Memory>, from: &'a str, service_from: &'a str, to: &'a str) -> Self {
        Session { client, memory, from, service_from, to, reused: 0, sent: 0, memory_warning: None }
    }

    pub fn has_memory(&self) -> bool {
        self.memory.is_some()
    }

    pub fn memory_len(&self) -> usize {
        self.memory.as_ref().map_or(0, Memory::len)
    }

    pub fn memory_path(&self) -> Option<String> {
        self.memory.as_ref().and_then(|m| m.path()).map(|p| p.display().to_string())
    }

    /// Une phrase (ou une ligne) sans espaces autour : mémoire d'abord, service ensuite.
    fn piece(&mut self, core: &str) -> Result<String, UtilityError> {
        if let Some(known) = self.memory.as_ref().and_then(|m| m.get(self.from, self.to, core)) {
            let known = known.to_string();
            self.reused += 1;
            return Ok(known);
        }
        let translated = self.client.translate(core, self.service_from, self.to)?;
        self.sent += 1;
        if let Some(memory) = self.memory.as_mut() {
            memory.put(self.from, self.to, core, &translated);
            if memory.unsaved() >= SAVE_EVERY {
                self.save();
            }
        }
        Ok(translated)
    }

    /// Traduit un segment non vide, sans espaces autour. S'il dépasse la limite du service, il est coupé entre les phrases
    /// et les espaces entre les morceaux sont conservées.
    pub fn segment(&mut self, core: &str) -> Result<String, UtilityError> {
        if core.len() <= CHUNK_BYTES {
            return self.piece(core);
        }
        let mut out = String::new();
        for chunk in split_chunks(core, CHUNK_BYTES) {
            out.push_str(&self.chunk(&chunk)?);
        }
        Ok(out)
    }

    /// Un morceau dont les espaces et sauts de ligne autour sont conservés tels quels.
    fn chunk(&mut self, chunk: &str) -> Result<String, UtilityError> {
        let core = chunk.trim();
        if core.is_empty() {
            return Ok(chunk.to_string());
        }
        let leading = &chunk[..chunk.len() - chunk.trim_start().len()];
        let trailing = &chunk[chunk.trim_end().len()..];
        Ok(format!("{leading}{}{trailing}", self.piece(core)?))
    }

    /// Traduit un texte en conservant sa mise en page. Avec la mémoire, chaque ligne est une unité (reprise exacte d'une
    /// version à l'autre) ; sans mémoire, les phrases voisines sont regroupées en morceaux pour limiter les envois.
    pub fn text(&mut self, text: &str, progress: &dyn Fn(ProgressUpdate)) -> Result<String, UtilityError> {
        let mut out = String::new();
        if self.memory.is_some() {
            let lines: Vec<&str> = text.split_inclusive('\n').collect();
            let total = lines.len();
            for (index, line) in lines.iter().enumerate() {
                progress(ProgressUpdate::new(index as f64 / total as f64, tf!("Traduction : ligne {} sur {total}", "Translation: line {} of {total}", index + 1)));
                out.push_str(&self.chunk_line(line)?);
            }
        } else {
            let chunks = split_chunks(text, CHUNK_BYTES);
            let total = chunks.len();
            for (index, chunk) in chunks.iter().enumerate() {
                progress(ProgressUpdate::new(
                    index as f64 / total as f64,
                    if total > 1 { tf!("Traduction : partie {} sur {total}", "Translation: part {} of {total}", index + 1) } else { tr("Traduction en cours", "Translation in progress").into() },
                ));
                out.push_str(&self.chunk(chunk)?);
            }
        }
        progress(ProgressUpdate::new(1.0, tr("Traduction terminée", "Translation complete")));
        Ok(out)
    }

    /// Une ligne entière : espaces et fin de ligne conservés, contenu traduit par `segment`.
    fn chunk_line(&mut self, line: &str) -> Result<String, UtilityError> {
        let core = line.trim();
        if core.is_empty() {
            return Ok(line.to_string());
        }
        let leading = &line[..line.len() - line.trim_start().len()];
        let trailing = &line[line.trim_end().len()..];
        Ok(format!("{leading}{}{trailing}", self.segment(core)?))
    }

    /// Écrit la mémoire ; en cas d'échec, garde le message pour le rapport.
    pub fn save(&mut self) {
        if let Some(memory) = self.memory.as_mut() {
            if let Err(error) = memory.save() {
                self.memory_warning = Some(error);
            }
        }
    }
}
