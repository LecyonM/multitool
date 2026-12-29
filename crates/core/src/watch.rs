//! Surveillance : relancer un outil à intervalle régulier et signaler ce qui change.
//!
//! Ce module ne lance rien lui-même : il garde la liste des surveillances et leurs alertes (fichier JSON), dit lesquelles
//! sont à relancer ([`Store::due`]) et décide, en comparant deux relevés ([`Snapshot`]), s'il y a quelque chose à signaler
//! ([`evaluate`]). L'application s'occupe de la tâche de fond, des notifications et de l'icône.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::i18n::{tr, with_lang, Lang};
use crate::tf;
use crate::{Input, Output};

/// Intervalle le plus court (une minute) et le plus long (une semaine).
pub const MIN_INTERVAL_MINUTES: u32 = 1;
pub const MAX_INTERVAL_MINUTES: u32 = 7 * 24 * 60;
/// Nombre de surveillances et d'alertes gardées.
pub const MAX_WATCHES: usize = 20;
/// Nettoyage planifié : fréquence (au plus une fois par heure, au moins une fois par mois) et âge minimal des fichiers.
pub const MIN_CLEANUP_MINUTES: u32 = 60;
pub const MAX_CLEANUP_MINUTES: u32 = 30 * 24 * 60;
pub const MIN_CLEANUP_AGE_HOURS: u32 = 1;
pub const MAX_CLEANUP_AGE_HOURS: u32 = 720;
pub const MAX_ALERTS: usize = 50;
/// Lignes d'un tableau prises en compte (au-delà, les suivantes sont ignorées).
const MAX_ROWS: usize = 5000;
/// Version du format du fichier ; un fichier d'une version inconnue est mis de côté au lieu d'être écrasé.
const FORMAT_VERSION: u32 = 1;

/// Ce qui déclenche une alerte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "word", rename_all = "snake_case")]
pub enum Rule {
    /// Une ligne apparaît ou disparaît du tableau (la première colonne sert d'identifiant : un appareil, un port…).
    Rows,
    /// Une valeur change : récapitulatif ou ligne du tableau, et lignes qui apparaissent ou disparaissent.
    Values,
    /// L'outil échoue ou se rétablit, rien d'autre.
    Failure,
    /// Un mot ou une phrase apparaît ou disparaît du résultat.
    Keyword(String),
}

/// Ce qu'on retient d'une exécution pour la comparer à la suivante (empreintes : le fichier reste petit).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Vrai si l'outil a réussi.
    pub ok: bool,
    /// Message d'erreur quand l'outil a échoué.
    pub error: String,
    /// Lignes du tableau : identifiant (première colonne) -> empreinte de la ligne entière.
    pub rows: BTreeMap<String, u64>,
    /// Récapitulatif : libellé -> empreinte de la valeur.
    pub summary: BTreeMap<String, u64>,
    /// Le résultat contient-il le mot surveillé ? (`None` : pas de mot surveillé)
    pub keyword: Option<bool>,
}

/// Empreinte FNV-1a 64 bits : simple et **stable** d'une version à l'autre (contrairement à `DefaultHasher`).
fn fingerprint(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn clip(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(max).collect::<String>())
    }
}

impl Snapshot {
    /// Relevé d'une exécution. `keyword` : mot dont on suit la présence (règle [`Rule::Keyword`]).
    pub fn take(result: &Result<Output, String>, keyword: Option<&str>) -> Self {
        let output = match result {
            Ok(output) => output,
            Err(error) => {
                return Snapshot {
                    ok: false,
                    error: clip(error, 300),
                    ..Snapshot::default()
                }
            }
        };
        let mut snapshot = Snapshot {
            ok: true,
            ..Snapshot::default()
        };
        for entry in &output.table {
            snapshot
                .summary
                .insert(entry.label.clone(), fingerprint(&entry.value));
        }
        if let Some(grid) = &output.grid {
            let rows = &grid.rows[..grid.rows.len().min(MAX_ROWS)];
            // La première colonne identifie la ligne si elle est unique (adresse, nom) ; sinon (« TCP » sur chaque ligne),
            // c'est la ligne entière qui l'identifie, pour que l'alerte nomme vraiment ce qui est apparu.
            let firsts: std::collections::HashSet<&str> = rows
                .iter()
                .map(|row| row.first().map_or("", String::as_str))
                .collect();
            let by_first = firsts.len() == rows.len();
            for row in rows {
                let name = if by_first {
                    clip(row.first().map_or("", String::as_str), 60)
                } else {
                    clip(&row.join(" · "), 90)
                };
                // Deux lignes tout à fait identiques restent distinctes (« a », « a #2 »…).
                let mut key = name.clone();
                let mut n = 1;
                while snapshot.rows.contains_key(&key) {
                    n += 1;
                    key = format!("{name} #{n}");
                }
                snapshot.rows.insert(key, fingerprint(&row.join("\u{1f}")));
            }
        }
        if let Some(word) = keyword.map(str::trim).filter(|w| !w.is_empty()) {
            let mut all = output.text.to_lowercase();
            for entry in &output.table {
                all.push('\n');
                all.push_str(&format!("{} {}", entry.label, entry.value).to_lowercase());
            }
            if let Some(grid) = &output.grid {
                for row in &grid.rows {
                    all.push('\n');
                    all.push_str(&row.join(" ").to_lowercase());
                }
            }
            snapshot.keyword = Some(all.contains(&word.to_lowercase()));
        }
        snapshot
    }
}

/// « a, b, c et 4 autres » : au plus trois noms.
fn names(list: &[&String]) -> String {
    let shown: Vec<&str> = list.iter().take(3).map(|s| s.as_str()).collect();
    match list.len().saturating_sub(3) {
        0 => shown.join(", "),
        1 => tf!("{} et 1 autre", "{} and 1 other", shown.join(", ")),
        more => tf!(
            "{} et {more} autres",
            "{} and {more} others",
            shown.join(", ")
        ),
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n > 1 { many } else { one })
}

/// Ce qui est apparu, disparu ou changé entre deux relevés, en une phrase ; `None` si rien.
fn row_changes(before: &Snapshot, after: &Snapshot, with_values: bool) -> Option<String> {
    let added: Vec<&String> = after
        .rows
        .keys()
        .filter(|k| !before.rows.contains_key(*k))
        .collect();
    let removed: Vec<&String> = before
        .rows
        .keys()
        .filter(|k| !after.rows.contains_key(*k))
        .collect();
    let mut parts = Vec::new();
    if !added.is_empty() {
        parts.push(tf!(
            "{} : {}",
            "{}: {}",
            plural(
                added.len(),
                tr("ligne apparue", "row appeared"),
                tr("lignes apparues", "rows appeared")
            ),
            names(&added)
        ));
    }
    if !removed.is_empty() {
        parts.push(tf!(
            "{} : {}",
            "{}: {}",
            plural(
                removed.len(),
                tr("ligne disparue", "row disappeared"),
                tr("lignes disparues", "rows disappeared")
            ),
            names(&removed)
        ));
    }
    if with_values {
        let changed_rows: Vec<&String> = after
            .rows
            .iter()
            .filter(|(k, v)| before.rows.get(*k).is_some_and(|old| old != *v))
            .map(|(k, _)| k)
            .collect();
        if !changed_rows.is_empty() {
            parts.push(tf!(
                "{} : {}",
                "{}: {}",
                plural(
                    changed_rows.len(),
                    tr("ligne modifiée", "row changed"),
                    tr("lignes modifiées", "rows changed")
                ),
                names(&changed_rows)
            ));
        }
        let mut labels: Vec<&String> = after
            .summary
            .iter()
            .filter(|(k, v)| before.summary.get(*k).is_none_or(|old| old != *v))
            .map(|(k, _)| k)
            .collect();
        labels.extend(
            before
                .summary
                .keys()
                .filter(|k| !after.summary.contains_key(*k)),
        );
        if !labels.is_empty() {
            parts.push(tf!(
                "{} : {}",
                "{}: {}",
                plural(
                    labels.len(),
                    tr("valeur modifiée", "value changed"),
                    tr("valeurs modifiées", "values changed")
                ),
                names(&labels)
            ));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// Faut-il alerter entre deux relevés ? Renvoie le texte de l'alerte.
///
/// Dans tous les cas, un outil qui se met à échouer (ou qui se rétablit) est signalé. Un échec qui continue ne l'est pas
/// une seconde fois.
pub fn evaluate(rule: &Rule, before: &Snapshot, after: &Snapshot) -> Option<String> {
    if before.ok != after.ok {
        return Some(if after.ok {
            tr("L'outil fonctionne de nouveau.", "The tool works again.").to_string()
        } else {
            tf!(
                "L'outil ne s'exécute plus : {}",
                "The tool no longer runs: {}",
                if after.error.is_empty() {
                    tr("erreur inconnue", "unknown error")
                } else {
                    &after.error
                }
            )
        });
    }
    if !after.ok {
        return None;
    }
    match rule {
        Rule::Failure => None,
        Rule::Rows => row_changes(before, after, false),
        Rule::Values => row_changes(before, after, true),
        Rule::Keyword(word) => match (before.keyword, after.keyword) {
            (Some(was), Some(is)) if was != is => Some(if is {
                tf!(
                    "« {} » est apparu dans le résultat.",
                    "“{}” appeared in the result.",
                    clip(word, 60)
                )
            } else {
                tf!(
                    "« {} » a disparu du résultat.",
                    "“{}” disappeared from the result.",
                    clip(word, 60)
                )
            }),
            _ => None,
        },
    }
}

/// Une surveillance : un outil, ses réglages, un intervalle et ce qu'il faut signaler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Watch {
    pub id: String,
    /// Identifiant de l'outil.
    pub tool: String,
    /// Nom de l'outil, pour l'affichage.
    pub title: String,
    /// Réglages résumés pour l'affichage (« Réseau : 192.168.1.0/24 »).
    #[serde(default)]
    pub label: String,
    pub input: Input,
    /// Langue dans laquelle la surveillance a été créée (`fr`, `en`) : l'outil est relancé dans cette langue pour que les
    /// libellés qu'on compare d'une exécution à l'autre ne changent jamais, et ses alertes sont rédigées dans cette langue.
    #[serde(default = "default_lang")]
    pub lang: String,
    pub every_minutes: u32,
    pub rule: Rule,
    pub enabled: bool,
    /// Dernière exécution, en secondes Unix.
    #[serde(default)]
    pub last_run: Option<i64>,
    /// `ok` ou `failed` après une exécution, vide avant la première.
    #[serde(default)]
    pub last_status: String,
    /// Erreur de la dernière exécution, ou récapitulatif de ce qu'elle a trouvé.
    #[serde(default)]
    pub last_message: String,
    #[serde(default)]
    pub snapshot: Option<Snapshot>,
}

/// Langue des surveillances enregistrées avant l'arrivée de l'anglais.
fn default_lang() -> String {
    Lang::Fr.code().into()
}

impl Watch {
    /// Langue de cette surveillance.
    pub fn language(&self) -> Lang {
        Lang::from_code(&self.lang).unwrap_or_default()
    }
}

/// Une alerte déclenchée.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub at: i64,
    pub watch: String,
    pub title: String,
    pub message: String,
}

/// Nettoyage planifié des fichiers temporaires (Multitool doit tourner : fenêtre ouverte ou zone de notification).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cleanup {
    pub enabled: bool,
    pub every_minutes: u32,
    /// Seuls les fichiers non modifiés depuis ce nombre d'heures sont supprimés.
    pub older_than_hours: u32,
    /// Prochain nettoyage (secondes depuis 1970).
    pub next_run: i64,
    #[serde(default)]
    pub last_run: Option<i64>,
    #[serde(default)]
    pub last_ok: bool,
    #[serde(default)]
    pub last_message: String,
}

/// Contenu du fichier des surveillances.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Store {
    pub version: u32,
    /// Garder Multitool actif dans la zone de notification quand on ferme la fenêtre.
    #[serde(default)]
    pub background: bool,
    #[serde(default)]
    pub watches: Vec<Watch>,
    #[serde(default)]
    pub alerts: Vec<Alert>,
    #[serde(default)]
    pub cleanup: Option<Cleanup>,
}

impl Default for Store {
    fn default() -> Self {
        Store {
            version: FORMAT_VERSION,
            background: false,
            watches: Vec::new(),
            alerts: Vec::new(),
            cleanup: None,
        }
    }
}

impl Store {
    /// Lit le fichier. Absent : liste vide. Abîmé ou d'une version inconnue : mis de côté en `.corrupt`, liste vide.
    pub fn load(path: &Path) -> Store {
        let Ok(text) = fs::read_to_string(path) else {
            return Store::default();
        };
        match serde_json::from_str::<Store>(&text) {
            Ok(store) if store.version == FORMAT_VERSION => store,
            _ => {
                let _ = fs::rename(path, path.with_extension("corrupt"));
                Store::default()
            }
        }
    }

    /// Écrit le fichier d'un coup (fichier temporaire puis renommage) : une coupure ne laisse jamais un fichier à moitié écrit.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        fs::write(
            &tmp,
            serde_json::to_vec_pretty(self).map_err(io::Error::other)?,
        )?;
        fs::rename(&tmp, path)
    }

    /// Ajoute une surveillance (active, pas encore exécutée) et renvoie son identifiant.
    pub fn add(&mut self, mut watch: Watch) -> Result<String, String> {
        if self.watches.len() >= MAX_WATCHES {
            return Err(tf!(
                "{MAX_WATCHES} surveillances au plus : supprimez-en une avant d'en ajouter.",
                "At most {MAX_WATCHES} watches: delete one before adding another."
            ));
        }
        if !(MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(&watch.every_minutes) {
            return Err(tf!(
                "L'intervalle doit être de {MIN_INTERVAL_MINUTES} minute à {} jours.",
                "The interval must be from {MIN_INTERVAL_MINUTES} minute to {} days.",
                MAX_INTERVAL_MINUTES / 1440
            ));
        }
        if let Rule::Keyword(word) = &watch.rule {
            if word.trim().is_empty() {
                return Err(tr(
                    "Indiquez le mot ou la phrase à surveiller.",
                    "Enter the word or phrase to watch.",
                )
                .into());
            }
        }
        let mut n = self.watches.len() as u64 + 1;
        while self.watches.iter().any(|w| w.id == format!("w{n}")) {
            n += 1;
        }
        watch.id = format!("w{n}");
        watch.lang = crate::i18n::lang().code().into();
        watch.enabled = true;
        watch.last_run = None;
        watch.last_status.clear();
        watch.last_message.clear();
        watch.snapshot = None;
        let id = watch.id.clone();
        self.watches.push(watch);
        Ok(id)
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.watches.len();
        self.watches.retain(|w| w.id != id);
        self.alerts.retain(|a| a.watch != id);
        self.watches.len() != before
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        let Some(watch) = self.watches.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        watch.enabled = enabled;
        if enabled {
            watch.last_run = None; // repart tout de suite (le relevé de référence est refait)
            watch.snapshot = None;
        }
        true
    }

    /// Surveillances actives dont l'heure est venue (jamais exécutées, ou intervalle écoulé).
    pub fn due(&self, now: i64, minute_seconds: i64) -> Vec<String> {
        self.watches
            .iter()
            .filter(|w| {
                w.enabled
                    && w.last_run.is_none_or(|last| {
                        now - last >= i64::from(w.every_minutes) * minute_seconds
                    })
            })
            .map(|w| w.id.clone())
            .collect()
    }

    pub fn active(&self) -> usize {
        self.watches.iter().filter(|w| w.enabled).count()
    }

    /// Quelque chose tourne en tâche de fond : une surveillance active ou le nettoyage planifié.
    pub fn busy(&self) -> bool {
        self.active() > 0 || self.cleanup.as_ref().is_some_and(|c| c.enabled)
    }

    /// Règle le nettoyage planifié. Activé, le premier nettoyage a lieu après un intervalle complet (jamais tout de suite :
    /// l'utilisateur peut lancer « Nettoyer maintenant »).
    pub fn set_cleanup(
        &mut self,
        enabled: bool,
        every_minutes: u32,
        older_than_hours: u32,
        now: i64,
        minute_seconds: i64,
    ) -> Result<(), String> {
        if enabled {
            if !(MIN_CLEANUP_MINUTES..=MAX_CLEANUP_MINUTES).contains(&every_minutes) {
                return Err(tr("Le nettoyage se fait au plus une fois par heure et au moins une fois par mois.", "Cleanup runs at most once an hour and at least once a month.").into());
            }
            if !(MIN_CLEANUP_AGE_HOURS..=MAX_CLEANUP_AGE_HOURS).contains(&older_than_hours) {
                return Err(tf!("Les fichiers supprimés doivent avoir au moins {MIN_CLEANUP_AGE_HOURS} heure et au plus {MAX_CLEANUP_AGE_HOURS} heures d'ancienneté.", "Deleted files must be at least {MIN_CLEANUP_AGE_HOURS} hour and at most {MAX_CLEANUP_AGE_HOURS} hours old."));
            }
        }
        if !enabled && self.cleanup.is_none() {
            return Ok(());
        }
        let previous = self.cleanup.take();
        let unchanged = previous.as_ref().is_some_and(|c| {
            c.enabled
                && enabled
                && c.every_minutes == every_minutes
                && c.older_than_hours == older_than_hours
        });
        let mut cleanup = previous.unwrap_or(Cleanup {
            enabled: false,
            every_minutes,
            older_than_hours,
            next_run: 0,
            last_run: None,
            last_ok: false,
            last_message: String::new(),
        });
        if enabled {
            if !unchanged {
                cleanup.next_run = now + i64::from(every_minutes) * minute_seconds;
            }
            cleanup.every_minutes = every_minutes;
            cleanup.older_than_hours = older_than_hours;
        }
        cleanup.enabled = enabled;
        self.cleanup = Some(cleanup);
        Ok(())
    }

    /// Un nettoyage lancé à la main : garde son résultat, même si le nettoyage planifié n'a jamais été réglé.
    pub fn record_manual_cleanup(
        &mut self,
        now: i64,
        minute_seconds: i64,
        older_than_hours: u32,
        ok: bool,
        message: String,
    ) {
        self.cleanup.get_or_insert(Cleanup {
            enabled: false,
            every_minutes: 1440,
            older_than_hours,
            next_run: 0,
            last_run: None,
            last_ok: false,
            last_message: String::new(),
        });
        self.record_cleanup(now, minute_seconds, ok, message);
    }

    /// Le nettoyage planifié est-il à faire ?
    pub fn cleanup_due(&self, now: i64) -> bool {
        self.cleanup
            .as_ref()
            .is_some_and(|c| c.enabled && now >= c.next_run)
    }

    /// Enregistre un nettoyage (planifié ou lancé à la main) et programme le suivant.
    pub fn record_cleanup(&mut self, now: i64, minute_seconds: i64, ok: bool, message: String) {
        if let Some(cleanup) = self.cleanup.as_mut() {
            cleanup.last_run = Some(now);
            cleanup.last_ok = ok;
            cleanup.last_message = message;
            cleanup.next_run = now + i64::from(cleanup.every_minutes) * minute_seconds;
        }
    }

    /// Ajoute une alerte qui ne vient pas d'une surveillance (nettoyage planifié).
    pub fn add_alert(&mut self, title: &str, message: &str, now: i64) -> Alert {
        let alert = Alert {
            at: now,
            watch: String::new(),
            title: title.into(),
            message: message.into(),
        };
        self.alerts.insert(0, alert.clone());
        self.alerts.truncate(MAX_ALERTS);
        alert
    }

    /// Enregistre le résultat d'une exécution ; renvoie l'alerte si quelque chose est à signaler. La première
    /// exécution sert de référence : elle n'alerte jamais.
    pub fn record(&mut self, id: &str, now: i64, result: &Result<Output, String>) -> Option<Alert> {
        let watch = self.watches.iter_mut().find(|w| w.id == id)?;
        let keyword = match &watch.rule {
            Rule::Keyword(word) => Some(word.clone()),
            _ => None,
        };
        let after = Snapshot::take(result, keyword.as_deref());
        let lang = watch.language();
        // L'alerte est rédigée dans la langue de la surveillance, comme les libellés qu'elle compare.
        let message = with_lang(lang, || {
            watch
                .snapshot
                .as_ref()
                .and_then(|before| evaluate(&watch.rule, before, &after))
        });
        watch.last_run = Some(now);
        watch.last_status = if after.ok { "ok" } else { "failed" }.into();
        watch.last_message = match result {
            Ok(output) => {
                let text = output
                    .text
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or_default();
                let summary = with_lang(lang, || tf!("{} ligne(s)", "{} row(s)", after.rows.len()));
                clip(if text.is_empty() { &summary } else { text }, 160)
            }
            Err(error) => clip(error, 160),
        };
        watch.snapshot = Some(after);
        let alert = message.map(|message| Alert {
            at: now,
            watch: watch.id.clone(),
            title: watch.title.clone(),
            message,
        });
        if let Some(alert) = &alert {
            self.alerts.insert(0, alert.clone());
            self.alerts.truncate(MAX_ALERTS);
        }
        alert
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Entry, Grid};

    fn output(rows: &[(&str, &str)], summary: &[(&str, &str)], text: &str) -> Output {
        let mut grid = Grid::new(&["Adresse", "Nom"]);
        for (a, b) in rows {
            grid.push(vec![(*a).to_string(), (*b).to_string()]);
        }
        let mut out = Output {
            text: text.into(),
            grid: (!rows.is_empty()).then_some(grid),
            ..Output::default()
        };
        out.table = summary
            .iter()
            .map(|(l, v)| Entry {
                label: (*l).into(),
                value: (*v).into(),
            })
            .collect();
        out
    }

    fn snap(rows: &[(&str, &str)], summary: &[(&str, &str)]) -> Snapshot {
        Snapshot::take(&Ok(output(rows, summary, "")), None)
    }

    fn watch(rule: Rule, minutes: u32) -> Watch {
        Watch {
            id: String::new(),
            tool: "network_scanner".into(),
            title: "Scanner de réseau".into(),
            label: "Réseau : 192.168.1.0/24".into(),
            input: Input::new().with("network", "192.168.1.0/24"),
            lang: "fr".into(),
            every_minutes: minutes,
            rule,
            enabled: false,
            last_run: Some(5),
            last_status: "x".into(),
            last_message: "x".into(),
            snapshot: Some(Snapshot::default()),
        }
    }

    #[test]
    fn alerts_are_written_in_the_language_of_the_watch() {
        let before = snap(&[("10.0.0.1", "box")], &[]);
        let after = snap(&[("10.0.0.1", "box"), ("10.0.0.3", "tv")], &[]);
        // Hors surveillance, l'alerte suit la langue du moment.
        let in_english = with_lang(Lang::En, || evaluate(&Rule::Rows, &before, &after));
        assert_eq!(in_english.unwrap(), "1 row appeared: 10.0.0.3");

        // Une surveillance créée en anglais le reste, même si l'interface repasse en français.
        let mut store = Store::default();
        let mut w = watch(Rule::Rows, 5);
        w.snapshot = None;
        let id = with_lang(Lang::En, || store.add(w)).unwrap();
        assert_eq!(store.watches[0].lang, "en");
        let first = Ok(output(&[("10.0.0.1", "box")], &[], ""));
        assert!(
            store.record(&id, 10, &first).is_none(),
            "la première exécution sert de référence"
        );
        let second = Ok(output(&[("10.0.0.1", "box"), ("10.0.0.3", "tv")], &[], ""));
        let alert = store.record(&id, 20, &second).unwrap();
        assert_eq!(alert.message, "1 row appeared: 10.0.0.3");
        // Une surveillance enregistrée avant l'anglais n'a pas de langue : elle reste en français.
        let old: Watch = serde_json::from_str(
            r#"{"id":"w9","tool":"t","title":"T","input":{"values":{}},"every_minutes":5,"rule":{"kind":"rows"},"enabled":true}"#,
        )
        .unwrap();
        assert_eq!(old.language(), Lang::Fr);
    }

    #[test]
    fn a_new_device_or_a_vanished_one_is_reported_with_its_name() {
        let before = snap(&[("10.0.0.1", "box"), ("10.0.0.2", "pc")], &[]);
        let after = snap(&[("10.0.0.1", "box"), ("10.0.0.3", "tv")], &[]);
        let message = evaluate(&Rule::Rows, &before, &after).unwrap();
        assert!(message.contains("1 ligne apparue : 10.0.0.3"), "{message}");
        assert!(message.contains("1 ligne disparue : 10.0.0.2"), "{message}");
        assert_eq!(
            evaluate(&Rule::Rows, &before, &before),
            None,
            "rien n'a bougé"
        );
    }

    #[test]
    fn the_rows_rule_ignores_values_that_change_in_place() {
        let before = snap(&[("10.0.0.1", "box ancienne")], &[("Latence", "10 ms")]);
        let after = snap(&[("10.0.0.1", "box nouvelle")], &[("Latence", "12 ms")]);
        assert_eq!(evaluate(&Rule::Rows, &before, &after), None);
        let message = evaluate(&Rule::Values, &before, &after).unwrap();
        assert!(message.contains("1 ligne modifiée : 10.0.0.1"), "{message}");
        assert!(message.contains("1 valeur modifiée : Latence"), "{message}");
    }

    #[test]
    fn long_lists_are_shortened() {
        let before = snap(&[], &[]);
        let rows: Vec<(String, String)> = (1..=9)
            .map(|i| (format!("10.0.0.{i}"), "x".to_string()))
            .collect();
        let borrowed: Vec<(&str, &str)> =
            rows.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let message = evaluate(&Rule::Rows, &before, &snap(&borrowed, &[])).unwrap();
        assert!(
            message.contains("9 lignes apparues : 10.0.0.1, 10.0.0.2, 10.0.0.3 et 6 autres"),
            "{message}"
        );
    }

    #[test]
    fn when_the_first_column_repeats_the_whole_row_names_the_line() {
        // Une colonne « Protocole » identique partout n'identifie rien : la ligne entière sert de nom.
        let before = snap(&[("TCP", "0.0.0.0:22"), ("TCP", "0.0.0.0:80")], &[]);
        let after = snap(
            &[
                ("TCP", "0.0.0.0:22"),
                ("TCP", "0.0.0.0:80"),
                ("TCP", "0.0.0.0:8080"),
            ],
            &[],
        );
        let message = evaluate(&Rule::Rows, &before, &after).unwrap();
        assert!(
            message.contains("1 ligne apparue : TCP · 0.0.0.0:8080"),
            "{message}"
        );
        // Une ligne modifiée sur place est vue comme « disparue » et « apparue » (aucune clé stable).
        let moved = snap(&[("TCP", "0.0.0.0:22"), ("TCP", "0.0.0.0:81")], &[]);
        let message = evaluate(&Rule::Rows, &before, &moved).unwrap();
        assert!(
            message.contains("TCP · 0.0.0.0:81") && message.contains("TCP · 0.0.0.0:80"),
            "{message}"
        );
    }

    #[test]
    fn identical_lines_stay_distinct() {
        let s = snap(&[("a", "1"), ("a", "1"), ("a", "1")], &[]);
        assert_eq!(s.rows.len(), 3);
        let fewer = snap(&[("a", "1"), ("a", "1")], &[]);
        assert!(evaluate(&Rule::Rows, &s, &fewer)
            .unwrap()
            .contains("a · 1 #3"));
    }

    #[test]
    fn failures_and_recoveries_are_reported_once_whatever_the_rule() {
        let good = snap(&[("a", "1")], &[]);
        let bad = Snapshot::take(&Err("délai dépassé".into()), None);
        for rule in [
            Rule::Rows,
            Rule::Values,
            Rule::Failure,
            Rule::Keyword("x".into()),
        ] {
            let down = evaluate(&rule, &good, &bad).unwrap();
            assert!(down.contains("ne s'exécute plus : délai dépassé"), "{down}");
            assert_eq!(
                evaluate(&rule, &bad, &bad),
                None,
                "un échec qui dure n'est pas répété"
            );
            assert!(evaluate(&rule, &bad, &good)
                .unwrap()
                .contains("fonctionne de nouveau"));
        }
        assert_eq!(
            evaluate(&Rule::Failure, &good, &snap(&[("b", "2")], &[])),
            None,
            "la règle d'échec ignore le contenu"
        );
    }

    #[test]
    fn a_keyword_is_followed_in_the_text_the_summary_and_the_table() {
        let with = |text: &str, rows: &[(&str, &str)], summary: &[(&str, &str)]| {
            Snapshot::take(&Ok(output(rows, summary, text)), Some("Expire"))
        };
        let before = with("Certificat valide", &[], &[]);
        assert_eq!(before.keyword, Some(false));
        let after = with("Le certificat expire bientôt", &[], &[]);
        assert!(evaluate(&Rule::Keyword("Expire".into()), &before, &after)
            .unwrap()
            .contains("« Expire » est apparu"));
        assert!(evaluate(&Rule::Keyword("Expire".into()), &after, &before)
            .unwrap()
            .contains("a disparu"));
        assert_eq!(
            with("", &[("x", "EXPIRE dans 3 jours")], &[]).keyword,
            Some(true),
            "dans le tableau, sans tenir compte des majuscules"
        );
        assert_eq!(
            with("", &[], &[("Statut", "va expirer")]).keyword,
            Some(true),
            "dans le récapitulatif"
        );
        assert_eq!(
            Snapshot::take(&Ok(output(&[], &[], "expire")), None).keyword,
            None,
            "sans mot surveillé"
        );
    }

    #[test]
    fn fingerprints_are_stable_across_versions() {
        // Valeurs de référence : si elles changeaient, toutes les surveillances signaleraient un changement après une mise à jour.
        assert_eq!(fingerprint(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fingerprint("a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fingerprint("foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn the_first_run_is_the_reference_and_never_alerts() {
        let mut store = Store::default();
        let id = store.add(watch(Rule::Rows, 5)).unwrap();
        assert_eq!(
            store.watches[0].last_run, None,
            "ajoutée : pas encore exécutée"
        );
        assert!(
            store.watches[0].enabled
                && store.watches[0].snapshot.is_none()
                && store.watches[0].last_status.is_empty()
        );
        assert_eq!(store.due(1000, 60), vec![id.clone()]);
        assert!(store
            .record(&id, 1000, &Ok(output(&[("a", "1")], &[], "")))
            .is_none());
        assert_eq!(store.watches[0].last_status, "ok");
        let alert = store
            .record(&id, 1300, &Ok(output(&[("a", "1"), ("b", "2")], &[], "")))
            .unwrap();
        assert_eq!(
            (alert.watch.as_str(), alert.title.as_str()),
            (id.as_str(), "Scanner de réseau")
        );
        assert!(alert.message.contains("1 ligne apparue : b"));
        assert_eq!(store.alerts.len(), 1);
        assert!(store
            .record(&id, 1600, &Ok(output(&[("a", "1"), ("b", "2")], &[], "")))
            .is_none());
    }

    #[test]
    fn watches_are_due_when_their_interval_has_passed() {
        let mut store = Store::default();
        let id = store.add(watch(Rule::Rows, 5)).unwrap();
        store.record(&id, 1000, &Ok(output(&[], &[], "")));
        assert!(store.due(1000 + 299, 60).is_empty());
        assert_eq!(store.due(1000 + 300, 60), vec![id.clone()]);
        assert_eq!(
            store.due(1000 + 5, 1),
            vec![id.clone()],
            "minute raccourcie pour les essais"
        );
        store.set_enabled(&id, false);
        assert!(
            store.due(9999, 60).is_empty(),
            "une surveillance en pause ne tourne pas"
        );
        assert_eq!(store.active(), 0);
        store.set_enabled(&id, true);
        assert_eq!(
            store.due(9999, 60),
            vec![id],
            "reprise : nouvelle référence tout de suite"
        );
        assert!(store.watches[0].snapshot.is_none());
    }

    #[test]
    fn adding_checks_the_interval_the_keyword_and_the_limit() {
        let mut store = Store::default();
        assert!(store
            .add(watch(Rule::Rows, 0))
            .unwrap_err()
            .contains("intervalle"));
        assert!(store
            .add(watch(Rule::Rows, MAX_INTERVAL_MINUTES + 1))
            .is_err());
        assert!(store
            .add(watch(Rule::Keyword("  ".into()), 5))
            .unwrap_err()
            .contains("mot"));
        for _ in 0..MAX_WATCHES {
            store.add(watch(Rule::Rows, 5)).unwrap();
        }
        assert!(store
            .add(watch(Rule::Rows, 5))
            .unwrap_err()
            .contains("surveillances au plus"));
        let ids: std::collections::HashSet<_> =
            store.watches.iter().map(|w| w.id.clone()).collect();
        assert_eq!(ids.len(), MAX_WATCHES, "identifiants distincts");
    }

    #[test]
    fn identifiers_are_not_reused_after_a_removal_in_the_middle() {
        let mut store = Store::default();
        let a = store.add(watch(Rule::Rows, 5)).unwrap();
        let b = store.add(watch(Rule::Rows, 5)).unwrap();
        assert!(store.remove(&a));
        let c = store.add(watch(Rule::Rows, 5)).unwrap();
        assert_ne!(c, b);
        assert!(!store.remove("inconnue"));
    }

    #[test]
    fn removing_a_watch_removes_its_alerts_and_alerts_are_capped() {
        let mut store = Store::default();
        let id = store.add(watch(Rule::Rows, 1)).unwrap();
        store.record(&id, 0, &Ok(output(&[], &[], "")));
        for i in 1..=(MAX_ALERTS as i64 + 10) {
            let rows = [(format!("r{i}"), "x".to_string())];
            let borrowed = [(rows[0].0.as_str(), rows[0].1.as_str())];
            store.record(&id, i * 60, &Ok(output(&borrowed, &[], "")));
        }
        assert_eq!(store.alerts.len(), MAX_ALERTS);
        assert!(
            store.alerts[0].at > store.alerts[1].at,
            "la plus récente d'abord"
        );
        store.remove(&id);
        assert!(store.alerts.is_empty() && store.watches.is_empty());
    }

    #[test]
    fn the_file_round_trips_and_bad_files_are_set_aside() {
        let dir = std::env::temp_dir().join(format!("multitool-watch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("surveillances.json");
        assert_eq!(Store::load(&path), Store::default(), "absent : vide");
        let mut store = Store {
            background: true,
            ..Store::default()
        };
        let id = store
            .add(watch(Rule::Keyword("expire".into()), 15))
            .unwrap();
        store.record(
            &id,
            42,
            &Ok(output(&[("a", "1")], &[("Jours", "20")], "ok")),
        );
        store.save(&path).unwrap();
        assert!(
            !path.with_extension("tmp").exists(),
            "fichier temporaire renommé"
        );
        assert_eq!(Store::load(&path), store);
        fs::write(&path, "{ pas du json").unwrap();
        assert_eq!(Store::load(&path), Store::default());
        assert!(
            path.with_extension("corrupt").exists(),
            "le fichier abîmé est gardé à côté"
        );
        fs::write(&path, r#"{"version": 99}"#).unwrap();
        assert_eq!(
            Store::load(&path),
            Store::default(),
            "version inconnue : mise de côté, pas écrasée"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rules_are_written_in_a_readable_json_form() {
        assert_eq!(
            serde_json::to_string(&Rule::Rows).unwrap(),
            r#"{"kind":"rows"}"#
        );
        assert_eq!(
            serde_json::to_string(&Rule::Keyword("x".into())).unwrap(),
            r#"{"kind":"keyword","word":"x"}"#
        );
        assert_eq!(
            serde_json::from_str::<Rule>(r#"{"kind":"values"}"#).unwrap(),
            Rule::Values
        );
        assert!(serde_json::from_str::<Rule>(r#"{"kind":"inconnue"}"#).is_err());
    }

    #[test]
    fn the_cleanup_is_checked_scheduled_and_rescheduled() {
        let mut store = Store::default();
        assert!(!store.busy() && !store.cleanup_due(0));
        assert!(
            store.set_cleanup(true, 30, 24, 1000, 60).is_err(),
            "pas plus d'une fois par heure"
        );
        assert!(
            store.set_cleanup(true, 60 * 24, 0, 1000, 60).is_err(),
            "au moins une heure d'ancienneté"
        );
        assert!(store.set_cleanup(true, 60 * 24, 721, 1000, 60).is_err());
        assert!(
            store.set_cleanup(true, 31 * 24 * 60, 24, 1000, 60).is_err(),
            "au moins une fois par mois"
        );
        assert!(store.cleanup.is_none(), "un refus ne change rien");
        store.set_cleanup(true, 1440, 72, 1000, 60).unwrap();
        assert!(store.busy());
        assert!(!store.cleanup_due(1000), "jamais tout de suite");
        assert!(!store.cleanup_due(1000 + 1440 * 60 - 1));
        assert!(store.cleanup_due(1000 + 1440 * 60));
        // Réenregistrer les mêmes réglages ne repousse pas l'échéance ; les changer la repousse.
        store.set_cleanup(true, 1440, 72, 50_000, 60).unwrap();
        assert!(store.cleanup_due(1000 + 1440 * 60));
        store.set_cleanup(true, 1440, 168, 50_000, 60).unwrap();
        assert!(!store.cleanup_due(1000 + 1440 * 60));
        // Après un nettoyage : message gardé et échéance suivante.
        store.record_cleanup(200_000, 60, true, "3 fichiers supprimés".into());
        let c = store.cleanup.clone().unwrap();
        assert_eq!(
            (c.last_run, c.last_ok, c.last_message.as_str(), c.next_run),
            (
                Some(200_000),
                true,
                "3 fichiers supprimés",
                200_000 + 1440 * 60
            )
        );
        // Désactivé : plus rien ne tourne, les réglages et le dernier résultat restent.
        store.set_cleanup(false, 0, 0, 300_000, 60).unwrap();
        assert!(!store.busy() && !store.cleanup_due(i64::MAX));
        assert_eq!(store.cleanup.as_ref().unwrap().older_than_hours, 168);
        // Le fichier d'un ancien format (sans nettoyage) se relit.
        let old: Store = serde_json::from_str(r#"{"version":1,"background":true}"#).unwrap();
        assert!(old.cleanup.is_none() && old.background);
    }

    #[test]
    fn a_free_alert_is_kept_at_the_top_and_bounded() {
        let mut store = Store::default();
        for n in 0..(MAX_ALERTS + 5) {
            store.add_alert("Nettoyage planifié", &format!("n°{n}"), n as i64);
        }
        assert_eq!(store.alerts.len(), MAX_ALERTS);
        assert_eq!(store.alerts[0].message, format!("n°{}", MAX_ALERTS + 4));
        assert!(store.alerts[0].watch.is_empty());
    }

    #[test]
    fn the_last_message_summarises_the_run() {
        let mut store = Store::default();
        let id = store.add(watch(Rule::Rows, 1)).unwrap();
        store.record(&id, 1, &Ok(output(&[("a", "1"), ("b", "2")], &[], "")));
        assert_eq!(store.watches[0].last_message, "2 ligne(s)");
        store.record(
            &id,
            2,
            &Ok(output(&[], &[], "\n  Aucun appareil trouvé\nsuite")),
        );
        assert_eq!(store.watches[0].last_message, "Aucun appareil trouvé");
        store.record(&id, 3, &Err("réseau coupé".into()));
        assert_eq!(
            (
                store.watches[0].last_status.as_str(),
                store.watches[0].last_message.as_str()
            ),
            ("failed", "réseau coupé")
        );
    }
}
