//! « Éditeur du fichier hosts » : affiche le fichier `hosts` du système (la table qui associe un nom à une adresse
//! avant toute question DNS), et permet d'ajouter, désactiver, réactiver ou supprimer des lignes sans toucher au reste
//! (commentaires, mise en forme, fins de ligne). Utile pour bloquer un site, tester un serveur ou repérer un détournement.
//!
//! Sûretés : une copie « avant la première modification » (jamais écrasée) et une copie « avant la dernière » sont
//! gardées à côté du fichier ; une modification est refusée si le fichier a changé depuis l'affichage ; les noms et
//! adresses saisis sont validés ; les redirections de sites très connus vers une autre adresse sont signalées.

use std::fs;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, ProgressUpdate, Registry, ResultAction, Selection, Utility, UtilityError, UtilityInfo};

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(HostsEditor { path: default_path() }));
}

/// Emplacement du fichier : `MULTITOOL_HOSTS_FILE` s'il est défini (essais), sinon celui du système.
fn default_path() -> PathBuf {
    if let Some(path) = std::env::var_os("MULTITOOL_HOSTS_FILE").filter(|p| !p.is_empty()) {
        return PathBuf::from(path);
    }
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        root.join(r"System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

pub struct HostsEditor {
    path: PathBuf,
}

/// Début d'une ligne désactivée par Multitool : ainsi les exemples en commentaire du fichier d'origine ne sont pas pris pour des entrées.
const OFF: &str = "#MULTITOOL-OFF# ";

impl Utility for HostsEditor {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "hosts_editor",
            tr("Éditeur du fichier hosts", "Hosts file editor"),
            tr("Affiche le fichier hosts du système et permet d'ajouter, désactiver, réactiver ou supprimer des lignes (bloquer un site, tester un serveur) avec copie de sécurité.", "Shows the system hosts file and lets you add, disable, re-enable or delete lines (block a site, test a server) with a safety copy."),
            "Réseau",
        )
        .order(125)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("ip", tr("Adresse IP à associer (pour « Ajouter »)", "IP address to map (for “Add”)")).placeholder(tr("ex. 127.0.0.1 ou 0.0.0.0 pour bloquer", "e.g. 127.0.0.1 or 0.0.0.0 to block")).optional(),
            Field::text("names", tr("Noms de machine (séparés par des espaces)", "Host names (separated by spaces)")).placeholder(tr("ex. publicite.exemple.com", "e.g. ads.example.com")).optional(),
            Field::text("comment", tr("Commentaire", "Comment")).optional(),
        ]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        let doc = Doc::load(&self.path)?;
        Ok(list_output(&self.path, &doc, None))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        progress(ProgressUpdate::indeterminate(tr("Modification du fichier hosts…", "Modifying the hosts file…")));
        let mut doc = Doc::load(&self.path)?;
        let report = match action {
            "refresh" => return Ok(list_output(&self.path, &doc, None)),
            "add" => {
                let line = add_entry(&mut doc, &input.string("ip"), &input.string("names"), &input.string("comment"))?;
                tf!("Ligne ajoutée : {line}", "Line added: {line}")
            }
            "enable" | "disable" | "delete" => {
                if keys.is_empty() {
                    return Err(UtilityError::InvalidInput(tr("Cochez au moins une ligne.", "Tick at least one line.").into()));
                }
                if context != doc.fingerprint() {
                    return Err(UtilityError::Failed(tr("Le fichier hosts a changé depuis l'affichage : actualisez la liste avant de modifier.", "The hosts file has changed since it was displayed: refresh the list before changing it.").into()));
                }
                let indexes = parse_keys(keys, &doc)?;
                change_lines(&mut doc, action, &indexes)
            }
            other => return Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        };
        doc.save(&self.path)?;
        let reloaded = Doc::load(&self.path)?;
        Ok(list_output(&self.path, &reloaded, Some(report)))
    }
}

/// Fichier hosts découpé en lignes, avec ce qu'il faut pour le réécrire à l'identique (BOM, fins de ligne, saut final).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doc {
    bom: bool,
    crlf: bool,
    final_newline: bool,
    lines: Vec<String>,
}

/// Entrée reconnue sur une ligne.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ip: String,
    pub names: Vec<String>,
    pub comment: String,
    pub enabled: bool,
}

impl Doc {
    /// Lit le fichier hosts en conservant son format (marque UTF-8, fins de ligne Windows ou Unix, saut de ligne final) pour le réécrire à l'identique.
    pub fn parse(text: &str) -> Self {
        let bom = text.starts_with('\u{feff}');
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let crlf = text.contains("\r\n");
        let final_newline = text.ends_with('\n');
        let lines = text.lines().map(str::to_string).collect();
        Self { bom, crlf, final_newline, lines }
    }

    /// Reconstitue le texte du fichier avec le format d'origine.
    pub fn render(&self) -> String {
        let eol = if self.crlf { "\r\n" } else { "\n" };
        let mut out = String::new();
        if self.bom {
            out.push('\u{feff}');
        }
        out.push_str(&self.lines.join(eol));
        if self.final_newline && !self.lines.is_empty() {
            out.push_str(eol);
        }
        out
    }

    /// Un fichier absent est traité comme vide (il sera créé à la première modification) ; un fichier illisible ou non UTF-8, refusé.
    fn load(path: &Path) -> Result<Self, UtilityError> {
        match fs::read(path) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes).map_err(|_| {
                    UtilityError::Failed(tr("Le fichier hosts n'est pas en UTF-8 : pour ne pas l'abîmer, Multitool refuse de le lire ou de le modifier.", "The hosts file is not UTF-8: to avoid damaging it, Multitool refuses to read or change it.").into())
                })?;
                Ok(Self::parse(&text))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::parse("")),
            Err(e) => Err(UtilityError::Failed(io_message(tr("lire", "read"), path, &e))),
        }
    }

    /// Empreinte du contenu : sert à refuser une modification si le fichier a changé depuis l'affichage.
    fn fingerprint(&self) -> String {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.render().hash(&mut hasher);
        format!("{:016x}", hasher.finish())
    }

    /// Copies de sécurité puis écriture (fichier temporaire renommé, sinon écriture directe quand le renommage est impossible).
    fn save(&self, path: &Path) -> Result<(), UtilityError> {
        let name = path.file_name().map_or_else(|| "hosts".into(), |n| n.to_string_lossy().into_owned());
        if path.exists() {
            let original = path.with_file_name(format!("{name}.multitool-original"));
            if !original.exists() {
                fs::copy(path, &original).map_err(|e| UtilityError::Failed(io_message(tr("sauvegarder", "back up"), &original, &e)))?;
            }
            let previous = path.with_file_name(format!("{name}.multitool-precedent"));
            fs::copy(path, &previous).map_err(|e| UtilityError::Failed(io_message(tr("sauvegarder", "back up"), &previous, &e)))?;
        }
        let content = self.render();
        let temp = path.with_file_name(format!("{name}.multitool-tmp"));
        let renamed = fs::write(&temp, &content).and_then(|()| fs::rename(&temp, path));
        if renamed.is_err() {
            let _ = fs::remove_file(&temp);
            fs::write(path, content).map_err(|e| UtilityError::Failed(io_message(tr("écrire", "write"), path, &e)))?;
        }
        Ok(())
    }

    /// Lignes qui sont des entrées (adresse et noms), actives ou désactivées, avec leur numéro de ligne.
    fn entries(&self) -> Vec<(usize, Entry)> {
        self.lines.iter().enumerate().filter_map(|(i, l)| parse_line(l).map(|e| (i, e))).collect()
    }
}

/// Message d'erreur de lecture ou d'écriture ; explique qu'il faut les droits administrateur quand l'accès est refusé.
fn io_message(verb: &str, path: &Path, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        tf!(
            "Droits insuffisants pour {verb} {} : modifier le fichier hosts demande les droits administrateur (Windows : lancez Multitool en tant qu'administrateur ; Linux et macOS : avec sudo).", "Insufficient rights to {verb} {}: changing the hosts file requires administrator rights (Windows: run Multitool as administrator; Linux and macOS: with sudo).",
            path.display()
        )
    } else {
        tf!("Impossible de {verb} {} : {error}", "Cannot {verb} {}: {error}", path.display())
    }
}

/// Reconnaît « adresse nom [nom…] [# commentaire] », actif ou désactivé par Multitool ; tout le reste est laissé tel quel.
pub fn parse_line(line: &str) -> Option<Entry> {
    let trimmed = line.trim_start();
    let (enabled, body) = match trimmed.strip_prefix(OFF) {
        Some(rest) => (false, rest),
        None if trimmed.starts_with('#') => return None,
        None => (true, trimmed),
    };
    let (data, comment) = body.split_once('#').map_or((body, ""), |(d, c)| (d, c.trim()));
    let mut tokens = data.split_whitespace();
    let ip = tokens.next()?;
    ip.parse::<IpAddr>().ok()?;
    let names: Vec<String> = tokens.map(str::to_string).collect();
    if names.is_empty() {
        return None;
    }
    Some(Entry { ip: ip.to_string(), names, comment: comment.to_string(), enabled })
}

/// Nom de machine valable : 253 caractères au plus, étiquettes de 1 à 63 caractères (lettres, chiffres, `-`, `_`), sans point final.
pub fn valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63 && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !label.starts_with('-') && !label.ends_with('-')
        })
}

/// Valide la saisie et ajoute la ligne ; renvoie son texte.
fn add_entry(doc: &mut Doc, ip: &str, names: &str, comment: &str) -> Result<String, UtilityError> {
    let ip = ip.trim();
    if ip.is_empty() || names.trim().is_empty() {
        return Err(UtilityError::InvalidInput(tr("Renseignez l'adresse IP et au moins un nom de machine dans les champs ci-dessus.", "Fill in the IP address and at least one host name in the fields above.").into()));
    }
    let parsed: IpAddr = ip.parse().map_err(|_| UtilityError::InvalidInput(tf!("« {ip} » n'est pas une adresse IP valide.", "“{ip}” is not a valid IP address.")))?;
    let names: Vec<String> = names.split([' ', ',', ';', '\t']).filter(|n| !n.is_empty()).map(str::to_lowercase).collect();
    if let Some(bad) = names.iter().find(|n| !valid_hostname(n)) {
        return Err(UtilityError::InvalidInput(tf!("« {bad} » n'est pas un nom de machine valable (lettres, chiffres, tirets, points ; pas d'espace ni de barre).", "“{bad}” is not a valid host name (letters, digits, hyphens, dots; no spaces or slashes).")));
    }
    let comment = comment.trim();
    if comment.contains(['\n', '\r']) {
        return Err(UtilityError::InvalidInput(tr("Le commentaire doit tenir sur une ligne.", "The comment must fit on one line.").into()));
    }
    for (line, entry) in doc.entries() {
        if entry.ip.parse::<IpAddr>().ok() == Some(parsed) && names.iter().all(|n| entry.names.iter().any(|e| e.eq_ignore_ascii_case(n))) {
            let state = if entry.enabled { tr("déjà présente", "already present") } else { tr("présente mais désactivée : cochez-la puis « Activer »", "present but disabled: tick it then click “Enable”") };
            return Err(UtilityError::InvalidInput(tf!("Cette association est {state} (ligne {}).", "This mapping is {state} (line {}).", line + 1)));
        }
    }
    let mut text = format!("{parsed}\t{}", names.join(" "));
    if !comment.is_empty() {
        text.push_str(&format!("\t# {comment}"));
    }
    doc.lines.push(text.clone());
    doc.final_newline = true;
    Ok(text)
}

/// Convertit les lignes cochées en numéros triés et sans doublon ; erreur si la liste est périmée.
fn parse_keys(keys: &[String], doc: &Doc) -> Result<Vec<usize>, UtilityError> {
    let mut indexes: Vec<usize> = Vec::new();
    for key in keys {
        let index: usize = key.parse().map_err(|_| UtilityError::InvalidInput(tr("Ligne inconnue : actualisez la liste.", "Unknown line: refresh the list.").into()))?;
        if parse_line(doc.lines.get(index).ok_or_else(|| UtilityError::InvalidInput(tr("Une ligne n'existe plus : actualisez la liste.", "A line no longer exists: refresh the list.").into()))?).is_none() {
            return Err(UtilityError::InvalidInput(tr("Une ligne n'est plus une entrée : actualisez la liste.", "A line is no longer an entry: refresh the list.").into()));
        }
        indexes.push(index);
    }
    indexes.sort_unstable();
    indexes.dedup();
    Ok(indexes)
}

/// Désactive, réactive ou supprime les lignes données (indices triés). Renvoie le compte rendu.
fn change_lines(doc: &mut Doc, action: &str, indexes: &[usize]) -> String {
    let mut changed = 0;
    for &index in indexes.iter().rev() {
        let entry = parse_line(&doc.lines[index]).expect("ligne vérifiée");
        match action {
            "delete" => {
                doc.lines.remove(index);
                changed += 1;
            }
            "disable" if entry.enabled => {
                doc.lines[index] = format!("{OFF}{}", doc.lines[index].trim_start());
                changed += 1;
            }
            "enable" if !entry.enabled => {
                let line = doc.lines[index].trim_start();
                doc.lines[index] = line.strip_prefix(OFF).unwrap_or(line).to_string();
                changed += 1;
            }
            _ => {}
        }
    }
    let skipped = indexes.len() - changed;
    let verb = match action {
        "delete" => tr("supprimée(s)", "deleted"),
        "disable" => tr("désactivée(s)", "disabled"),
        _ => tr("activée(s)", "enabled"),
    };
    let mut report = tf!("{changed} ligne(s) {verb}.", "{changed} line(s) {verb}.");
    if skipped > 0 {
        report.push_str(&tf!(" {skipped} déjà dans cet état.", " {skipped} already in that state."));
    }
    report
}

/// Sites très connus dont un détournement vers une adresse non locale doit alerter (logiciels malveillants : faux sites, antivirus bloqués).
const WATCHED: [&str; 24] = [
    "google.com", "youtube.com", "facebook.com", "microsoft.com", "windowsupdate.com", "windows.com", "live.com", "office.com", "apple.com", "icloud.com", "amazon.com", "paypal.com",
    "github.com", "mozilla.org", "cloudflare.com", "wikipedia.org", "kaspersky.com", "avast.com", "malwarebytes.com", "bitdefender.com", "eset.com", "norton.com", "mcafee.com", "windows.net",
];

/// Adresses de même famille (v4 avec v4, v6 avec v6) : un même nom en IPv4 et en IPv6 (« localhost ») est normal, pas un conflit.
fn same_family(a: &str, b: &str) -> bool {
    a.contains(':') == b.contains(':')
}

/// Vrai pour une adresse locale (127.0.0.1, ::1) ou nulle (0.0.0.0), utilisée pour bloquer un site.
fn is_local_or_blocking(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| a.is_loopback() || a.is_unspecified())
}

/// Nom (ou sous-domaine) d'un site très connu (Google, Microsoft, antivirus…) que cette entrée redirige, s'il y en a un.
fn watched_name(entry: &Entry) -> Option<&str> {
    entry.names.iter().map(String::as_str).find(|n| {
        let n = n.to_ascii_lowercase();
        WATCHED.iter().any(|w| n == *w || n.ends_with(&format!(".{w}")))
    })
}

/// Avertissement sur une entrée active : état affiché, remarque courte (tableau) et explication complète (texte sous le tableau).
struct Warning {
    state: &'static str,
    short: String,
    long: String,
}

/// Site connu détourné, ou nom déjà défini plus haut avec une autre adresse (la première ligne l'emporte).
fn warning_for(entries: &[(usize, Entry)], position: usize) -> Option<Warning> {
    let (line, entry) = &entries[position];
    if !entry.enabled {
        return None;
    }
    if !is_local_or_blocking(&entry.ip) {
        if let Some(name) = watched_name(entry) {
            return Some(Warning {
                state: tr("À vérifier", "To check"),
                short: tr("Site connu redirigé", "Well-known site redirected").into(),
                long: tf!("Ligne {} : « {name} » est un site très connu redirigé vers {} ; vérifiez que c'est voulu (les logiciels malveillants utilisent cette astuce).", "Line {}: “{name}” is a very well-known site redirected to {}; check that this is intended (malware uses this trick).", line + 1, entry.ip),
            });
        }
    }
    for name in &entry.names {
        let earlier = entries[..position].iter().find(|(_, e)| e.enabled && e.ip != entry.ip && same_family(&e.ip, &entry.ip) && e.names.iter().any(|n| n.eq_ignore_ascii_case(name)));
        if let Some((first, _)) = earlier {
            return Some(Warning {
                state: tr("Ignorée", "Ignored"),
                short: tf!("Déjà défini ligne {}", "Already defined on line {}", first + 1),
                long: tf!("Ligne {} : « {name} » est déjà défini ligne {} avec une autre adresse ; la première ligne l'emporte, celle-ci est ignorée.", "Line {}: “{name}” is already defined on line {} with another address; the first line wins, this one is ignored.", line + 1, first + 1),
            });
        }
    }
    None
}

/// Présente les entrées du fichier dans un tableau à cocher, avec l'état et les remarques.
fn list_output(path: &Path, doc: &Doc, report: Option<String>) -> Output {
    let entries = doc.entries();
    let active = entries.iter().filter(|(_, e)| e.enabled).count();
    let mut selection = Selection::new(&tf!("Entrées de {}", "Entries of {}", path.display()), &[tr("Ligne", "Line"), tr("Adresse", "Address"), tr("Noms", "Names"), tr("Commentaire", "Comment"), tr("État", "State"), tr("Remarque", "Note")]);
    selection.empty_message = tr("Aucune entrée : le fichier ne contient que des commentaires.", "No entries: the file only contains comments.").into();
    let mut details: Vec<String> = Vec::new();
    for (position, (line, entry)) in entries.iter().enumerate() {
        let warning = warning_for(&entries, position);
        let (state, short) = match (&warning, entry.enabled) {
            (_, false) => (tr("Désactivée", "Disabled"), String::new()),
            (None, true) => (tr("Active", "Active"), String::new()),
            (Some(w), true) => (w.state, w.short.clone()),
        };
        if let Some(w) = warning {
            details.push(w.long);
        }
        selection.push(
            line.to_string(),
            vec![(line + 1).to_string(), entry.ip.clone(), entry.names.join(" "), entry.comment.clone(), state.into(), short],
            false,
        );
    }
    selection.context = doc.fingerprint();
    selection.actions = vec![
        ResultAction::new("add", tr("Ajouter l'entrée saisie ci-dessus", "Add the entry entered above")),
        ResultAction::new("disable", tr("Désactiver les lignes cochées", "Disable the ticked lines")).selecting(1, None),
        ResultAction::new("enable", tr("Activer les lignes cochées", "Enable the ticked lines")).selecting(1, None),
        ResultAction::new("delete", tr("Supprimer les lignes cochées", "Delete the ticked lines"))
            .danger()
            .selecting(1, None)
            .confirm(tr("Supprimer {n} ligne(s) du fichier hosts ? Une copie du fichier d'avant est gardée à côté (extension .multitool-precedent).", "Delete {n} line(s) from the hosts file? A copy of the previous file is kept next to it (extension .multitool-precedent).")),
        ResultAction::new("refresh", tr("Actualiser", "Refresh")),
    ];
    let mut text = report.unwrap_or_default();
    if !text.is_empty() {
        text.push('\n');
    }
    for detail in &details {
        text.push_str(detail);
        text.push('\n');
    }
    text.push_str(tr("Rien n'est écrit tant que vous ne cliquez pas sur un bouton. Seules les lignes touchées changent : commentaires et mise en forme restent tels quels. Deux copies sont gardées à côté du fichier : « .multitool-original » (avant la toute première modification, jamais écrasée) et « .multitool-precedent » (avant la dernière).", "Nothing is written until you click a button. Only the lines touched change: comments and formatting stay as they are. Two copies are kept next to the file: “.multitool-original” (before the very first change, never overwritten) and “.multitool-precedent” (before the last one)."));
    text.push_str(tr("\nUne ligne désactivée par Multitool est mise en commentaire avec la marque « #MULTITOOL-OFF# » ; les autres commentaires du fichier ne sont pas listés. Si un changement ne semble pas pris en compte, videz le cache DNS (Windows : ipconfig /flushdns) ou redémarrez le navigateur.", "\nA line disabled by Multitool is turned into a comment with the mark “#MULTITOOL-OFF#”; the other comments in the file are not listed. If a change does not seem to be taken into account, flush the DNS cache (Windows: ipconfig /flushdns) or restart the browser."));
    if !multitool_core::is_elevated() {
        text.push_str(tr("\nMultitool n'a pas les droits administrateur : la lecture marche, mais les modifications seront probablement refusées (relancez-le en administrateur, ou avec sudo).", "\nMultitool does not have administrator rights: reading works, but changes will probably be refused (run it again as administrator, or with sudo)."));
    }
    Output::table(vec![
        (tr("Fichier", "File").to_string(), path.display().to_string()),
        (tr("Entrées actives", "Active entries").to_string(), active.to_string()),
        (tr("Entrées désactivées", "Disabled entries").to_string(), (entries.len() - active).to_string()),
        (tr("À vérifier", "To check").to_string(), details.len().to_string()),
    ])
    .with_selection(selection)
    .with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# Fichier d'exemple\n#\t102.54.94.97  rhino.acme.com  # exemple en commentaire\n127.0.0.1 localhost\n::1 localhost ip6-localhost\n192.168.1.10\tnas.maison nas # mon serveur\n\n0.0.0.0 pub.exemple.com\n";

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-hosts-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("hosts")
    }

    fn editor_with(name: &str, content: &str) -> (HostsEditor, PathBuf) {
        let path = scratch(name);
        fs::write(&path, content).unwrap();
        (HostsEditor { path: path.clone() }, path)
    }

    fn act(editor: &HostsEditor, action: &str, keys: &[&str], context: &str, input: &Input) -> Result<Output, UtilityError> {
        let keys: Vec<String> = keys.iter().map(|k| (*k).into()).collect();
        editor.result_action(action, &keys, context, input, &|_| {})
    }

    fn context_of(output: &Output) -> String {
        output.selection.as_ref().unwrap().context.clone()
    }

    #[test]
    fn lines_are_recognised_and_example_comments_are_not_entries() {
        let doc = Doc::parse(SAMPLE);
        let entries = doc.entries();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[2].1, Entry { ip: "192.168.1.10".into(), names: vec!["nas.maison".into(), "nas".into()], comment: "mon serveur".into(), enabled: true });
        assert!(parse_line("# 127.0.0.1 localhost").is_none(), "un commentaire ordinaire n'est pas une entrée");
        assert!(parse_line("127.0.0.1").is_none(), "il faut au moins un nom");
        assert!(parse_line("pas-une-ip nom").is_none());
        let off = parse_line("#MULTITOOL-OFF# 10.0.0.1 a b # note").unwrap();
        assert!(!off.enabled && off.names == ["a", "b"] && off.comment == "note");
    }

    #[test]
    fn rendering_round_trips_bom_crlf_and_missing_final_newline() {
        for text in [SAMPLE.to_string(), SAMPLE.replace('\n', "\r\n"), format!("\u{feff}{SAMPLE}"), SAMPLE.trim_end().to_string(), String::new()] {
            assert_eq!(Doc::parse(&text).render(), text);
        }
    }

    #[test]
    fn hostnames_are_validated() {
        for ok in ["a", "nas.maison", "mon_hote-1.exemple.com", "xn--bcher-kva.example"] {
            assert!(valid_hostname(ok), "{ok}");
        }
        for bad in ["", "a b", "a..b", "-a.com", "a-.com", "a/b", ".a", "a.", "é.com", &"a".repeat(64), &format!("{}.com", "a.".repeat(130))] {
            assert!(!valid_hostname(bad), "{bad}");
        }
    }

    #[test]
    fn listing_shows_counts_states_and_warnings() {
        let content = format!("{SAMPLE}8.8.4.4 www.google.com\n10.0.0.9 localhost\n127.0.0.1 accounts.google.com\n#MULTITOOL-OFF# 1.2.3.4 vieux.exemple\n");
        let (editor, _) = editor_with("list", &content);
        let output = editor.run(&Input::new()).unwrap();
        let value = |label: &str| output.table.iter().find(|e| e.label == label).unwrap().value.clone();
        assert_eq!(value("Entrées actives"), "7");
        assert_eq!(value("Entrées désactivées"), "1");
        assert_eq!(value("À vérifier"), "2");
        let selection = output.selection.unwrap();
        let row = |names: &str| selection.rows.iter().find(|r| r.cells[2] == names).unwrap();
        assert_eq!(row("www.google.com").cells[4], "À vérifier");
        assert_eq!(row("www.google.com").cells[5], "Site connu redirigé");
        assert!(output.text.contains("« www.google.com » est un site très connu redirigé vers 8.8.4.4"));
        assert_eq!(row("localhost").cells[4], "Active", "la première ligne localhost est valable");
        let second_localhost = selection.rows.iter().filter(|r| r.cells[2] == "localhost").nth(1).unwrap();
        assert_eq!(second_localhost.cells[4], "Ignorée");
        assert_eq!(row("accounts.google.com").cells[4], "Active", "bloquer un site connu vers 127.0.0.1 est courant et légitime");
        assert_eq!(row("vieux.exemple").cells[4], "Désactivée");
        assert_eq!(selection.rows[0].cells[0], "3", "numéro de ligne affiché à partir de 1");
        assert!(selection.rows.iter().all(|r| !r.checked));
    }

    #[test]
    fn disable_enable_and_delete_touch_only_the_chosen_lines_and_keep_backups() {
        let (editor, path) = editor_with("change", SAMPLE);
        let listed = editor.run(&Input::new()).unwrap();
        let nas = listed.selection.as_ref().unwrap().rows.iter().find(|r| r.cells[2].starts_with("nas")).unwrap().key.clone();
        let off = act(&editor, "disable", &[&nas], &context_of(&listed), &Input::new()).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("#MULTITOOL-OFF# 192.168.1.10\tnas.maison nas # mon serveur\n"));
        assert!(text.contains("# Fichier d'exemple\n#\t102.54.94.97"), "les commentaires sont intacts");
        assert!(off.text.contains("1 ligne(s) désactivée(s)"));
        assert_eq!(fs::read_to_string(path.with_file_name("hosts.multitool-original")).unwrap(), SAMPLE);
        let on = act(&editor, "enable", &[&nas], &context_of(&off), &Input::new()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), SAMPLE, "désactiver puis activer rend le fichier identique");
        assert_eq!(fs::read_to_string(path.with_file_name("hosts.multitool-original")).unwrap(), SAMPLE, "l'original n'est jamais écrasé");
        let previous = fs::read_to_string(path.with_file_name("hosts.multitool-precedent")).unwrap();
        assert!(previous.contains("#MULTITOOL-OFF#"), "la copie « précédente » est l'état d'avant le dernier changement");
        let gone = act(&editor, "delete", &[&nas], &context_of(&on), &Input::new()).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("nas.maison"));
        assert_eq!(gone.table[1].value, "3");
        // Réactiver une ligne déjà active : rien ne change, et on le dit.
        let again = act(&editor, "enable", &["2"], &context_of(&gone), &Input::new()).unwrap();
        assert!(again.text.contains("0 ligne(s) activée(s). 1 déjà dans cet état."));
    }

    #[test]
    fn a_file_changed_since_the_listing_is_not_modified() {
        let (editor, path) = editor_with("stale", SAMPLE);
        let listed = editor.run(&Input::new()).unwrap();
        fs::write(&path, format!("{SAMPLE}1.1.1.1 autre.exemple\n")).unwrap();
        let error = act(&editor, "delete", &["2"], &context_of(&listed), &Input::new()).unwrap_err();
        assert!(error.to_string().contains("a changé depuis l'affichage"));
        assert!(fs::read_to_string(&path).unwrap().contains("autre.exemple"));
        assert!(act(&editor, "delete", &[], &context_of(&listed), &Input::new()).is_err());
    }

    #[test]
    fn invalid_or_stale_keys_are_refused() {
        let (editor, _) = editor_with("keys", SAMPLE);
        let context = context_of(&editor.run(&Input::new()).unwrap());
        for key in ["x", "99", "0", "1"] {
            assert!(act(&editor, "delete", &[key], &context, &Input::new()).is_err(), "{key}");
        }
        assert!(act(&editor, "inconnue", &["2"], &context, &Input::new()).is_err());
    }

    #[test]
    fn adding_validates_and_appends() {
        let (editor, path) = editor_with("add", "127.0.0.1 localhost");
        let input = Input::new().with("ip", "0.0.0.0").with("names", "Pub.Exemple.com, tracker.exemple.com").with("comment", "bloqué");
        let output = act(&editor, "add", &[], "", &input).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "127.0.0.1 localhost\n0.0.0.0\tpub.exemple.com tracker.exemple.com\t# bloqué\n");
        assert!(output.text.starts_with("Ligne ajoutée"));
        assert_eq!(output.selection.unwrap().rows.len(), 2);
        for (ip, names) in [("", "a.com"), ("0.0.0.0", ""), ("pas-une-ip", "a.com"), ("0.0.0.0", "mauvais/nom"), ("0.0.0.0", "pub.exemple.com")] {
            let error = act(&editor, "add", &[], "", &Input::new().with("ip", ip).with("names", names)).unwrap_err();
            assert!(matches!(error, UtilityError::InvalidInput(_)), "{ip} {names}");
        }
        assert!(act(&editor, "add", &[], "", &Input::new().with("ip", "1.1.1.1").with("names", "ok.com").with("comment", "a\nb")).is_err());
        // Un doublon désactivé est signalé comme tel plutôt que dupliqué.
        let doc = Doc::parse("#MULTITOOL-OFF# 1.1.1.1 ok.com\n");
        let mut doc = doc;
        let error = add_entry(&mut doc, "1.1.1.1", "ok.com", "").unwrap_err();
        assert!(error.to_string().contains("désactivée"));
    }

    #[test]
    fn crlf_and_bom_survive_edits_and_a_missing_file_is_created() {
        let (editor, path) = editor_with("crlf", &format!("\u{feff}{}", SAMPLE.replace('\n', "\r\n")));
        act(&editor, "add", &[], "", &Input::new().with("ip", "10.1.1.1").with("names", "x.exemple")).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with("\u{feff}".as_bytes()));
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.ends_with("10.1.1.1\tx.exemple\r\n") && !text.replace("\r\n", "").contains('\n'));
        let missing = HostsEditor { path: scratch("missing") };
        assert_eq!(missing.run(&Input::new()).unwrap().table[1].value, "0");
        act(&missing, "add", &[], "", &Input::new().with("ip", "10.1.1.1").with("names", "x.exemple")).unwrap();
        assert_eq!(fs::read_to_string(&missing.path).unwrap(), "10.1.1.1\tx.exemple\n");
    }

    #[test]
    fn a_non_utf8_file_is_refused_untouched() {
        let path = scratch("latin1");
        fs::write(&path, b"127.0.0.1 localhost # caf\xe9\n").unwrap();
        let editor = HostsEditor { path: path.clone() };
        assert!(editor.run(&Input::new()).unwrap_err().to_string().contains("UTF-8"));
        assert!(act(&editor, "add", &[], "", &Input::new().with("ip", "1.1.1.1").with("names", "a.com")).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"127.0.0.1 localhost # caf\xe9\n");
    }

    #[test]
    fn permission_errors_explain_what_to_do() {
        let error = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(io_message("écrire", Path::new("/etc/hosts"), &error).contains("droits administrateur"));
        assert!(io_message("lire", Path::new("/x"), &std::io::Error::other("boum")).contains("boum"));
    }
}
