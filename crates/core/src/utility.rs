//! Le contrat des utilitaires et les types échangés avec l'interface.
//!
//! - [`Utility`] : le trait que chaque outil implémente (`info`, `fields`, `run`, et en option la progression,
//!   les actions sur les résultats et les sessions « live »).
//! - [`UtilityInfo`], [`Field`] : de quoi construire automatiquement le formulaire d'un outil.
//! - [`Input`] : les valeurs saisies ; [`Output`] : le résultat (texte, tableau clé/valeur, grille, sélection).
//! - [`UtilityError`] : les erreurs, toujours rédigées en français pour être affichées telles quelles.
//!
//! Tous ces types sont sérialisables (serde) : ce sont eux qui circulent entre le moteur Rust et le JavaScript.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::LiveSession;

/// Informations affichées dans la liste des utilitaires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtilityInfo {
    /// Identifiant unique et stable (ex. `video_downloader`).
    pub id: String,
    pub name: String,
    pub description: String,
    /// Sert à regrouper les utilitaires dans la barre latérale.
    pub category: String,
    /// Utilitaire « en direct » : l'interface affiche un flux continu au lieu d'un résultat unique
    /// (voir `LiveSession`).
    #[serde(default)]
    pub live: bool,
    /// Place dans sa catégorie : plus petit = plus haut dans la liste (puis ordre alphabétique).
    /// Sert à ranger les outils dans l'ordre où on s'en sert (ex. « Informations sur ma connexion » d'abord).
    #[serde(default = "default_order")]
    pub order: u16,
}

fn default_order() -> u16 {
    500
}

impl UtilityInfo {
    /// Marque l'utilitaire comme « en direct ».
    pub fn live(mut self) -> Self {
        self.live = true;
        self
    }

    /// Fixe la place de l'utilitaire dans sa catégorie (10, 20, 30… ; 500 par défaut).
    pub fn order(mut self, order: u16) -> Self {
        self.order = order;
        self
    }

    pub fn new(id: &str, name: &str, description: &str, category: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: description.into(),
            category: category.into(),
            live: false,
            order: default_order(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
}

/// Type d'un champ de saisie ; l'interface génère le bon composant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    TextArea,
    Number {
        min: Option<f64>,
        max: Option<f64>,
    },
    Select {
        options: Vec<SelectOption>,
    },
    Checkbox,
    /// Chemin d'un dossier : l'interface ajoute un bouton « Parcourir ».
    Folder,
    /// Chemin d'un fichier : l'interface ajoute un bouton « Parcourir ».
    File,
}

/// Description d'un champ de saisie d'un utilitaire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub id: String,
    pub label: String,
    pub kind: FieldKind,
    pub placeholder: Option<String>,
    pub default: Option<Value>,
    pub required: bool,
    /// Bouton affiché à côté du champ (ex. « Ajouter mes réseaux »).
    #[serde(default)]
    pub action: Option<FieldAction>,
}

/// Bouton attaché à un champ : l'utilitaire calcule la nouvelle valeur du champ
/// (voir [`Utility::field_action`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAction {
    pub id: String,
    pub label: String,
}

/// Réponse à un clic sur un [`FieldAction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutcome {
    /// Nouvelle valeur du champ.
    pub value: String,
    /// Phrase affichée (et annoncée) sous le champ.
    pub message: String,
}

impl Field {
    fn new(id: &str, label: &str, kind: FieldKind) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            kind,
            placeholder: None,
            default: None,
            required: true,
            action: None,
        }
    }

    pub fn text(id: &str, label: &str) -> Self {
        Self::new(id, label, FieldKind::Text)
    }

    pub fn textarea(id: &str, label: &str) -> Self {
        Self::new(id, label, FieldKind::TextArea)
    }

    pub fn number(id: &str, label: &str) -> Self {
        Self::new(
            id,
            label,
            FieldKind::Number {
                min: None,
                max: None,
            },
        )
    }

    /// `options` : liste de couples `(valeur, libellé affiché)`.
    pub fn select(id: &str, label: &str, options: &[(&str, &str)]) -> Self {
        let options = options
            .iter()
            .map(|(value, label)| SelectOption {
                value: (*value).into(),
                label: (*label).into(),
            })
            .collect();
        Self::new(id, label, FieldKind::Select { options })
    }

    pub fn checkbox(id: &str, label: &str) -> Self {
        let mut field = Self::new(id, label, FieldKind::Checkbox);
        field.required = false;
        field
    }

    /// Champ de choix d'un dossier, prérempli avec le dossier Téléchargements.
    pub fn folder(id: &str, label: &str) -> Self {
        let mut field = Self::new(id, label, FieldKind::Folder);
        field.default = default_downloads_dir().map(Value::String);
        field
    }

    /// Champ de choix d'un fichier (aucune valeur par défaut).
    pub fn file(id: &str, label: &str) -> Self {
        Self::new(id, label, FieldKind::File)
    }

    pub fn placeholder(mut self, placeholder: &str) -> Self {
        self.placeholder = Some(placeholder.into());
        self
    }

    pub fn default_value(mut self, value: Value) -> Self {
        self.default = Some(value);
        self
    }

    /// Ajoute un bouton à côté du champ.
    pub fn with_action(mut self, id: &str, label: &str) -> Self {
        self.action = Some(FieldAction {
            id: id.into(),
            label: label.into(),
        });
        self
    }

    pub fn optional(mut self) -> Self {
        self.required = false;
        self
    }

    /// Bornes d'un champ numérique (sans effet sur les autres types).
    pub fn range(mut self, min: f64, max: f64) -> Self {
        if let FieldKind::Number { min: lo, max: hi } = &mut self.kind {
            *lo = Some(min);
            *hi = Some(max);
        }
        self
    }
}

/// Dossier Téléchargements de l'utilisateur (`~/Downloads`, présent sur Windows,
/// macOS et la plupart des Linux). `None` si le dossier personnel est introuvable.
pub fn default_downloads_dir() -> Option<String> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|home| !home.is_empty())?;
    Some(
        std::path::Path::new(&home)
            .join("Downloads")
            .to_string_lossy()
            .into_owned(),
    )
}

/// Valeurs saisies par l'utilisateur, indexées par identifiant de champ.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Input(pub HashMap<String, Value>);

impl Input {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construit une saisie à partir de couples clé / valeur (pratique pour les tests).
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.0.insert(key.into(), value.into());
        self
    }

    /// Texte saisi, chaîne vide si absent.
    pub fn string(&self, key: &str) -> String {
        self.0
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    /// Nombre saisi (accepte aussi une chaîne numérique).
    pub fn number(&self, key: &str) -> Option<f64> {
        match self.0.get(key)? {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().replace(',', ".").parse().ok(),
            _ => None,
        }
    }

    pub fn bool(&self, key: &str) -> bool {
        self.0.get(key).and_then(Value::as_bool).unwrap_or(false)
    }
}

/// Ligne « libellé : valeur » d'un résultat tabulaire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub label: String,
    pub value: String,
}

/// Tableau à colonnes (en-têtes et lignes), pour les résultats longs comme une liste de machines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grid {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Grid {
    pub fn new(columns: &[&str]) -> Self {
        Self {
            columns: columns.iter().map(|c| (*c).to_string()).collect(),
            rows: Vec::new(),
        }
    }

    /// Ajoute une ligne. Les cellules en trop sont ignorées et les cellules
    /// manquantes complétées par du vide : le tableau reste toujours rectangulaire.
    pub fn push(&mut self, cells: Vec<String>) {
        let mut cells = cells;
        cells.resize(self.columns.len(), String::new());
        self.rows.push(cells);
    }
}

/// Résultat d'un utilitaire : du texte, un récapitulatif libellé / valeur,
/// un tableau à colonnes, ou plusieurs de ces éléments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    pub text: String,
    pub table: Vec<Entry>,
    /// Absent des anciens utilitaires : la valeur par défaut garde la compatibilité.
    #[serde(default)]
    pub grid: Option<Grid>,
    /// Tableau dont on coche des lignes avant de choisir une action (voir [`Selection`]).
    #[serde(default)]
    pub selection: Option<Selection>,
}

/// Une ligne cochable d'une [`Selection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectableRow {
    /// Identifiant renvoyé à l'utilitaire quand la ligne est cochée (jamais affiché).
    pub key: String,
    pub cells: Vec<String>,
    pub checked: bool,
    /// Avertissement affiché dans la boîte de confirmation quand cette ligne est cochée (vide : aucun).
    #[serde(default)]
    pub warning: String,
}

/// Bouton sous un tableau sélectionnable ; son clic appelle [`Utility::result_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultAction {
    pub id: String,
    pub label: String,
    /// Action destructrice : bouton mis en évidence en rouge.
    pub danger: bool,
    /// Question posée avant d'agir (`{n}` = nombre de lignes cochées). Vide : pas de confirmation.
    pub confirm: Option<String>,
    /// Nombre minimal de lignes à cocher pour que le bouton soit actif.
    pub min: usize,
    /// Nombre maximal de lignes cochées (`None` : pas de limite).
    pub max: Option<usize>,
}

impl ResultAction {
    pub fn new(id: &str, label: &str) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            danger: false,
            confirm: None,
            min: 0,
            max: None,
        }
    }

    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    pub fn confirm(mut self, question: &str) -> Self {
        self.confirm = Some(question.into());
        self
    }

    pub fn selecting(mut self, min: usize, max: Option<usize>) -> Self {
        self.min = min;
        self.max = max;
        self
    }
}

/// Tableau à cases à cocher et boutons d'action (ex. liste de programmes à désinstaller).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    pub title: String,
    pub columns: Vec<String>,
    pub rows: Vec<SelectableRow>,
    pub actions: Vec<ResultAction>,
    /// Texte opaque renvoyé tel quel à l'utilitaire avec chaque action (ex. le programme concerné).
    pub context: String,
    /// Phrase affichée quand il n'y a aucune ligne.
    pub empty_message: String,
}

impl Selection {
    pub fn new(title: &str, columns: &[&str]) -> Self {
        Self {
            title: title.into(),
            columns: columns.iter().map(|c| (*c).into()).collect(),
            rows: Vec::new(),
            actions: Vec::new(),
            context: String::new(),
            empty_message: "Aucun élément.".into(),
        }
    }

    pub fn push(&mut self, key: impl Into<String>, mut cells: Vec<String>, checked: bool) {
        cells.resize(self.columns.len(), String::new());
        self.rows.push(SelectableRow {
            key: key.into(),
            cells,
            checked,
            warning: String::new(),
        });
    }

    /// Comme [`Selection::push`], avec un avertissement rappelé dans la confirmation si la ligne est cochée.
    pub fn push_warned(
        &mut self,
        key: impl Into<String>,
        cells: Vec<String>,
        checked: bool,
        warning: &str,
    ) {
        self.push(key, cells, checked);
        if let Some(row) = self.rows.last_mut() {
            row.warning = warning.into();
        }
    }
}

impl Output {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    pub fn table<L, V>(rows: Vec<(L, V)>) -> Self
    where
        L: Into<String>,
        V: Into<String>,
    {
        Self {
            table: rows
                .into_iter()
                .map(|(label, value)| Entry {
                    label: label.into(),
                    value: value.into(),
                })
                .collect(),
            ..Self::default()
        }
    }

    /// Ajoute un tableau à colonnes sous le récapitulatif.
    pub fn with_grid(mut self, grid: Grid) -> Self {
        self.grid = Some(grid);
        self
    }

    /// Ajoute un tableau sélectionnable avec ses boutons d'action.
    pub fn with_selection(mut self, selection: Selection) -> Self {
        self.selection = Some(selection);
        self
    }

    /// Tableau à imprimer ou exporter : le tableau simple, sinon le contenu du tableau sélectionnable.
    pub fn printable_grid(&self) -> Option<Grid> {
        if let Some(grid) = &self.grid {
            return Some(grid.clone());
        }
        self.selection.as_ref().map(|selection| Grid {
            columns: selection.columns.clone(),
            rows: selection.rows.iter().map(|row| row.cells.clone()).collect(),
        })
    }

    /// Ajoute (ou remplace) le texte affiché sous le tableau.
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = text.into();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtilityError {
    /// La saisie est incorrecte : le message est affiché tel quel à l'utilisateur.
    InvalidInput(String),
    /// L'utilitaire a échoué pendant son exécution.
    Failed(String),
    /// Aucun utilitaire ne porte cet identifiant.
    NotFound(String),
}

impl fmt::Display for UtilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) | Self::Failed(msg) => write!(f, "{msg}"),
            Self::NotFound(id) => write!(f, "Utilitaire introuvable : « {id} »."),
        }
    }
}

impl std::error::Error for UtilityError {}

/// Avancement d'un traitement long, affiché par l'interface sous forme de barre.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgressUpdate {
    /// Avancement entre 0.0 et 1.0, ou `None` si la durée est inconnue
    /// (l'interface affiche alors une barre « en attente »).
    pub fraction: Option<f64>,
    /// Texte affiché sous la barre (ex. « 12,4 Mo sur 48 Mo, 3,2 Mo/s »).
    pub message: String,
}

impl ProgressUpdate {
    /// Avancement connu ; `fraction` est ramenée entre 0 et 1.
    pub fn new(fraction: f64, message: impl Into<String>) -> Self {
        Self {
            fraction: Some(fraction.clamp(0.0, 1.0)),
            message: message.into(),
        }
    }

    /// Avancement inconnu : seul le message est mis à jour.
    pub fn indeterminate(message: impl Into<String>) -> Self {
        Self {
            fraction: None,
            message: message.into(),
        }
    }
}

/// Contrat à respecter pour ajouter un utilitaire à Multitool.
pub trait Utility: Send + Sync {
    fn info(&self) -> UtilityInfo;
    /// Champs de saisie : l'interface se construit automatiquement à partir d'eux.
    fn fields(&self) -> Vec<Field>;
    fn run(&self, input: &Input) -> Result<Output, UtilityError>;

    /// Variante de [`run`](Utility::run) qui signale son avancement.
    ///
    /// À surcharger pour les traitements longs ; par défaut, l'utilitaire
    /// s'exécute sans barre de progression.
    fn run_with_progress(
        &self,
        input: &Input,
        _progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        self.run(input)
    }

    /// Réagit au clic sur un bouton d'un [`Selection`] : `keys` sont les lignes cochées,
    /// `context` le texte de la sélection, `input` les valeurs actuelles du formulaire.
    fn result_action(
        &self,
        action: &str,
        _keys: &[String],
        _context: &str,
        _input: &Input,
        _progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        Err(UtilityError::NotFound(format!("action « {action} »")))
    }

    /// Réagit au clic sur le bouton d'un champ ; `input` contient les valeurs actuelles du formulaire.
    /// Ouvre une session en direct (utilitaires dont `info().live` est vrai).
    fn start_live(&self, _input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        Err(UtilityError::Failed(
            "Cet utilitaire n'a pas de mode en direct.".into(),
        ))
    }

    fn field_action(&self, action: &str, _input: &Input) -> Result<ActionOutcome, UtilityError> {
        Err(UtilityError::NotFound(format!("action « {action} »")))
    }

    /// Appelé avant de lancer l'exécution : renvoie la raison pour laquelle l'utilitaire donnerait un
    /// meilleur résultat avec les droits administrateur (et que le logiciel ne les a pas), sinon `None`.
    /// L'interface propose alors de relancer Multitool en administrateur ou de continuer sans.
    fn elevation_needed(&self, _input: &Input) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grid_stays_rectangular() {
        let mut grid = Grid::new(&["A", "B", "C"]);
        grid.push(vec!["1".into()]);
        grid.push(vec!["1".into(), "2".into(), "3".into(), "4".into()]);
        assert_eq!(grid.rows[0], vec!["1", "", ""]);
        assert_eq!(grid.rows[1], vec!["1", "2", "3"]);
    }

    #[test]
    fn output_builders_combine_table_grid_and_text() {
        let output = Output::table(vec![("Total", "2")])
            .with_grid(Grid::new(&["Port"]))
            .with_text("Remarque");
        assert_eq!(output.table.len(), 1);
        assert_eq!(output.grid.as_ref().unwrap().columns, vec!["Port"]);
        assert_eq!(output.text, "Remarque");
    }

    #[test]
    fn an_old_output_without_grid_still_deserializes() {
        let output: Output = serde_json::from_str(r#"{"text":"ok","table":[]}"#).unwrap();
        assert_eq!(output.grid, None);
    }
}

/// Taille lisible en français : `1 536` → « 1,5 Ko », `5 242 880` → « 5 Mo ».
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["o", "Ko", "Mo", "Go", "To"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 || (value - value.round()).abs() < 0.05 {
        format!("{} {}", value.round() as u64, UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit]).replace('.', ",")
    }
}

#[cfg(test)]
mod size_tests {
    use super::format_size;

    #[test]
    fn sizes_are_readable() {
        assert_eq!(format_size(0), "0 o");
        assert_eq!(format_size(900), "900 o");
        assert_eq!(format_size(1536), "1,5 Ko");
        assert_eq!(format_size(5 * 1024 * 1024), "5 Mo");
        assert_eq!(format_size(300 * 1024 * 1024), "300 Mo");
        assert_eq!(
            format_size(3 * 1024 * 1024 * 1024 + 512 * 1024 * 1024),
            "3,5 Go"
        );
    }
}
