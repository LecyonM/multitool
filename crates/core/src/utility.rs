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

use crate::live::LiveWords;

use crate::i18n::tr;
use crate::i18n::LocalDecimal;
use crate::tf;
use crate::LiveSession;

/// Informations affichées dans la liste des utilitaires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtilityInfo {
    /// Identifiant unique et stable (ex. `video_downloader`).
    pub id: String,
    /// Nom affiché dans la barre latérale et en titre de l'outil.
    pub name: String,
    /// Phrase courte qui explique à quoi sert l'outil.
    pub description: String,
    /// Sert à regrouper les utilitaires dans la barre latérale.
    pub category: String,
    /// Utilitaire « en direct » : l'interface affiche un flux continu au lieu d'un résultat unique
    /// (voir `LiveSession`).
    #[serde(default)]
    pub live: bool,
    /// Textes des boutons et annonces d'un outil en direct (toujours présents quand `live` est vrai).
    #[serde(default)]
    pub live_words: Option<LiveWords>,
    /// L'outil peut être relancé tout seul à intervalle régulier (surveillance) : il ne modifie rien et sa seule exécution
    /// est sans danger. À réserver aux outils de lecture ou de test.
    #[serde(default)]
    pub watchable: bool,
    /// Place dans sa catégorie : plus petit = plus haut dans la liste (puis ordre alphabétique).
    /// Sert à ranger les outils dans l'ordre où on s'en sert (ex. « Informations sur ma connexion » d'abord).
    #[serde(default = "default_order")]
    pub order: u16,
}

/// Valeur de `order` quand l'utilitaire n'en précise pas (et pour les anciennes données sérialisées sans ce champ).
fn default_order() -> u16 {
    500
}

impl UtilityInfo {
    /// Marque l'utilitaire comme « en direct », avec les mots de ses boutons.
    pub fn live(mut self, words: LiveWords) -> Self {
        self.live = true;
        self.live_words = Some(words);
        self
    }

    /// Autorise la surveillance de l'utilitaire (voir `watch`).
    pub fn watchable(mut self) -> Self {
        self.watchable = true;
        self
    }

    /// Fixe la place de l'utilitaire dans sa catégorie (10, 20, 30… ; 500 par défaut).
    pub fn order(mut self, order: u16) -> Self {
        self.order = order;
        self
    }

    /// Crée les informations d'un utilitaire « classique » (non live, `order` par défaut).
    pub fn new(id: &str, name: &str, description: &str, category: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: description.into(),
            category: category.into(),
            live: false,
            live_words: None,
            watchable: false,
            order: default_order(),
        }
    }
}

/// Une entrée d'une liste déroulante.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOption {
    /// Valeur transmise à l'utilitaire quand l'entrée est choisie.
    pub value: String,
    /// Texte montré à l'utilisateur.
    pub label: String,
}

/// Type d'un champ de saisie ; l'interface génère le bon composant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FieldKind {
    /// Texte sur une seule ligne.
    Text,
    /// Texte sur plusieurs lignes.
    TextArea,
    /// Nombre ; `min` et `max` bornent la saisie côté interface (`None` : pas de borne).
    Number {
        /// Valeur minimale acceptée.
        min: Option<f64>,
        /// Valeur maximale acceptée.
        max: Option<f64>,
    },
    /// Liste déroulante à choix unique.
    Select {
        /// Choix proposés, dans l'ordre d'affichage.
        options: Vec<SelectOption>,
    },
    /// Case à cocher (renvoie un booléen).
    Checkbox,
    /// Chemin d'un dossier : l'interface ajoute un bouton « Parcourir ».
    Folder,
    /// Chemin d'un fichier : l'interface ajoute un bouton « Parcourir ».
    File,
    /// Saisie confidentielle (mot de passe) : affichée masquée, jamais mémorisée par l'interface ni recopiée dans
    /// l'historique ou les rapports.
    Secret,
}

/// Description d'un champ de saisie d'un utilitaire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// Clé sous laquelle la valeur saisie arrive dans [`Input`].
    pub id: String,
    /// Libellé affiché au-dessus du champ.
    pub label: String,
    /// Type de composant à générer.
    pub kind: FieldKind,
    /// Exemple grisé affiché quand le champ est vide.
    pub placeholder: Option<String>,
    /// Valeur initiale (type JSON adapté au champ : texte, nombre ou booléen).
    pub default: Option<Value>,
    /// Si vrai, l'interface refuse de lancer l'outil tant que le champ est vide.
    pub required: bool,
    /// Bouton affiché à côté du champ (ex. « Ajouter mes réseaux »).
    #[serde(default)]
    pub action: Option<FieldAction>,
    /// Réglage secondaire : l'interface le range dans le bloc repliable « options facultatives ».
    #[serde(default)]
    pub advanced: bool,
}

/// Bouton attaché à un champ : l'utilitaire calcule la nouvelle valeur du champ
/// (voir [`Utility::field_action`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAction {
    /// Identifiant transmis à [`Utility::field_action`].
    pub id: String,
    /// Texte du bouton.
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
    /// Constructeur commun : champ obligatoire, sans valeur par défaut ni bouton.
    fn new(id: &str, label: &str, kind: FieldKind) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            kind,
            placeholder: None,
            default: None,
            required: true,
            action: None,
            advanced: false,
        }
    }

    /// Champ de texte sur une ligne (obligatoire).
    pub fn text(id: &str, label: &str) -> Self {
        Self::new(id, label, FieldKind::Text)
    }

    /// Champ de texte multiligne (obligatoire).
    pub fn textarea(id: &str, label: &str) -> Self {
        Self::new(id, label, FieldKind::TextArea)
    }

    /// Champ numérique sans borne (obligatoire) ; voir [`Field::range`] pour en fixer.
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

    /// Case à cocher ; toujours facultative, puisque « décochée » est une réponse valable.
    pub fn checkbox(id: &str, label: &str) -> Self {
        let mut field = Self::new(id, label, FieldKind::Checkbox);
        field.required = false;
        field
    }

    /// Champ de saisie masquée (mot de passe, clé) ; voir [`FieldKind::Secret`].
    pub fn secret(id: &str, label: &str) -> Self {
        Self::new(id, label, FieldKind::Secret)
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

    /// Définit l'exemple grisé affiché dans le champ vide.
    pub fn placeholder(mut self, placeholder: &str) -> Self {
        self.placeholder = Some(placeholder.into());
        self
    }

    /// Définit la valeur initiale du champ (remplace celle de [`Field::folder`] le cas échéant).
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

    /// Range le champ dans le bloc repliable « options facultatives ». À réserver aux réglages dont on se passe le plus
    /// souvent : jamais un champ obligatoire, un fichier ou un dossier, ni un champ exigé par un choix du formulaire.
    pub fn advanced(mut self) -> Self {
        self.advanced = true;
        self
    }

    /// Rend le champ facultatif : il peut rester vide.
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
    /// Saisie vide.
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

    /// Valeur booléenne (case à cocher) ; `false` si la clé est absente ou n'est pas un booléen.
    pub fn bool(&self, key: &str) -> bool {
        self.0.get(key).and_then(Value::as_bool).unwrap_or(false)
    }
}

/// Ligne « libellé : valeur » d'un résultat tabulaire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Intitulé de la ligne.
    pub label: String,
    /// Valeur associée, déjà mise en forme pour l'affichage.
    pub value: String,
}

/// Tableau à colonnes (en-têtes et lignes), pour les résultats longs comme une liste de machines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grid {
    /// En-têtes de colonnes.
    pub columns: Vec<String>,
    /// Lignes de cellules ; chacune a autant de cellules que de colonnes (garanti par [`Grid::push`]).
    pub rows: Vec<Vec<String>>,
}

impl Grid {
    /// Tableau vide avec ces en-têtes.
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
    /// Texte libre (vide si l'outil n'en renvoie pas).
    pub text: String,
    /// Récapitulatif « libellé : valeur » (vide si inutile).
    pub table: Vec<Entry>,
    /// Absent des anciens utilitaires : la valeur par défaut garde la compatibilité.
    #[serde(default)]
    pub grid: Option<Grid>,
    /// Tableau dont on coche des lignes avant de choisir une action (voir [`Selection`]).
    #[serde(default)]
    pub selection: Option<Selection>,
    /// Image faite de carrés noirs et blancs, comme un code QR (voir [`Matrix`]).
    #[serde(default)]
    pub matrix: Option<Matrix>,
    /// Carte de rectangles proportionnels à des tailles, comme celle de l'espace disque (voir [`Treemap`]).
    #[serde(default)]
    pub treemap: Option<Treemap>,
    /// Texte que le bouton « Copier » place dans le presse-papiers à la place de tout le résultat
    /// (le contenu converti, sans le récapitulatif qui l'accompagne).
    #[serde(default)]
    pub copy: Option<String>,
    /// Fichier que l'utilisateur peut enregistrer tel quel, en plus des exports habituels (voir [`Download`]).
    #[serde(default)]
    pub download: Option<Download>,
    /// Images à comparer, avant et après un traitement (voir [`PictureComparison`]). Affichées seulement : ni enregistrées
    /// dans l'historique, ni exportées.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pictures: Vec<PictureComparison>,
}

/// Une image prête à afficher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Picture {
    /// Adresse « data: » de l'image.
    pub src: String,
    /// Légende, lue aussi par les lecteurs d'écran.
    pub label: String,
}

/// Comparaison visuelle « avant / après » : l'image entière et une même zone de détail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PictureComparison {
    /// Nom de l'image (sert à la choisir quand il y en a plusieurs).
    pub name: String,
    /// Image entière avant traitement.
    pub before: Picture,
    /// Image entière après traitement.
    pub after: Picture,
    /// Zone de détail avant traitement.
    pub before_detail: Picture,
    /// La même zone après traitement.
    pub after_detail: Picture,
    /// Phrase qui dit ce que montre le détail.
    pub detail_note: String,
}

/// Fichier proposé en téléchargement avec un résultat (par exemple un XML au format Nmap) : l'interface affiche un bouton
/// libellé `label`, puis écrit `content` à l'endroit choisi, avec l'extension `extension`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Download {
    /// Texte du bouton (« Exporter en XML Nmap »).
    pub label: String,
    /// Extension du fichier, sans point (`xml`).
    pub extension: String,
    /// Nom du type de fichier dans la boîte « Enregistrer sous » (« Fichier XML Nmap »).
    pub kind: String,
    /// Contenu du fichier.
    pub content: String,
}

/// Carte en rectangles (« treemap ») : chaque élément occupe une surface proportionnelle à sa taille, les éléments
/// qui en contiennent d'autres (dossiers) les montrent à l'intérieur. L'interface la dessine ; le tableau du résultat
/// reste la version lisible par tous (lecteurs d'écran, export, ligne de commande).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Treemap {
    /// Légende lue par les lecteurs d'écran (« Carte de l'espace occupé dans … »).
    pub caption: String,
    /// Noms des catégories (types de fichiers) : une couleur chacune, dans l'ordre ; [`TreemapNode::group`] y renvoie.
    pub groups: Vec<String>,
    /// Identifiant de l'action de la sélection lancée quand on clique un rectangle qui a une clé (voir [`Selection`]).
    pub action: String,
    /// Éléments du premier niveau, du plus grand au plus petit.
    pub nodes: Vec<TreemapNode>,
}

/// Un rectangle d'une [`Treemap`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreemapNode {
    /// Nom affiché dans le rectangle.
    pub label: String,
    /// Taille en octets : la surface lui est proportionnelle (la somme des enfants ne doit pas la dépasser).
    pub size: u64,
    /// Catégorie : position dans [`Treemap::groups`] (une valeur hors liste donne la couleur neutre).
    pub group: usize,
    /// Texte de l'infobulle et du libellé d'accessibilité (« 4,2 Go · 35 % · Vidéos »).
    pub detail: String,
    /// Clé transmise à l'action quand on clique le rectangle ; vide : rectangle non cliquable.
    pub key: String,
    /// Contenu du rectangle (vide pour un fichier ou un élément trop petit pour être détaillé).
    pub children: Vec<TreemapNode>,
}

/// Image en modules noirs et blancs (code QR) : l'interface la dessine, l'export SVG et la ligne de commande la reproduisent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matrix {
    /// Une chaîne par ligne de modules, composée de `1` (module noir) et `0` (module blanc) ; toutes ont la même longueur.
    pub rows: Vec<String>,
    /// Description lue par les lecteurs d'écran (« Code QR contenant … »).
    pub caption: String,
}

impl Matrix {
    /// Construit l'image à partir de lignes de modules (`true` = noir).
    pub fn from_modules(modules: &[Vec<bool>], caption: impl Into<String>) -> Self {
        Self {
            rows: modules
                .iter()
                .map(|row| {
                    row.iter()
                        .map(|&dark| if dark { '1' } else { '0' })
                        .collect()
                })
                .collect(),
            caption: caption.into(),
        }
    }

    /// Nombre de modules par côté (0 si l'image est vide).
    pub fn size(&self) -> usize {
        self.rows.len()
    }

    /// Vrai si le module de la ligne `y` et de la colonne `x` est noir (faux hors de l'image : marge blanche).
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        self.rows
            .get(y)
            .and_then(|row| row.as_bytes().get(x))
            .is_some_and(|&b| b == b'1')
    }

    /// Dessin en caractères (demi-blocs Unicode, deux lignes de modules par ligne de texte) avec une marge blanche de `quiet` modules,
    /// à afficher en clair sur fond sombre : pour un terminal, les caractères pleins sont les modules BLANCS.
    pub fn to_blocks(&self, quiet: usize) -> String {
        let size = self.size() as isize;
        let q = quiet as isize;
        let dark = |x: isize, y: isize| {
            x >= 0 && y >= 0 && x < size && y < size && self.is_dark(x as usize, y as usize)
        };
        let mut out = String::new();
        let mut y = -q;
        while y < size + q {
            for x in -q..size + q {
                out.push(match (dark(x, y), dark(x, y + 1)) {
                    (false, false) => '█',
                    (false, true) => '▀',
                    (true, false) => '▄',
                    (true, true) => ' ',
                });
            }
            out.push('\n');
            y += 2;
        }
        out
    }
}

/// Une ligne cochable d'une [`Selection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectableRow {
    /// Identifiant renvoyé à l'utilitaire quand la ligne est cochée (jamais affiché).
    pub key: String,
    /// Cellules affichées, une par colonne de la [`Selection`].
    pub cells: Vec<String>,
    /// Case cochée au départ ?
    pub checked: bool,
    /// Avertissement affiché dans la boîte de confirmation quand cette ligne est cochée (vide : aucun).
    #[serde(default)]
    pub warning: String,
}

/// Bouton sous un tableau sélectionnable ; son clic appelle [`Utility::result_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultAction {
    /// Identifiant transmis à [`Utility::result_action`].
    pub id: String,
    /// Texte du bouton.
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
    /// Bouton ordinaire : sans confirmation, actif même sans ligne cochée (`min` = 0), sans plafond.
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

    /// Marque l'action comme destructrice (bouton rouge).
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    /// Demande une confirmation avant d'agir ; `{n}` dans `question` est remplacé par le nombre de lignes cochées.
    pub fn confirm(mut self, question: &str) -> Self {
        self.confirm = Some(question.into());
        self
    }

    /// Fixe le nombre de lignes à cocher pour activer le bouton (`max` à `None` : sans limite).
    pub fn selecting(mut self, min: usize, max: Option<usize>) -> Self {
        self.min = min;
        self.max = max;
        self
    }
}

/// Tableau à cases à cocher et boutons d'action (ex. liste de programmes à désinstaller).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    /// Titre affiché au-dessus du tableau.
    pub title: String,
    /// En-têtes de colonnes.
    pub columns: Vec<String>,
    /// Lignes cochables.
    pub rows: Vec<SelectableRow>,
    /// Boutons affichés sous le tableau.
    pub actions: Vec<ResultAction>,
    /// Texte opaque renvoyé tel quel à l'utilitaire avec chaque action (ex. le programme concerné).
    pub context: String,
    /// Phrase affichée quand il n'y a aucune ligne.
    pub empty_message: String,
}

impl Selection {
    /// Sélection vide (sans ligne, ni action, ni contexte) avec un message « Aucun élément. » par défaut.
    pub fn new(title: &str, columns: &[&str]) -> Self {
        Self {
            title: title.into(),
            columns: columns.iter().map(|c| (*c).into()).collect(),
            rows: Vec::new(),
            actions: Vec::new(),
            context: String::new(),
            empty_message: tr("Aucun élément.", "No items.").into(),
        }
    }

    /// Ajoute une ligne ; comme pour [`Grid::push`], les cellules sont complétées ou tronquées au nombre de colonnes.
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
    /// Résultat composé uniquement de texte.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    /// Résultat composé uniquement d'un récapitulatif, à partir de couples `(libellé, valeur)`.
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

    /// Ajoute une image en modules noirs et blancs (code QR).
    pub fn with_matrix(mut self, matrix: Matrix) -> Self {
        self.matrix = Some(matrix);
        self
    }

    /// Ajoute des images à comparer, avant et après un traitement.
    pub fn with_pictures(mut self, pictures: Vec<PictureComparison>) -> Self {
        self.pictures = pictures;
        self
    }

    /// Ajoute une carte en rectangles proportionnels (espace disque).
    pub fn with_treemap(mut self, treemap: Treemap) -> Self {
        self.treemap = Some(treemap);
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

    /// Fixe le texte copié par le bouton « Copier » (sinon, tout le résultat est copié).
    pub fn with_copy(mut self, text: impl Into<String>) -> Self {
        self.copy = Some(text.into());
        self
    }

    /// Propose un fichier à enregistrer (bouton `label`, extension `extension` sans point, type `kind` dans la boîte d'enregistrement).
    pub fn with_download(
        mut self,
        label: impl Into<String>,
        extension: impl Into<String>,
        kind: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        self.download = Some(Download {
            label: label.into(),
            extension: extension.into().trim_start_matches('.').to_string(),
            kind: kind.into(),
            content: content.into(),
        });
        self
    }
}

/// Erreur d'un utilitaire. Le texte (`Display`) est destiné à l'utilisateur : pas de jargon technique brut.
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
    /// Affiche le message tel quel ; pour `NotFound`, construit une phrase à partir de l'identifiant.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) | Self::Failed(msg) => write!(f, "{msg}"),
            Self::NotFound(id) => write!(
                f,
                "{}",
                tf!(
                    "Utilitaire introuvable : « {id} ».",
                    "Utility not found: “{id}”."
                )
            ),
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
    /// Identité de l'outil (id, nom, catégorie…). Appelée souvent : doit être bon marché et renvoyer toujours la même chose.
    fn info(&self) -> UtilityInfo;
    /// Champs de saisie : l'interface se construit automatiquement à partir d'eux.
    fn fields(&self) -> Vec<Field>;
    /// Exécute l'outil avec la saisie du formulaire ; `InvalidInput` pour une saisie à corriger, `Failed` pour un échec à l'exécution.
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
        Err(UtilityError::NotFound(tf!(
            "action « {action} »",
            "action “{action}”"
        )))
    }

    /// Ouvre une session en direct (utilitaires dont `info().live` est vrai).
    /// Par défaut : erreur, l'outil n'a pas de mode live.
    fn start_live(&self, _input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        Err(UtilityError::Failed(
            tr(
                "Cet utilitaire n'a pas de mode en direct.",
                "This utility has no live mode.",
            )
            .into(),
        ))
    }

    /// Réagit au clic sur le bouton d'un champ ; `input` contient les valeurs actuelles du formulaire.
    /// Renvoie la nouvelle valeur du champ et un message. Par défaut : erreur `NotFound`.
    fn field_action(&self, action: &str, _input: &Input) -> Result<ActionOutcome, UtilityError> {
        Err(UtilityError::NotFound(tf!(
            "action « {action} »",
            "action “{action}”"
        )))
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
    fn copy_text_is_optional_and_survives_serialisation() {
        let plain = Output::text("résultat");
        assert_eq!(plain.copy, None, "par défaut, tout le résultat est copié");
        let custom = Output::table(vec![("Taille", "3 octets")])
            .with_text("abc")
            .with_copy("abc");
        assert_eq!(custom.copy.as_deref(), Some("abc"));
        let json = serde_json::to_string(&custom).unwrap();
        assert_eq!(serde_json::from_str::<Output>(&json).unwrap(), custom);
        // Un résultat enregistré avant l'ajout du champ doit toujours se relire.
        let old = r#"{"text":"x","table":[]}"#;
        assert_eq!(serde_json::from_str::<Output>(old).unwrap().copy, None);
    }

    #[test]
    fn a_download_is_optional_and_survives_serialisation() {
        assert_eq!(Output::text("x").download, None);
        let with =
            Output::text("x").with_download("Exporter en XML", ".xml", "Fichier XML", "<a/>");
        let download = with.download.as_ref().unwrap();
        assert_eq!(download.extension, "xml", "le point initial est retiré");
        assert_eq!(download.content, "<a/>");
        let json = serde_json::to_string(&with).unwrap();
        assert_eq!(serde_json::from_str::<Output>(&json).unwrap(), with);
        // Un résultat enregistré avant l'ajout du champ doit toujours se relire.
        let old = r#"{"text":"x","table":[]}"#;
        assert_eq!(serde_json::from_str::<Output>(old).unwrap().download, None);
    }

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

/// Taille lisible dans la langue courante : `1 536` → « 1,5 Ko » (français) ou « 1.5 KB » (anglais).
pub fn format_size(bytes: u64) -> String {
    const UNITS_FR: [&str; 5] = ["o", "Ko", "Mo", "Go", "To"];
    const UNITS_EN: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let units = if crate::i18n::is_en() {
        UNITS_EN
    } else {
        UNITS_FR
    };
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 || (value - value.round()).abs() < 0.05 {
        format!("{} {}", value.round() as u64, units[unit])
    } else {
        format!("{value:.1} {}", units[unit]).local_decimal()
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

    #[test]
    fn sizes_follow_the_language() {
        use crate::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            assert_eq!(format_size(900), "900 B");
            assert_eq!(format_size(1536), "1.5 KB");
            assert_eq!(format_size(5 * 1024 * 1024), "5 MB");
            assert_eq!(
                format_size(3 * 1024 * 1024 * 1024 + 512 * 1024 * 1024),
                "3.5 GB"
            );
        });
    }
}
