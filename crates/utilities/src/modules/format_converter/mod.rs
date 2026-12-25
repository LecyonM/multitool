//! « Convertisseur de formats » : passe un contenu structuré d'un format à un autre (JSON, YAML, CSV, XML).
//!
//! Tout passe par une valeur intermédiaire qui garde l'ordre des clés (`serde_norway::Value`). Le texte reste sur la machine,
//! rien n'est envoyé. Chaque conversion dit ce qu'elle a dû changer (commentaires YAML perdus, noms d'éléments XML corrigés,
//! cellules CSV imbriquées…).

mod csv;
mod xml;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;
use serde_norway::{Mapping, Number, Value};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(FormatConverter));
}

pub struct FormatConverter;

/// Taille maximale du texte à convertir.
const MAX_BYTES: usize = 5_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Yaml,
    Csv,
    Xml,
}

impl Format {
    /// Format désigné par un identifiant de la liste déroulante (`json`, `yaml`, `csv`, `xml`).
    fn parse(id: &str) -> Option<Self> {
        match id {
            "json" => Some(Self::Json),
            "yaml" => Some(Self::Yaml),
            "csv" => Some(Self::Csv),
            "xml" => Some(Self::Xml),
            _ => None,
        }
    }

    /// Nom du format affiché dans le récapitulatif.
    fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Yaml => "YAML",
            Self::Csv => "CSV",
            Self::Xml => "XML",
        }
    }
}

fn from_options() -> [(&'static str, &'static str); 5] {
    [("auto", tr("Détecter automatiquement", "Detect automatically")), ("json", "JSON"), ("yaml", "YAML"), ("csv", tr("CSV (tableau)", "CSV (table)")), ("xml", "XML")]
}

fn to_options() -> [(&'static str, &'static str); 4] {
    [("yaml", "YAML"), ("json", "JSON"), ("csv", tr("CSV (tableau)", "CSV (table)")), ("xml", "XML")]
}

fn delimiter_options() -> [(&'static str, &'static str); 5] {
    [
        ("auto", tr("Automatique", "Automatic")),
        ("semicolon", tr("Point-virgule ( ; )", "Semicolon ( ; )")),
        ("comma", tr("Virgule ( , )", "Comma ( , )")),
        ("tab", tr("Tabulation", "Tab")),
        ("pipe", tr("Barre verticale ( | )", "Vertical bar ( | )")),
    ]
}

impl Utility for FormatConverter {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "format_converter",
            tr("Convertisseur de formats", "Format converter"),
            tr("Convertit un contenu entre JSON, YAML, CSV et XML en gardant l'ordre des clés, et dit ce qui n'a pas pu être conservé (commentaires, attributs, valeurs imbriquées). Tout reste sur votre machine.", "Converts content between JSON, YAML, CSV and XML while keeping key order, and tells you what could not be preserved (comments, attributes, nested values). Everything stays on your machine."),
            "Texte",
        )
        .order(50)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::textarea("text", tr("Contenu à convertir", "Content to convert")).default_value(json!(tr("{\"nom\": \"Ada\", \"age\": 36, \"langages\": [\"Rust\", \"C\"]}", "{\"name\": \"Ada\", \"age\": 36, \"languages\": [\"Rust\", \"C\"]}"))),
            Field::select("from", tr("Format du contenu", "Content format"), &from_options()),
            Field::select("to", tr("Convertir en", "Convert to"), &to_options()),
            Field::select("delimiter", tr("Séparateur CSV (automatique : deviné à la lecture, point-virgule à l'écriture)", "CSV delimiter (automatic: guessed when reading, semicolon when writing)"), &delimiter_options()),
            Field::checkbox("types", tr("Reconnaître les nombres et les booléens (lecture d'un CSV ou d'un XML)", "Recognise numbers and booleans (when reading a CSV or XML)")).default_value(json!(true)),
            Field::checkbox("compact", tr("Écrire sans retraits ni sauts de ligne (JSON et XML)", "Write without indentation or line breaks (JSON and XML)")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let text = input.string("text");
        if text.trim().is_empty() {
            return Err(UtilityError::InvalidInput(tr("Collez le contenu à convertir.", "Paste the content to convert.").into()));
        }
        if text.len() > MAX_BYTES {
            return Err(UtilityError::InvalidInput(tf!("Le contenu dépasse {} Mo : découpez-le avant de le convertir.", "The content exceeds {} MB: split it before converting.", MAX_BYTES / 1_000_000)));
        }
        let to = Format::parse(&input.string("to")).unwrap_or(Format::Yaml);
        let types = input.bool("types");
        let compact = input.bool("compact");
        let delimiter = delimiter_choice(&input.string("delimiter"));
        let source = Format::parse(&input.string("from"));

        let mut notes: Vec<String> = Vec::new();
        let read = read(&text, source, delimiter, types, &mut notes).map_err(UtilityError::InvalidInput)?;
        let value = clean(read.value, &mut notes).map_err(UtilityError::InvalidInput)?;
        let written = write(&value, to, delimiter.or(read.delimiter).unwrap_or(';'), compact, &mut notes).map_err(UtilityError::InvalidInput)?;

        let origin = if source.is_some() { read.format.label().to_string() } else { tf!("{} (détecté)", "{} (detected)", read.format.label()) };
        let mut rows = vec![
            (tr("Format lu", "Format read").to_string(), origin),
            (tr("Format écrit", "Format written").to_string(), to.label().to_string()),
            (tr("Contenu", "Content").to_string(), describe(&value)),
            (tr("Taille", "Size").to_string(), tf!("{} → {} octets", "{} → {} bytes", text.len(), written.len())),
        ];
        rows.extend(notes.into_iter().map(|note| (tr("Remarque", "Note").to_string(), note)));
        Ok(Output::table(rows).with_text(written.clone()).with_copy(written))
    }
}

/// Séparateur imposé par l'utilisateur (`None` = automatique).
fn delimiter_choice(id: &str) -> Option<char> {
    match id {
        "semicolon" => Some(';'),
        "comma" => Some(','),
        "tab" => Some('\t'),
        "pipe" => Some('|'),
        _ => None,
    }
}

/// Nom français d'un séparateur CSV, pour les remarques.
fn delimiter_name(delimiter: char) -> &'static str {
    match delimiter {
        ';' => tr("point-virgule", "semicolon"),
        ',' => tr("virgule", "comma"),
        '\t' => tr("tabulation", "tab"),
        _ => tr("barre verticale", "vertical bar"),
    }
}

/// Phrase qui décrit la forme du contenu (liste de N éléments, objet de N clés, valeur simple).
fn describe(value: &Value) -> String {
    let plural = |n: usize, one: &str, many: &str| format!("{n} {}", if n > 1 { many } else { one });
    match value {
        Value::Sequence(items) => tf!("une liste de {}", "a list of {}", plural(items.len(), tr("élément", "item"), tr("éléments", "items"))),
        Value::Mapping(object) => tf!("un objet de {}", "an object of {}", plural(object.len(), tr("clé", "key"), tr("clés", "keys"))),
        _ => tr("une valeur simple", "a simple value").to_string(),
    }
}

/// Valeur d'une clé d'objet.
pub(super) fn key(name: &str) -> Value {
    Value::String(name.to_string())
}

/// Texte d'une valeur simple (vide pour `null`).
pub(super) fn scalar_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Texte (cellule CSV, contenu d'élément XML) vers la valeur la plus naturelle : vide → `null`, nombre, booléen, sinon texte.
/// Un nombre n'est reconnu que s'il se réécrit à l'identique : « 007 », « 1.10 », « 1e5 » ou « +33612345678 » restent du texte.
pub(super) fn infer(text: &str) -> Value {
    if text.is_empty() {
        return Value::Null;
    }
    if text != text.trim() {
        return Value::String(text.to_string());
    }
    match text.to_lowercase().as_str() {
        "true" | "vrai" => return Value::Bool(true),
        "false" | "faux" => return Value::Bool(false),
        _ => {}
    }
    if let Ok(n) = text.parse::<i64>() {
        if n.to_string() == text {
            return Value::Number(Number::from(n));
        }
    }
    let plain = text.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-');
    if plain && text.contains('.') {
        if let Ok(f) = text.parse::<f64>() {
            if f.is_finite() && f.to_string() == text {
                return Value::Number(Number::from(f));
            }
        }
    }
    Value::String(text.to_string())
}

/// Ce que la lecture a produit.
struct Read {
    value: Value,
    format: Format,
    /// Séparateur du CSV lu (pour réécrire un CSV avec le même).
    delimiter: Option<char>,
}

/// Lit le texte dans le format demandé, ou essaie les formats vraisemblables.
fn read(text: &str, source: Option<Format>, delimiter: Option<char>, types: bool, notes: &mut Vec<String>) -> Result<Read, String> {
    if let Some(format) = source {
        return read_as(text, format, delimiter, types, notes);
    }
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let candidates: Vec<Format> = if trimmed.starts_with('<') {
        vec![Format::Xml]
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        vec![Format::Json, Format::Yaml]
    } else if csv::looks_tabular(text) {
        vec![Format::Yaml, Format::Csv]
    } else {
        vec![Format::Yaml]
    };
    let mut first_error: Option<String> = None;
    for format in candidates {
        let mut attempt = Vec::new();
        match read_as(text, format, delimiter, types, &mut attempt) {
            // Un tableau CSV se lit aussi comme un long texte YAML : seul un objet ou une liste compte comme du YAML.
            Ok(read) if format == Format::Yaml && csv::looks_tabular(text) && !matches!(read.value, Value::Mapping(_) | Value::Sequence(_)) => continue,
            Ok(read) => {
                if let (Format::Yaml, Some(json_error)) = (format, &first_error) {
                    notes.push(tf!("Ce texte n'est pas du JSON valide ({}) mais se lit comme du YAML : il a été converti ainsi.", "This text is not valid JSON ({}) but reads as YAML: it was converted that way.", json_error.trim_end_matches('.')));
                }
                notes.extend(attempt);
                return Ok(read);
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    Err(first_error.unwrap_or_else(|| tr("le format n'est pas reconnu : choisissez-le dans la liste", "the format is not recognised: choose it from the list").into()))
}

/// Lit le texte dans le format donné ; les remarques (séparateur deviné, commentaires perdus, attributs) vont dans `notes`.
fn read_as(text: &str, format: Format, delimiter: Option<char>, types: bool, notes: &mut Vec<String>) -> Result<Read, String> {
    let plain = |value| Read { value, format, delimiter: None };
    match format {
        Format::Json => parse_json(text).map(plain),
        Format::Yaml => {
            let comments = text.lines().filter(|l| l.trim_start().starts_with('#')).count();
            if comments > 0 {
                notes.push(tf!("{comments} ligne(s) de commentaire YAML ne sont pas conservées.", "{comments} YAML comment line(s) are not kept."));
            }
            parse_yaml(text).map(plain)
        }
        Format::Csv => {
            let chosen = delimiter.unwrap_or_else(|| csv::detect_delimiter(text));
            if delimiter.is_none() {
                notes.push(tf!("Séparateur CSV deviné : {}.", "CSV delimiter guessed: {}.", delimiter_name(chosen)));
            }
            let value = csv::to_value(text, chosen, types).map_err(|e| tf!("CSV invalide : {e}.", "Invalid CSV: {e}."))?;
            Ok(Read { value, format, delimiter: Some(chosen) })
        }
        Format::Xml => {
            let read = xml::to_value(text, types).map_err(|e| tf!("XML invalide : {e}.", "Invalid XML: {e}."))?;
            if read.attributes > 0 || read.mixed > 0 {
                notes.push(tf!(
                    "{} attribut(s) écrits avec « @ » devant leur nom{}.", "{} attribute(s) written with “@” in front of their name{}.",
                    read.attributes,
                    if read.mixed > 0 { tf!(", {} texte(s) mêlé(s) à des balises rangés sous « #text »", ", {} text(s) mixed with tags placed under “#text”", read.mixed) } else { String::new() }
                ));
            }
            Ok(plain(read.value))
        }
    }
}

/// Lit du JSON ; les erreurs courantes sont traduites et situées (ligne et colonne).
fn parse_json(text: &str) -> Result<Value, String> {
    serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).map_err(|e| {
        let message = e.to_string();
        let detail = if e.is_eof() {
            tr("le texte s'arrête trop tôt (accolade, crochet ou guillemet non fermé)", "the text ends too early (unclosed brace, bracket or quote)").to_string()
        } else {
            friendly_json_message(message.split(" at line ").next().unwrap_or(&message))
        };
        tf!("JSON invalide, ligne {}, colonne {} : {detail}.", "Invalid JSON, line {}, column {}: {detail}.", e.line(), e.column())
    })
}

/// Traduit les messages d'erreur les plus courants de l'analyseur JSON ; les autres restent tels quels.
fn friendly_json_message(message: &str) -> String {
    let table: [(&str, &str); 8] = [
        ("expected `,` or `}`", tr("il manque une virgule ou une accolade fermante", "a comma or a closing brace is missing")),
        ("expected `,` or `]`", tr("il manque une virgule ou un crochet fermant", "a comma or a closing bracket is missing")),
        ("expected `:`", tr("il manque « : » après la clé", "a “:” is missing after the key")),
        ("key must be a string", tr("une clé doit être entre guillemets doubles", "a key must be in double quotes")),
        ("trailing comma", tr("virgule en trop avant la fermeture", "extra comma before the closing")),
        ("trailing characters", tr("du texte suit la fin du contenu JSON", "text follows the end of the JSON content")),
        ("expected value", tr("une valeur est attendue ici (texte entre guillemets doubles, nombre, true, false, null, liste ou objet)", "a value is expected here (text in double quotes, number, true, false, null, list or object)")),
        ("invalid escape", tr("séquence d'échappement invalide dans un texte", "invalid escape sequence in a text")),
    ];
    table.iter().find(|(english, _)| message.contains(english)).map(|(_, french)| french.to_string()).unwrap_or_else(|| message.to_string())
}

/// Lit du YAML ; un texte à plusieurs documents (`---`) est refusé avec un message clair.
fn parse_yaml(text: &str) -> Result<Value, String> {
    serde_norway::from_str::<Value>(text.trim_start_matches('\u{feff}')).map_err(|e| {
        let message = e.to_string();
        if message.contains("more than one document") {
            tr("YAML invalide : le texte contient plusieurs documents séparés par « --- ». Convertissez-les un par un.", "Invalid YAML: the text contains several documents separated by “---”. Convert them one by one.").to_string()
        } else {
            tf!("YAML invalide : {message}.", "Invalid YAML: {message}.")
        }
    })
}

/// Ce que le passage par JSON / XML / CSV impose de simplifier dans une valeur lue en YAML.
#[derive(Default)]
struct Cleanup {
    tags: usize,
    keys: usize,
    non_finite: usize,
}

/// Rend la valeur utilisable partout : clés textuelles, pas d'étiquettes YAML, pas de nombres non finis.
fn clean(value: Value, notes: &mut Vec<String>) -> Result<Value, String> {
    let mut report = Cleanup::default();
    let value = clean_value(value, 0, &mut report)?;
    if report.tags > 0 {
        notes.push(tf!("{} étiquette(s) YAML (!tag) ignorée(s).", "{} YAML tag(s) (!tag) ignored.", report.tags));
    }
    if report.keys > 0 {
        notes.push(tf!("{} clé(s) qui n'étaient pas du texte ont été écrites en texte.", "{} key(s) that were not text were written as text.", report.keys));
    }
    if report.non_finite > 0 {
        notes.push(tf!("{} nombre(s) infini(s) ou « pas un nombre » ont été remplacés par null.", "{} infinite number(s) or “not a number” replaced with null.", report.non_finite));
    }
    Ok(value)
}

/// Version récursive de `clean` : retire les étiquettes, met les clés en texte, remplace les nombres non finis par `null`.
fn clean_value(value: Value, depth: usize, report: &mut Cleanup) -> Result<Value, String> {
    if depth > 200 {
        return Err(tr("le contenu est imbriqué sur plus de 200 niveaux", "the content is nested more than 200 levels deep").into());
    }
    Ok(match value {
        Value::Tagged(tagged) => {
            report.tags += 1;
            clean_value(tagged.value, depth, report)?
        }
        Value::Sequence(items) => Value::Sequence(items.into_iter().map(|item| clean_value(item, depth + 1, report)).collect::<Result<_, _>>()?),
        Value::Mapping(object) => {
            let mut cleaned = Mapping::new();
            for (name, item) in object {
                let name = match name {
                    Value::String(text) => text,
                    Value::Null | Value::Bool(_) | Value::Number(_) => {
                        report.keys += 1;
                        match &name {
                            Value::Null => "null".to_string(),
                            other => scalar_text(other),
                        }
                    }
                    _ => return Err(tr("une clé est une liste ou un objet : c'est possible en YAML, pas dans les autres formats", "a key is a list or an object: possible in YAML, not in other formats").into()),
                };
                cleaned.insert(key(&name), clean_value(item, depth + 1, report)?);
            }
            Value::Mapping(cleaned)
        }
        Value::Number(n) if !n.is_finite() => {
            report.non_finite += 1;
            Value::Null
        }
        other => other,
    })
}

/// Écrit la valeur dans le format voulu.
fn write(value: &Value, to: Format, delimiter: char, compact: bool, notes: &mut Vec<String>) -> Result<String, String> {
    match to {
        Format::Json => {
            let mut text = if compact { serde_json::to_string(value) } else { serde_json::to_string_pretty(value) }.map_err(|e| tf!("Écriture JSON impossible : {e}.", "JSON writing impossible: {e}."))?;
            text.push('\n');
            Ok(text)
        }
        Format::Yaml => serde_norway::to_string(value).map_err(|e| tf!("Écriture YAML impossible : {e}.", "YAML writing impossible: {e}.")),
        Format::Csv => {
            let report = csv::from_value(value, delimiter).map_err(|e| tf!("Conversion en CSV impossible : {e}.", "Conversion to CSV impossible: {e}."))?;
            if report.nested > 0 {
                notes.push(tf!("{} cellule(s) contenaient une liste ou un objet : ils sont écrits en JSON dans la cellule.", "{} cell(s) contained a list or an object: they are written as JSON in the cell.", report.nested));
            }
            if report.formulas > 0 {
                notes.push(tf!(
                    "{} cellule(s) commencent par = + - ou @ : un tableur pourrait les exécuter comme des formules. Vérifiez-les avant d'ouvrir le fichier dans un tableur.", "{} cell(s) start with = + - or @: a spreadsheet might run them as formulas. Check them before opening the file in a spreadsheet.",
                    report.formulas
                ));
            }
            Ok(report.text)
        }
        Format::Xml => {
            let written = xml::from_value(value, compact).map_err(|e| tf!("Conversion en XML impossible : {e}.", "Conversion to XML impossible: {e}."))?;
            if written.renamed > 0 {
                notes.push(tf!("{} nom(s) de clé ne pouvaient pas servir de nom d'élément XML : espaces et signes remplacés par « _ », « _ » ajouté devant un chiffre.", "{} key name(s) could not be used as an XML element name: spaces and signs replaced with “_”, “_” added before a digit.", written.renamed));
            }
            if written.removed > 0 {
                notes.push(tf!("{} caractère(s) de contrôle interdits en XML ont été supprimés.", "{} control character(s) forbidden in XML were removed.", written.removed));
            }
            Ok(written.text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn convert(text: &str, from: &str, to: &str) -> Result<Output, UtilityError> {
        FormatConverter.run(&Input::new().with("text", text).with("from", from).with("to", to).with("types", true))
    }

    fn converted(text: &str, from: &str, to: &str) -> String {
        convert(text, from, to).unwrap().text
    }

    fn notes(output: &Output) -> Vec<String> {
        output.table.iter().filter(|e| e.label == "Remarque").map(|e| e.value.clone()).collect()
    }

    #[test]
    fn json_to_yaml_keeps_key_order() {
        let yaml = converted(r#"{"zebre": 1, "abeille": [true, null, "x"], "milieu": {"b": 2.5, "a": "texte"}}"#, "json", "yaml");
        assert_eq!(yaml, "zebre: 1\nabeille:\n- true\n- null\n- x\nmilieu:\n  b: 2.5\n  a: texte\n");
    }

    #[test]
    fn yaml_to_json_pretty_and_compact() {
        let yaml = "# commentaire\nnom: Ada\nage: 36\nlangages:\n  - Rust\n  - C\nactif: yes\nversion: \"1.10\"\n";
        let out = convert(yaml, "yaml", "json").unwrap();
        assert_eq!(out.text, "{\n  \"nom\": \"Ada\",\n  \"age\": 36,\n  \"langages\": [\n    \"Rust\",\n    \"C\"\n  ],\n  \"actif\": \"yes\",\n  \"version\": \"1.10\"\n}\n");
        assert!(notes(&out).iter().any(|n| n.contains("commentaire")));
        assert_eq!(out.copy.as_deref(), Some(out.text.as_str()), "le bouton Copier ne prend que le contenu converti");
        let compact = FormatConverter.run(&Input::new().with("text", yaml).with("from", "yaml").with("to", "json").with("compact", true)).unwrap();
        assert!(compact.text.starts_with("{\"nom\":\"Ada\",\"age\":36,"));
    }

    #[test]
    fn csv_to_json_and_back() {
        let csv = "id;nom;prix;en_stock\n1;Stylo;1.5;vrai\n2;\"Cahier; A4\";2;faux\n";
        let out = convert(csv, "auto", "json").unwrap();
        assert!(out.table[0].value.contains("CSV") && out.table[0].value.contains("détecté"), "{:?}", out.table[0]);
        assert!(out.text.contains("\"prix\": 1.5") && out.text.contains("\"en_stock\": true") && out.text.contains("\"Cahier; A4\""));
        assert!(notes(&out).iter().any(|n| n.contains("point-virgule")));
        let back = converted(&out.text, "json", "csv");
        assert_eq!(back, "id;nom;prix;en_stock\n1;Stylo;1.5;true\n2;\"Cahier; A4\";2;false\n");
    }

    #[test]
    fn xml_to_json_to_xml_round_trip() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<catalogue lang=\"fr\">\n  <produit ref=\"A1\">\n    <nom>Stylo</nom>\n  </produit>\n  <produit ref=\"B2\">\n    <nom>Cahier &amp; co</nom>\n  </produit>\n</catalogue>\n";
        let json = convert(xml, "auto", "json").unwrap();
        assert!(json.text.contains("\"@lang\": \"fr\"") && json.text.contains("\"produit\": ["));
        assert!(notes(&json).iter().any(|n| n.contains("attribut")));
        assert_eq!(converted(&json.text, "json", "xml"), xml);
    }

    #[test]
    fn detection_prefers_the_right_format() {
        let pick = |text: &str| convert(text, "auto", "json").unwrap().table[0].value.clone();
        assert!(pick("<a><b>1</b></a>").starts_with("XML"));
        assert!(pick("{\"a\": 1}").starts_with("JSON"));
        assert!(pick("[1, 2, 3]").starts_with("JSON"));
        assert!(pick("a: 1\nb: [2, 3]").starts_with("YAML"));
        assert!(pick("- un\n- deux").starts_with("YAML"));
        assert!(pick("a,b\n1,2").starts_with("CSV"));
        assert!(pick("a\tb\n1\t2").starts_with("CSV"));
        assert!(pick("{a: 1, b: [2, 3]}").starts_with("YAML"), "du YAML en notation compacte n'est pas du JSON");
        assert!(pick("\u{feff}{\"a\": 1}").starts_with("JSON"));
        let lenient = convert("{\"a\": 1,}", "auto", "json").unwrap();
        assert!(lenient.table[0].value.starts_with("YAML"));
        assert!(notes(&lenient).iter().any(|n| n.contains("n'est pas du JSON valide") && n.contains("virgule en trop")), "{:?}", notes(&lenient));
    }

    #[test]
    fn errors_are_explained_in_french() {
        let error = |text: &str, from: &str, to: &str| convert(text, from, to).unwrap_err().to_string();
        assert!(error("{\"a\": 1,}", "json", "yaml").contains("virgule en trop"));
        assert!(error("{\"a\": 1", "json", "yaml").contains("s'arrête trop tôt"));
        assert!(error("{a: 1}", "json", "yaml").contains("entre guillemets"));
        assert!(error("{\"a\" 1}", "json", "yaml").contains("« : »"));
        assert!(error("a: 1\n---\nb: 2\n", "yaml", "json").contains("plusieurs documents"));
        assert!(error("a: [1, 2\n", "yaml", "json").starts_with("YAML invalide"));
        assert!(error("<a><b></a>", "xml", "json").starts_with("XML invalide"));
        assert!(error("a;\"b\n", "csv", "json").contains("guillemet"));
        assert!(error("   ", "auto", "json").contains("Collez"));
        assert!(error("42", "json", "csv").contains("liste d'éléments ou un objet"));
        assert!(error("[1, {\"a\": 2}]", "json", "csv").contains("chaque élément"));
        assert!(error(&"x".repeat(MAX_BYTES + 1), "auto", "json").contains("Mo"));
    }

    #[test]
    fn yaml_oddities_are_simplified_and_reported() {
        let out = convert("1: un\ntrue: oui\n~: rien\nlien: !secret abc\nlimite: .inf\n", "yaml", "json").unwrap();
        assert!(out.text.contains("\"1\": \"un\"") && out.text.contains("\"true\": \"oui\"") && out.text.contains("\"null\": \"rien\""), "{}", out.text);
        assert!(out.text.contains("\"lien\": \"abc\"") && out.text.contains("\"limite\": null"));
        let all = notes(&out).join(" | ");
        assert!(all.contains("étiquette") && all.contains("clé(s) qui n'étaient pas du texte") && all.contains("infini"), "{all}");
        assert!(convert("? [a, b]\n: x\n", "yaml", "json").unwrap_err().to_string().contains("clé est une liste"));
        let anchors = converted("base: &b {x: 1}\ncopie: *b\n", "yaml", "json");
        assert!(anchors.matches("\"x\": 1").count() == 2, "les alias YAML sont développés");
    }

    #[test]
    fn csv_output_warns_about_nested_values_and_formulas() {
        let out = convert(r#"[{"nom": "=SOMME(A1:A2)", "tags": ["a", "b"], "ok": true}]"#, "json", "csv").unwrap();
        let all = notes(&out).join(" | ");
        assert!(all.contains("1 cellule(s) contenaient une liste") && all.contains("formules"), "{all}");
        assert_eq!(out.text.lines().next(), Some("nom;tags;ok"));
    }

    #[test]
    fn delimiter_and_types_options_apply() {
        let run = |delimiter: &str, types: bool| {
            FormatConverter
                .run(&Input::new().with("text", "a|b\n1|2").with("from", "csv").with("to", "json").with("delimiter", delimiter).with("types", types).with("compact", true))
                .unwrap()
                .text
        };
        assert_eq!(run("auto", true), "[{\"a\":1,\"b\":2}]\n");
        assert_eq!(run("pipe", false), "[{\"a\":\"1\",\"b\":\"2\"}]\n");
        // Un mauvais séparateur ne casse rien : tout tient dans une seule colonne.
        assert_eq!(run("comma", false), "[{\"a|b\":\"1|2\"}]\n");
        let tab = FormatConverter.run(&Input::new().with("text", "[{\"a\":1,\"b\":2}]").with("from", "json").with("to", "csv").with("delimiter", "tab")).unwrap();
        assert_eq!(tab.text, "a\tb\n1\t2\n");
    }

    #[test]
    fn numbers_are_only_inferred_when_they_survive_a_round_trip() {
        for (text, expected) in [
            ("42", Value::Number(Number::from(42))),
            ("-7", Value::Number(Number::from(-7))),
            ("2.75", Value::Number(Number::from(2.75))),
            ("true", Value::Bool(true)),
            ("FAUX", Value::Bool(false)),
            ("", Value::Null),
            ("007", Value::String("007".into())),
            ("-0", Value::String("-0".into())),
            ("1.10", Value::String("1.10".into())),
            ("3.0", Value::String("3.0".into())),
            ("+33612345678", Value::String("+33612345678".into())),
            ("1e5", Value::String("1e5".into())),
            ("1.", Value::String("1.".into())),
            ("2026-12-25", Value::String("2026-12-25".into())),
            ("12 000", Value::String("12 000".into())),
            (" 5", Value::String(" 5".into())),
            ("123456789012345678901", Value::String("123456789012345678901".into())),
        ] {
            assert_eq!(infer(text), expected, "{text:?}");
        }
    }

    #[test]
    fn describe_and_registration() {
        assert_eq!(converted("[1, 2]", "json", "json"), "[\n  1,\n  2\n]\n");
        assert_eq!(convert("[1, 2]", "json", "yaml").unwrap().table[2].value, "une liste de 2 éléments");
        assert_eq!(convert("{\"a\": 1}", "json", "yaml").unwrap().table[2].value, "un objet de 1 clé");
        assert_eq!(convert("5", "json", "yaml").unwrap().table[2].value, "une valeur simple");
        let mut registry = multitool_core::Registry::new();
        register(&mut registry);
        assert!(registry.get("format_converter").is_some());
    }

    #[test]
    fn english_labels_notes_errors_and_names() {
        use multitool_core::i18n::{with_lang, Lang};
        let en_notes = |output: &Output| -> Vec<String> { output.table.iter().filter(|e| e.label == "Note").map(|e| e.value.clone()).collect() };
        let csv = "id;nom;prix\n1;Stylo;1.5\n2;\"Cahier; A4\";2\n";
        let out = with_lang(Lang::En, || convert(csv, "auto", "json").unwrap());
        assert_eq!(out.table[0].label, "Format read");
        assert!(out.table[0].value.contains("detected"), "{:?}", out.table[0]);
        assert_eq!(out.table[1].label, "Format written");
        assert_eq!(out.table[2].value, "a list of 2 items");
        assert!(out.table[3].value.ends_with("bytes"), "{:?}", out.table[3]);
        assert!(en_notes(&out).iter().any(|n| n.contains("semicolon")), "{:?}", en_notes(&out));
        let yaml = with_lang(Lang::En, || convert("# note\nname: Ada\n", "yaml", "json").unwrap());
        assert!(en_notes(&yaml).iter().any(|n| n.contains("YAML comment line(s) are not kept")), "{:?}", en_notes(&yaml));
        let err = with_lang(Lang::En, || convert("{\"a\": 1 \"b\": 2}", "json", "yaml"));
        assert!(matches!(&err, Err(UtilityError::InvalidInput(m)) if m.starts_with("Invalid JSON, line 1") && m.contains("a comma or a closing brace is missing")), "{err:?}");
        let early = with_lang(Lang::En, || convert("{\"a\": ", "json", "yaml"));
        assert!(matches!(&early, Err(UtilityError::InvalidInput(m)) if m.contains("the text ends too early")), "{early:?}");
        let xml = with_lang(Lang::En, || convert("[1, 2]", "json", "xml").unwrap());
        assert!(xml.text.contains("<root>"), "{}", xml.text);
        let empty = with_lang(Lang::En, || convert("   ", "auto", "json"));
        assert!(matches!(&empty, Err(UtilityError::InvalidInput(m)) if m == "Paste the content to convert."));
        let fields = with_lang(Lang::En, || FormatConverter.fields());
        assert_eq!(fields[0].label, "Content to convert");
    }
}
