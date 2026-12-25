//! XML lu avec `quick-xml` et écrit à la main.
//!
//! Conventions (les mêmes dans les deux sens, pour que l'aller-retour redonne le même document) :
//! - un attribut devient la clé `@nom` ;
//! - le texte d'un élément qui a aussi des attributs ou des enfants devient la clé `#text` ;
//! - des éléments frères de même nom forment une liste ;
//! - un élément vide devient `null`.

use std::collections::BTreeSet;

use multitool_core::i18n::tr;
use multitool_core::tf;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde_norway::{Mapping, Value};

use super::{infer, key, scalar_text};

/// Profondeur maximale acceptée, en lecture comme en écriture.
const MAX_DEPTH: usize = 200;
/// Nom de l'élément racine quand le contenu n'en fournit pas (liste, valeur simple, objet à plusieurs clés).
fn default_root() -> &'static str {
    tr("racine", "root")
}
/// Nom des éléments d'une liste placée directement sous la racine ou dans une autre liste.
const ITEM: &str = "element";

/// Un élément en cours de lecture.
struct Node {
    name: String,
    attributes: Mapping,
    children: Mapping,
    text: String,
}

impl Node {
    fn new(start: &BytesStart, types: bool, stats: &mut XmlRead) -> Result<Self, String> {
        let name = start.name().as_ref().to_string();
        let mut attributes = Mapping::new();
        for attribute in start.attributes() {
            let attribute = attribute.map_err(|e| tf!("attribut mal formé dans <{name}> : {e}", "malformed attribute in <{name}>: {e}"))?;
            let attribute_name = attribute.key.as_ref().to_string();
            let raw = attribute.normalized_value(XmlVersion::Implicit1_0).map_err(|e| tf!("attribut « {attribute_name} » : {e}", "attribute “{attribute_name}”: {e}"))?;
            let value = if types { infer(&raw) } else { Value::String(raw.into_owned()) };
            attributes.insert(key(&format!("@{attribute_name}")), value);
            stats.attributes += 1;
        }
        Ok(Self { name, attributes, children: Mapping::new(), text: String::new() })
    }

    /// Valeur finale de l'élément.
    fn finish(self, types: bool, stats: &mut XmlRead) -> (String, Value) {
        let text = self.text.trim().to_string();
        let value = if self.attributes.is_empty() && self.children.is_empty() {
            if text.is_empty() {
                Value::Null
            } else if types {
                infer(&text)
            } else {
                Value::String(text)
            }
        } else {
            let mut object = self.attributes;
            for (name, child) in self.children {
                object.insert(name, child);
            }
            if !text.is_empty() {
                if !object.is_empty() {
                    stats.mixed += 1;
                }
                object.insert(key("#text"), if types { infer(&text) } else { Value::String(text) });
            }
            Value::Mapping(object)
        };
        (self.name, value)
    }

    /// Ajoute un enfant ; un second enfant de même nom transforme l'entrée en liste.
    fn adopt(&mut self, name: String, child: Value) {
        match self.children.get_mut(name.as_str()) {
            Some(Value::Sequence(items)) => items.push(child),
            Some(existing) => {
                let first = std::mem::replace(existing, Value::Null);
                *existing = Value::Sequence(vec![first, child]);
            }
            None => {
                self.children.insert(key(&name), child);
            }
        }
    }
}

/// Ce que la lecture d'un XML a rencontré.
#[derive(Debug, Default)]
pub struct XmlRead {
    pub value: Value,
    pub attributes: usize,
    /// Éléments dont le texte est mêlé à des attributs ou à d'autres éléments (texte rangé sous `#text`).
    pub mixed: usize,
}

/// Numéro de ligne (à partir de 1) d'un décalage en octets dans le texte, pour situer une erreur.
fn line_at(text: &str, offset: u64) -> usize {
    let end = (offset as usize).min(text.len());
    text.as_bytes()[..end].iter().filter(|&&b| b == b'\n').count() + 1
}

/// Caractère désigné par l'une des cinq entités XML prédéfinies (`&lt;`, `&gt;`, `&amp;`, `&apos;`, `&quot;`).
fn predefined_entity(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

/// Lit un document XML.
pub fn to_value(text: &str, types: bool) -> Result<XmlRead, String> {
    let mut reader = Reader::from_str(text.trim_start_matches('\u{feff}'));
    let mut stats = XmlRead::default();
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<(String, Value)> = None;
    loop {
        let event = reader.read_event().map_err(|e| tf!("{e} (ligne {})", "{e} (line {})", line_at(text, reader.error_position())))?;
        let line = || line_at(text, reader.buffer_position());
        match event {
            Event::Eof => break,
            Event::Start(start) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(tf!("le document est imbriqué sur plus de {MAX_DEPTH} niveaux (ligne {})", "the document is nested more than {MAX_DEPTH} levels deep (line {})", line()));
                }
                if stack.is_empty() && root.is_some() {
                    return Err(tf!("un document XML n'a qu'un seul élément racine : un second commence à la ligne {}", "an XML document has only one root element: a second one starts at line {}", line()));
                }
                stack.push(Node::new(&start, types, &mut stats)?);
            }
            Event::Empty(start) => {
                if stack.is_empty() && root.is_some() {
                    return Err(tf!("un document XML n'a qu'un seul élément racine : un second commence à la ligne {}", "an XML document has only one root element: a second one starts at line {}", line()));
                }
                let (name, value) = Node::new(&start, types, &mut stats)?.finish(types, &mut stats);
                match stack.last_mut() {
                    Some(parent) => parent.adopt(name, value),
                    None => root = Some((name, value)),
                }
            }
            Event::End(_) => {
                let node = stack.pop().ok_or_else(|| tf!("balise fermante sans balise ouvrante (ligne {})", "closing tag without an opening tag (line {})", line()))?;
                let (name, value) = node.finish(types, &mut stats);
                match stack.last_mut() {
                    Some(parent) => parent.adopt(name, value),
                    None => root = Some((name, value)),
                }
            }
            Event::Text(content) => {
                let content = content.xml10_content();
                match stack.last_mut() {
                    Some(node) => node.text.push_str(&content),
                    None if !content.trim().is_empty() => return Err(tf!("du texte se trouve en dehors de l'élément racine (ligne {})", "text is found outside the root element (line {})", line())),
                    None => {}
                }
            }
            Event::CData(content) => {
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&content.xml10_content());
                }
            }
            Event::GeneralRef(reference) => {
                let resolved = match reference.resolve_char_ref().map_err(|e| tf!("{e} (ligne {})", "{e} (line {})", line()))? {
                    Some(c) => c,
                    None => {
                        let name = reference.xml10_content();
                        predefined_entity(&name).ok_or_else(|| tf!("entité inconnue « &{name}; » (ligne {}) : seules &lt; &gt; &amp; &apos; &quot; et &#…; sont comprises", "unknown entity “&{name};” (line {}): only &lt; &gt; &amp; &apos; &quot; and &#…; are understood", line()))?
                    }
                };
                if let Some(node) = stack.last_mut() {
                    node.text.push(resolved);
                }
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) => {}
        }
    }
    if let Some(open) = stack.last() {
        return Err(tf!("la balise <{}> n'est jamais refermée", "the <{}> tag is never closed", open.name));
    }
    let (name, value) = root.ok_or_else(|| tr("aucun élément XML trouvé", "no XML element found").to_string())?;
    let mut top = Mapping::new();
    top.insert(key(&name), value);
    stats.value = Value::Mapping(top);
    Ok(stats)
}

/// Ce que l'écriture d'un XML a dû ajuster.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct XmlWritten {
    pub text: String,
    /// Noms de clés qui n'étaient pas des noms d'élément valides (espaces, accents impossibles, chiffre au début…).
    pub renamed: usize,
    /// Caractères de contrôle interdits en XML, supprimés.
    pub removed: usize,
}

/// Les noms d'éléments ne peuvent pas contenir d'espaces ni commencer par un chiffre.
fn is_name_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || c == ':'
}

/// Caractère autorisé dans un nom d'élément ou d'attribut, après le premier.
fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '·')
}

/// Caractère permis par XML 1.0 (les autres caractères de contrôle rendent le document invalide).
fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

struct Writer {
    out: String,
    compact: bool,
    renamed: BTreeSet<String>,
    removed: usize,
}

impl Writer {
    /// Nom d'élément valide tiré d'une clé : caractères interdits remplacés par « _ », « _ » ajouté devant un chiffre. Les clés corrigées sont comptées.
    fn name(&mut self, raw: &str) -> String {
        let mut name: String = raw.chars().map(|c| if is_name_char(c) { c } else { '_' }).collect();
        if !name.chars().next().is_some_and(is_name_start) {
            name.insert(0, '_');
        }
        if name != raw {
            self.renamed.insert(raw.to_string());
        }
        name
    }

    /// Échappe un texte (ou une valeur d'attribut) et supprime les caractères interdits en XML, qu'elle compte.
    fn escape(&mut self, text: &str, attribute: bool) -> String {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            if !is_xml_char(c) {
                self.removed += 1;
                continue;
            }
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' if attribute => out.push_str("&quot;"),
                '\n' if attribute => out.push_str("&#10;"),
                '\t' if attribute => out.push_str("&#9;"),
                '\r' => out.push_str("&#13;"),
                other => out.push(other),
            }
        }
        out
    }

    /// Saut de ligne suivi de l'indentation du niveau `depth` (rien en mode compact).
    fn newline(&mut self, depth: usize) {
        if !self.compact {
            self.out.push('\n');
            self.out.push_str(&"  ".repeat(depth));
        }
    }

    /// Écrit une valeur sous le nom d'élément donné ; une liste répète l'élément.
    fn write(&mut self, raw_name: &str, value: &Value, depth: usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(tf!("le contenu est imbriqué sur plus de {MAX_DEPTH} niveaux", "the content is nested more than {MAX_DEPTH} levels deep"));
        }
        let name = self.name(raw_name);
        match value {
            Value::Sequence(items) if items.is_empty() => {
                self.out.push_str(&format!("<{name}/>"));
            }
            Value::Sequence(items) => {
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        self.newline(depth);
                    }
                    self.write_item(raw_name, item, depth)?;
                }
            }
            Value::Mapping(object) => self.write_object(&name, object, depth)?,
            Value::Null => self.out.push_str(&format!("<{name}/>")),
            scalar => {
                let text = self.escape(&scalar_text(scalar), false);
                self.out.push_str(&format!("<{name}>{text}</{name}>"));
            }
        }
        Ok(())
    }

    /// Écrit un élément de liste : une liste dans une liste est enveloppée dans son propre élément.
    fn write_item(&mut self, raw_name: &str, item: &Value, depth: usize) -> Result<(), String> {
        match item {
            Value::Sequence(inner) if inner.is_empty() => self.write(raw_name, item, depth),
            Value::Sequence(inner) => {
                let name = self.name(raw_name);
                self.out.push_str(&format!("<{name}>"));
                self.items(inner, depth + 1)?;
                self.newline(depth);
                self.out.push_str(&format!("</{name}>"));
                Ok(())
            }
            other => self.write(raw_name, other, depth),
        }
    }

    /// Écrit les éléments d'une liste sous le nom générique `element`, un par ligne.
    fn items(&mut self, items: &[Value], depth: usize) -> Result<(), String> {
        for item in items {
            self.newline(depth);
            self.write_item(ITEM, item, depth)?;
        }
        Ok(())
    }

    /// Écrit un objet : les clés `@nom` deviennent des attributs, `#text` le texte, les autres clés des éléments enfants.
    fn write_object(&mut self, name: &str, object: &Mapping, depth: usize) -> Result<(), String> {
        let mut attributes = String::new();
        let mut text: Option<String> = None;
        let mut children: Vec<(String, &Value)> = Vec::new();
        for (k, v) in object {
            let k = scalar_text(k);
            if k == "#text" {
                text = Some(self.escape(&scalar_text(v), false));
            } else if let Some(attribute) = k.strip_prefix('@').filter(|a| !a.is_empty()) {
                if matches!(v, Value::Sequence(_) | Value::Mapping(_)) {
                    return Err(tf!("l'attribut « {k} » doit contenir une valeur simple, pas une liste ni un objet", "the attribute “{k}” must contain a simple value, not a list or an object"));
                }
                let attribute = self.name(attribute);
                let value = self.escape(&scalar_text(v), true);
                attributes.push_str(&format!(" {attribute}=\"{value}\""));
            } else {
                children.push((k, v));
            }
        }
        match (children.is_empty(), text) {
            (true, None) => self.out.push_str(&format!("<{name}{attributes}/>")),
            (true, Some(text)) => self.out.push_str(&format!("<{name}{attributes}>{text}</{name}>")),
            (false, text) => {
                self.out.push_str(&format!("<{name}{attributes}>"));
                if let Some(text) = text {
                    self.out.push_str(&text);
                }
                for (child_name, child) in children {
                    self.newline(depth + 1);
                    self.write(&child_name, child, depth + 1)?;
                }
                self.newline(depth);
                self.out.push_str(&format!("</{name}>"));
            }
        }
        Ok(())
    }
}

/// Écrit une valeur en XML : la clé unique d'un objet sert de racine, sinon la racine s'appelle `racine`.
pub fn from_value(value: &Value, compact: bool) -> Result<XmlWritten, String> {
    let mut writer = Writer { out: String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"), compact, renamed: BTreeSet::new(), removed: 0 };
    writer.newline(0);
    let own_root = match value {
        Value::Mapping(object) if object.len() == 1 => object
            .iter()
            .next()
            .map(|(k, v)| (scalar_text(k), v))
            .filter(|(k, v)| !k.starts_with('@') && k != "#text" && !matches!(v, Value::Sequence(_))),
        _ => None,
    };
    match (own_root, value) {
        (Some((name, inner)), _) => writer.write(&name, inner, 0)?,
        (None, Value::Sequence(items)) => {
            writer.out.push_str(&format!("<{}>", default_root()));
            writer.items(items, 1)?;
            if !items.is_empty() {
                writer.newline(0);
            }
            writer.out.push_str(&format!("</{}>", default_root()));
        }
        (None, other) => writer.write(default_root(), other, 0)?,
    }
    writer.out.push('\n');
    Ok(XmlWritten { text: writer.out, renamed: writer.renamed.len(), removed: writer.removed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn to_json(text: &str, types: bool) -> serde_json::Value {
        let read = to_value(text, types).unwrap();
        serde_json::to_value(&read.value).unwrap()
    }

    fn from_json(value: serde_json::Value, compact: bool) -> XmlWritten {
        let value: Value = serde_json::from_value(value).unwrap();
        from_value(&value, compact).unwrap()
    }

    #[test]
    fn attributes_children_lists_and_text_follow_the_conventions() {
        let xml = r#"<?xml version="1.0"?>
<!-- un commentaire -->
<biblio ville="Lyon" ouvert="true">
  <livre id="1"><titre>Dune</titre><prix>9.5</prix></livre>
  <livre id="2"><titre>Les &lt;Fleurs&gt; &amp; l&#233;gendes</titre><prix/></livre>
  <note>Mot <b>gras</b> fin</note>
  <code><![CDATA[a < b && c]]></code>
</biblio>"#;
        let value = to_json(xml, true);
        assert_eq!(
            value,
            json!({"biblio": {
                "@ville": "Lyon", "@ouvert": true,
                "livre": [
                    {"@id": 1, "titre": "Dune", "prix": 9.5},
                    {"@id": 2, "titre": "Les <Fleurs> & légendes", "prix": null}
                ],
                "note": {"b": "gras", "#text": "Mot  fin"},
                "code": "a < b && c"
            }})
        );
        let raw = to_json(r#"<a n="007"><b>12</b><c>true</c></a>"#, false);
        assert_eq!(raw, json!({"a": {"@n": "007", "b": "12", "c": "true"}}));
    }

    #[test]
    fn statistics_count_attributes_and_mixed_text() {
        let read = to_value("<a x=\"1\" y=\"2\">texte<b/></a>", true).unwrap();
        assert_eq!((read.attributes, read.mixed), (2, 1));
    }

    #[test]
    fn malformed_documents_are_explained() {
        for (xml, expected) in [
            ("<a><b></a>", "ligne 1"),
            ("<a>", "jamais refermée"),
            ("<a/><b/>", "un seul élément racine"),
            ("texte<a/>", "en dehors"),
            ("", "aucun élément"),
            ("<a>&inconnu;</a>", "entité inconnue"),
            ("</a>", "ligne 1"),
        ] {
            let error = to_value(xml, true).unwrap_err();
            assert!(error.contains(expected), "{xml:?} → {error}");
        }
        let deep = "<a>".repeat(MAX_DEPTH + 5);
        assert!(to_value(&deep, true).unwrap_err().contains("niveaux"));
    }

    #[test]
    fn values_become_indented_xml() {
        let written = from_json(json!({"biblio": {"@ville": "Lyon", "livre": [{"@id": 1, "titre": "A & B"}, {"@id": 2, "titre": null}], "note": {"#text": "ok"}}}), false);
        let expected = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<biblio ville=\"Lyon\">\n  <livre id=\"1\">\n    <titre>A &amp; B</titre>\n  </livre>\n  <livre id=\"2\">\n    <titre/>\n  </livre>\n  <note>ok</note>\n</biblio>\n";
        assert_eq!(written.text, expected);
        let compact = from_json(json!({"a": {"b": 1}}), true);
        assert_eq!(compact.text, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a><b>1</b></a>\n");
    }

    #[test]
    fn lists_and_scalars_get_a_wrapper_root() {
        let list = from_json(json!([1, [2, 3], {"a": 1}]), true);
        assert_eq!(list.text, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><racine><element>1</element><element><element>2</element><element>3</element></element><element><a>1</a></element></racine>\n");
        assert_eq!(from_json(json!(5), true).text, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><racine>5</racine>\n");
        let two = from_json(json!({"a": 1, "b": 2}), true);
        assert!(two.text.contains("<racine><a>1</a><b>2</b></racine>"));
        let listed = from_json(json!({"items": [1, 2]}), true);
        assert!(listed.text.contains("<racine><items>1</items><items>2</items></racine>"), "une clé unique qui porte une liste ne peut pas être la racine");
        assert!(from_json(json!({"v": []}), true).text.contains("<v/>"));
    }

    #[test]
    fn invalid_names_and_characters_are_repaired_and_counted() {
        let written = from_json(json!({"Mes livres": {"1er": "x", "date de naissance": "y\u{1}z", "ok": "a\"b"}}), true);
        assert!(written.text.contains("<Mes_livres><_1er>x</_1er><date_de_naissance>yz</date_de_naissance><ok>a\"b</ok></Mes_livres>"), "{}", written.text);
        assert_eq!((written.renamed, written.removed), (3, 1));
        let attribute = from_json(json!({"a": {"@note": "dit \"oui\"\nligne"}}), true);
        assert!(attribute.text.contains("note=\"dit &quot;oui&quot;&#10;ligne\""));
        let bad: Value = serde_json::from_value(json!({"a": {"@x": [1]}})).unwrap();
        assert!(from_value(&bad, true).unwrap_err().contains("valeur simple"));
    }

    #[test]
    fn xml_survives_a_round_trip() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<biblio ville=\"Lyon\">\n  <livre id=\"1\">\n    <titre>Dune &amp; co</titre>\n  </livre>\n  <livre id=\"2\">\n    <titre>Emma</titre>\n  </livre>\n</biblio>\n";
        let read = to_value(xml, true).unwrap();
        assert_eq!(from_value(&read.value, false).unwrap().text, xml);
    }
}
