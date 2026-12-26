//! Lecture à plat d'un petit document XML (XMP, propriétés Office, `meta.xml` OpenDocument) :
//! chaque élément feuille portant du texte et chaque attribut deviennent une paire « nom → valeur ».

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

/// Plafond de profondeur et de feuilles : un document piégé ne doit ni boucler ni tout dévorer.
const MAX_DEPTH: usize = 64;
const MAX_LEAVES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// Nom qualifié (« dc:creator », « cp:lastModifiedBy »), ou « parent@attribut » pour un attribut.
    pub name: String,
    pub value: String,
    /// Noms des éléments parents, du plus ancien au plus proche (utile pour distinguer les listes).
    pub parents: Vec<String>,
}

struct Open {
    name: String,
    text: String,
    had_children: bool,
}

fn entity(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

fn attribute_leaves(start: &BytesStart, element: &str, parents: &[String], out: &mut Vec<Leaf>) {
    for attribute in start.attributes().flatten() {
        let key = attribute.key.as_ref().to_string();
        if key.starts_with("xmlns") || key == "rdf:about" || key == "rdf:parseType" || key == "xml:lang" || key == "rdf:resource" {
            continue;
        }
        let Ok(value) = attribute.normalized_value(XmlVersion::Implicit1_0) else { continue };
        let value = value.trim().to_string();
        if !value.is_empty() && out.len() < MAX_LEAVES {
            out.push(Leaf { name: key, value, parents: parents.iter().cloned().chain(std::iter::once(element.to_string())).collect() });
        }
    }
}

/// Lit le document ; en cas de XML mal formé, renvoie les feuilles lues jusque-là avec l'erreur.
pub fn flatten(text: &str) -> (Vec<Leaf>, Option<String>) {
    let mut reader = Reader::from_str(text.trim_start_matches('\u{feff}'));
    let mut stack: Vec<Open> = Vec::new();
    let mut out: Vec<Leaf> = Vec::new();
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(e) => return (out, Some(e.to_string())),
        };
        let names = |stack: &[Open]| stack.iter().map(|o| o.name.clone()).collect::<Vec<_>>();
        match event {
            Event::Eof => break,
            Event::Start(start) => {
                if stack.len() >= MAX_DEPTH {
                    return (out, Some("imbrication excessive".into()));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.had_children = true;
                }
                let name = start.name().as_ref().to_string();
                let parents = names(&stack);
                attribute_leaves(&start, &name, &parents, &mut out);
                stack.push(Open { name, text: String::new(), had_children: false });
            }
            Event::Empty(start) => {
                if let Some(parent) = stack.last_mut() {
                    parent.had_children = true;
                }
                let name = start.name().as_ref().to_string();
                let parents = names(&stack);
                attribute_leaves(&start, &name, &parents, &mut out);
            }
            Event::End(_) => {
                let Some(open) = stack.pop() else { return (out, Some("balise fermante isolée".into())) };
                let value = open.text.trim().to_string();
                if !open.had_children && !value.is_empty() && out.len() < MAX_LEAVES {
                    out.push(Leaf { name: open.name, value, parents: names(&stack) });
                }
            }
            Event::Text(content) => {
                if let Some(open) = stack.last_mut() {
                    open.text.push_str(&content.xml10_content());
                }
            }
            Event::CData(content) => {
                if let Some(open) = stack.last_mut() {
                    open.text.push_str(&content.xml10_content());
                }
            }
            Event::GeneralRef(reference) => {
                let resolved = match reference.resolve_char_ref() {
                    Ok(Some(c)) => Some(c),
                    _ => entity(&reference.xml10_content()),
                };
                if let (Some(c), Some(open)) = (resolved, stack.last_mut()) {
                    open.text.push(c);
                }
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) => {}
        }
        if out.len() >= MAX_LEAVES {
            break;
        }
    }
    (out, None)
}
