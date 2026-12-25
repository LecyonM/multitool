//! CSV (RFC 4180) lu et écrit à la main : guillemets, séparateurs, retours à la ligne dans les cellules, BOM, séparateur deviné.

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde_norway::{Mapping, Value};

use super::{infer, key, scalar_text};

/// Séparateurs essayés quand l'utilisateur n'en impose pas.
const CANDIDATES: [char; 4] = [';', ',', '\t', '|'];

/// Devine le séparateur : celui qui revient le même nombre de fois (au moins une) sur le plus de lignes.
pub fn detect_delimiter(text: &str) -> char {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).take(20).collect();
    let mut best = (0usize, ',');
    for &candidate in &CANDIDATES {
        let counts: Vec<usize> = lines.iter().map(|l| l.matches(candidate).count()).collect();
        let first = counts.first().copied().unwrap_or(0);
        if first == 0 {
            continue;
        }
        let consistent = counts.iter().filter(|&&c| c == first).count();
        let score = consistent * 100 + first;
        if score > best.0 {
            best = (score, candidate);
        }
    }
    best.1
}

/// Le texte contient-il de quoi ressembler à un tableau (au moins deux lignes, un séparateur sur la première) ?
pub fn looks_tabular(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines.len() >= 2 && CANDIDATES.iter().any(|&c| lines[0].contains(c))
}

/// Découpe le texte en lignes de cellules.
pub fn parse_rows(text: &str, delimiter: char) -> Result<Vec<Vec<String>>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut was_quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    cell.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                other => cell.push(other),
            }
            continue;
        }
        match c {
            '"' if cell.is_empty() && !was_quoted => {
                quoted = true;
                was_quoted = true;
            }
            c if c == delimiter => {
                row.push(std::mem::take(&mut cell));
                was_quoted = false;
            }
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut cell));
                was_quoted = false;
                rows.push(std::mem::take(&mut row));
            }
            other => cell.push(other),
        }
    }
    if quoted {
        return Err(tr("un guillemet n'est jamais refermé : le CSV est incomplet", "a quote is never closed: the CSV is incomplete").into());
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows.retain(|r| !(r.len() == 1 && r[0].trim().is_empty()));
    Ok(rows)
}

/// CSV vers une liste d'objets (la première ligne donne les noms de colonnes).
pub fn to_value(text: &str, delimiter: char, types: bool) -> Result<Value, String> {
    let rows = parse_rows(text, delimiter)?;
    let Some((header, body)) = rows.split_first() else {
        return Err(tr("le CSV est vide", "the CSV is empty").into());
    };
    let mut names: Vec<String> = Vec::new();
    for (i, raw) in header.iter().enumerate() {
        let base = if raw.trim().is_empty() { tf!("colonne_{}", "column_{}", i + 1) } else { raw.trim().to_string() };
        let mut name = base.clone();
        let mut n = 2;
        while names.contains(&name) {
            name = format!("{base}_{n}");
            n += 1;
        }
        names.push(name);
    }
    let cell_value = |cell: &str| if types { infer(cell) } else { Value::String(cell.to_string()) };
    let mut items = Vec::new();
    for row in body {
        let mut object = Mapping::new();
        for (i, cell) in row.iter().enumerate() {
            let name = names.get(i).cloned().unwrap_or_else(|| tf!("colonne_{}", "column_{}", i + 1));
            object.insert(key(&name), cell_value(cell));
        }
        for name in names.iter().skip(row.len()) {
            object.insert(key(name), if types { Value::Null } else { Value::String(String::new()) });
        }
        items.push(Value::Mapping(object));
    }
    Ok(Value::Sequence(items))
}

/// Cellule protégée par des guillemets si elle contient le séparateur, un guillemet, un saut de ligne ou des espaces aux extrémités.
fn quote(cell: &str, delimiter: char) -> String {
    if cell.contains([delimiter, '"', '\n', '\r']) || cell.starts_with(' ') || cell.ends_with(' ') {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_string()
    }
}

/// Texte d'une cellule : les valeurs imbriquées sont écrites en JSON (leur nombre est renvoyé à l'appelant).
fn cell_text(value: &Value, nested: &mut usize) -> String {
    match value {
        Value::Sequence(_) | Value::Mapping(_) => {
            *nested += 1;
            serde_json::to_string(value).unwrap_or_default()
        }
        scalar => scalar_text(scalar),
    }
}

/// Ce que l'écriture d'un CSV a dû faire de particulier.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CsvReport {
    pub text: String,
    /// Cellules qui contenaient une liste ou un objet, écrits en JSON dans la cellule.
    pub nested: usize,
    /// Cellules qu'un tableur lirait comme une formule (`=`, `+`, `@`, ou `-` suivi de texte).
    pub formulas: usize,
}

/// Valeur vers CSV : liste d'objets (colonnes = toutes les clés, dans l'ordre d'apparition), liste de listes, ou objet seul.
pub fn from_value(value: &Value, delimiter: char) -> Result<CsvReport, String> {
    let items: Vec<&Value> = match value {
        Value::Sequence(items) => items.iter().collect(),
        Value::Mapping(_) => vec![value],
        _ => return Err(tr("pour obtenir un CSV, le contenu doit être une liste d'éléments ou un objet", "to get a CSV, the content must be a list of items or an object").into()),
    };
    let mut report = CsvReport::default();
    let mut table: Vec<Vec<String>> = Vec::new();
    if !items.is_empty() && items.iter().all(|r| matches!(r, Value::Sequence(_))) {
        for item in &items {
            if let Value::Sequence(cells) = item {
                table.push(cells.iter().map(|c| cell_text(c, &mut report.nested)).collect());
            }
        }
    } else {
        let mut columns: Vec<String> = Vec::new();
        for item in &items {
            let Value::Mapping(object) = item else {
                return Err(tr("pour obtenir un CSV, chaque élément de la liste doit être un objet (« colonne : valeur »)", "to get a CSV, each item of the list must be an object (“column: value”)").into());
            };
            for name in object.keys() {
                let name = scalar_text(name);
                if !columns.contains(&name) {
                    columns.push(name);
                }
            }
        }
        table.push(columns.clone());
        for item in &items {
            let Value::Mapping(object) = item else { continue };
            table.push(
                columns
                    .iter()
                    .map(|c| object.get(c.as_str()).map(|v| cell_text(v, &mut report.nested)).unwrap_or_default())
                    .collect(),
            );
        }
    }
    let separator = delimiter.to_string();
    for row in &table {
        report.formulas += row.iter().filter(|c| is_formula(c)).count();
        report.text.push_str(&row.iter().map(|c| quote(c, delimiter)).collect::<Vec<_>>().join(&separator));
        report.text.push('\n');
    }
    Ok(report)
}

/// Un tableur exécuterait cette cellule comme une formule (injection CSV) : `=`, `+`, `@`, ou `-` suivi d'autre chose qu'un nombre.
fn is_formula(cell: &str) -> bool {
    cell.starts_with(['=', '+', '-', '@']) && cell.parse::<f64>().is_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_norway::Number;

    fn text(v: &Value) -> &str {
        v.as_str().unwrap()
    }

    #[test]
    fn quoted_cells_newlines_and_bom_are_read() {
        let text = "\u{feff}nom;note\r\n\"Dupont; Jean\";\"Il a dit \"\"oui\"\"\"\r\n\"Ligne\nen deux\";3\r\n";
        let rows = parse_rows(text, ';').unwrap();
        assert_eq!(rows, vec![vec!["nom", "note"], vec!["Dupont; Jean", "Il a dit \"oui\""], vec!["Ligne\nen deux", "3"]]);
        assert!(parse_rows("a;\"b", ';').is_err());
        assert_eq!(parse_rows("a;b\n\n\nc;d", ';').unwrap().len(), 2, "lignes vides ignorées");
        assert_eq!(parse_rows("a;b\n1;", ';').unwrap()[1], vec!["1", ""], "dernière cellule vide conservée");
    }

    #[test]
    fn delimiters_are_guessed() {
        assert_eq!(detect_delimiter("a;b;c\n1;2;3"), ';');
        assert_eq!(detect_delimiter("a,b,c\n1,2,3"), ',');
        assert_eq!(detect_delimiter("a\tb\n1\t2"), '\t');
        assert_eq!(detect_delimiter("a|b\n1|2"), '|');
        assert_eq!(detect_delimiter("a,b;c\n1,2;3,4"), ';', "le séparateur le plus régulier gagne");
        assert!(looks_tabular("a;b\n1;2") && !looks_tabular("un seul mot") && !looks_tabular("a;b"));
    }

    #[test]
    fn csv_becomes_objects_with_clean_headers() {
        let v = to_value("nom,age,nom,\nAda,36,x,y,extra\nBob,40", ',', true).unwrap();
        let Value::Sequence(items) = &v else { panic!("liste attendue") };
        let first = items[0].as_mapping().unwrap();
        let names: Vec<&str> = first.keys().map(text).collect();
        assert_eq!(names, ["nom", "age", "nom_2", "colonne_4", "colonne_5"], "ordre des colonnes conservé");
        assert_eq!(first.get("age"), Some(&Value::Number(Number::from(36))));
        let second = items[1].as_mapping().unwrap();
        assert_eq!(second.get("colonne_4"), Some(&Value::Null), "cellule manquante");
        let raw = to_value("a,b\n1,true", ',', false).unwrap();
        assert_eq!(raw[0].as_mapping().unwrap().get("a"), Some(&Value::String("1".into())));
        assert!(to_value("", ',', true).is_err());
    }

    #[test]
    fn objects_become_csv_and_odd_cells_are_counted() {
        let v: Value = serde_json::from_str(r#"[{"nom":"Ada","n":1,"tags":["x","y"]},{"nom":"=1+1","extra":null,"note":"a;b \"c\""}]"#).unwrap();
        let report = from_value(&v, ';').unwrap();
        let expected = "nom;n;tags;extra;note\nAda;1;\"[\"\"x\"\",\"\"y\"\"]\";;\n=1+1;;;;\"a;b \"\"c\"\"\"\n";
        assert_eq!(report.text, expected);
        assert_eq!((report.nested, report.formulas), (1, 1));
        let rows = from_value(&serde_json::from_str("[[1,\"a\"],[2,\"b\"]]").unwrap(), ',').unwrap();
        assert_eq!(rows.text, "1,a\n2,b\n");
        assert!(from_value(&Value::Bool(true), ',').is_err());
        assert!(from_value(&serde_json::from_str(r#"[1,{"a":2}]"#).unwrap(), ',').is_err());
        let negative = from_value(&serde_json::from_str(r#"{"a":-5,"b":"-x"}"#).unwrap(), ',').unwrap();
        assert_eq!(negative.formulas, 1, "un nombre négatif n'est pas une formule");
    }

    #[test]
    fn csv_round_trips_through_json_order_and_quotes() {
        let source = "id;nom;note\n1;\"Dupont; Jean\";\"dit \"\"ok\"\"\"\n2;Ada;\n";
        let value = to_value(source, ';', true).unwrap();
        let back = from_value(&value, ';').unwrap();
        assert_eq!(back.text, source);
    }
}
