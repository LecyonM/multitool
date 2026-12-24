//! « Testeur d'expressions régulières » : colle un motif et un texte, voit chaque correspondance, ses groupes et sa position, et
//! peut tester un remplacement. Utilise le moteur `regex` de Rust (syntaxe proche de PCRE, sans références arrière ni
//! « lookaround », en échange d'un temps d'exécution garanti : pas de motif qui « explose »).

use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use regex::RegexBuilder;
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(RegexTester));
}

pub struct RegexTester;

/// Au-delà, le tableau serait illisible : on compte tout mais on n'en affiche qu'une partie.
const MAX_ROWS: usize = 500;
/// Taille maximale du texte analysé (évite de figer l'interface sur un fichier énorme collé par erreur).
const MAX_TEXT: usize = 2_000_000;

impl Utility for RegexTester {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "regex_tester",
            "Testeur d'expressions régulières",
            "Teste un motif (regex) sur un texte : liste chaque correspondance avec ses groupes et sa position, et montre le résultat d'un remplacement.",
            "Texte",
        )
        .order(20)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("pattern", "Motif (expression régulière)").default_value(json!(r"(\w+)@(\w+)\.fr")).placeholder(r"ex. \d{4}-\d{2}-\d{2}"),
            Field::textarea("text", "Texte à analyser").default_value(json!("contact: marie@exemple.fr, paul@test.fr\nautre: jean@site.com")),
            Field::text("replace", "Remplacement").placeholder("ex. $2 : $1  (utilisez $1, $2… pour les groupes)").optional(),
            Field::checkbox("ignore_case", "Ignorer les majuscules"),
            Field::checkbox("multiline", "Plusieurs lignes : ^ et $ valent pour chaque ligne").default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let pattern = input.string("pattern");
        if pattern.is_empty() {
            return Err(UtilityError::InvalidInput("Saisissez un motif.".into()));
        }
        let text = input.string("text");
        if text.len() > MAX_TEXT {
            return Err(UtilityError::InvalidInput("Texte trop long (2 Mo au plus).".into()));
        }
        let regex = RegexBuilder::new(&pattern)
            .case_insensitive(input.bool("ignore_case"))
            .multi_line(input.bool("multiline"))
            .size_limit(5_000_000)
            .build()
            .map_err(|e| UtilityError::InvalidInput(explain_error(&e)))?;

        let names: Vec<Option<&str>> = regex.capture_names().collect();
        let mut columns = vec!["N°".to_string(), "Ligne".into(), "Position".into(), "Correspondance".into()];
        for (i, name) in names.iter().enumerate().skip(1) {
            columns.push(name.map_or_else(|| format!("Groupe {i}"), |n| format!("Groupe {i} ({n})")));
        }
        let column_refs: Vec<&str> = columns.iter().map(String::as_str).collect();
        let mut grid = Grid::new(&column_refs);
        let mut count = 0usize;
        for captures in regex.captures_iter(&text) {
            count += 1;
            if count > MAX_ROWS {
                continue;
            }
            let whole = captures.get(0).expect("le groupe 0 existe toujours");
            let line = text[..whole.start()].matches('\n').count() + 1;
            let mut row = vec![count.to_string(), line.to_string(), format!("{}–{}", whole.start(), whole.end()), show(whole.as_str())];
            for i in 1..names.len() {
                row.push(captures.get(i).map_or("—".to_string(), |m| show(m.as_str())));
            }
            grid.push(row);
        }

        let mut rows = vec![("Correspondances".to_string(), count.to_string()), ("Groupes de capture".into(), (names.len() - 1).to_string())];
        if count > MAX_ROWS {
            rows.push(("Affichage".into(), format!("les {MAX_ROWS} premières correspondances sur {count}")));
        }
        let replacement = input.string("replace");
        if !replacement.is_empty() {
            let replaced = regex.replace_all(&text, replacement.as_str());
            rows.push(("Texte après remplacement".into(), replaced.into_owned()));
        }
        let mut output = Output::table(rows);
        if count > 0 {
            output = output.with_grid(grid);
        }
        Ok(output.with_text(if count == 0 {
            "Aucune correspondance. Vérifiez les majuscules (option « Ignorer les majuscules ») et les caractères spéciaux à protéger par une barre oblique inverse (\\.  \\(  \\[)."
        } else {
            "Positions en octets depuis le début du texte. Un groupe « — » n'a pas participé à la correspondance. Le moteur ne gère pas les références arrière (\\1) ni les « lookaround » (?=…) : en échange, il ne peut pas se bloquer."
        }))
    }
}

/// Rend visibles les retours à la ligne et tabulations d'une correspondance sur une seule ligne de tableau.
fn show(text: &str) -> String {
    if text.is_empty() {
        return "(vide)".into();
    }
    text.replace('\n', "↵").replace('\t', "⇥")
}

/// Message d'erreur du moteur, ramené à sa dernière ligne utile (la première répète tout le motif).
fn explain_error(error: &regex::Error) -> String {
    match error {
        regex::Error::CompiledTooBig(_) => "Motif trop complexe (trop de répétitions imbriquées).".into(),
        other => {
            let text = other.to_string();
            let detail = text.lines().filter(|l| l.starts_with("error:")).map(|l| l.trim_start_matches("error:").trim()).next().unwrap_or("syntaxe incorrecte");
            format!("Motif invalide : {detail}.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(pattern: &str, text: &str) -> Result<Output, UtilityError> {
        RegexTester.run(&Input::new().with("pattern", pattern).with("text", text))
    }

    #[test]
    fn matches_are_listed_with_groups_lines_and_positions() {
        let output = run(r"(\w+)@(\w+)\.fr", "a: marie@exemple.fr, paul@test.fr\nb: jean@site.com").unwrap();
        assert_eq!(output.table[0].value, "2");
        assert_eq!(output.table[1].value, "2");
        let grid = output.grid.unwrap();
        assert_eq!(grid.columns, ["N°", "Ligne", "Position", "Correspondance", "Groupe 1", "Groupe 2"]);
        assert_eq!(grid.rows[0][1..], ["1", "3–19", "marie@exemple.fr", "marie", "exemple"]);
        assert_eq!(grid.rows[1][4], "paul");
    }

    #[test]
    fn named_groups_optional_groups_and_lines_are_handled() {
        let output = run(r"(?P<mot>a)(b)?", "a\nab").unwrap();
        let grid = output.grid.unwrap();
        assert_eq!(grid.columns[4], "Groupe 1 (mot)");
        assert_eq!(grid.rows[0][5], "—"); // le groupe 2 est facultatif et absent
        assert_eq!(grid.rows[1][1], "2");
        assert_eq!(grid.rows[1][5], "b");
    }

    #[test]
    fn options_replacement_and_empty_matches_work() {
        let input = Input::new().with("pattern", "bonjour").with("text", "Bonjour BONJOUR").with("ignore_case", true).with("replace", "salut");
        let output = RegexTester.run(&input).unwrap();
        assert_eq!(output.table[0].value, "2");
        assert!(output.table.iter().any(|e| e.label == "Texte après remplacement" && e.value == "salut salut"));
        let multiline = RegexTester.run(&Input::new().with("pattern", "^x$").with("text", "x\nx").with("multiline", true)).unwrap();
        assert_eq!(multiline.table[0].value, "2");
        let empty = run("a*", "b").unwrap();
        assert_eq!(empty.grid.unwrap().rows[0][3], "(vide)");
    }

    #[test]
    fn no_match_invalid_patterns_and_limits_are_explained() {
        let none = run("xyz", "abc").unwrap();
        assert_eq!(none.table[0].value, "0");
        assert!(none.grid.is_none() && none.text.contains("Aucune"));
        let error = run("(", "abc").unwrap_err().to_string();
        assert!(error.contains("Motif invalide"), "{error}");
        assert!(run("", "abc").is_err());
        assert!(run(r"(a)\1", "aa").is_err()); // pas de référence arrière
        let many = "a".repeat(MAX_ROWS + 20);
        let capped = run("a", &many).unwrap();
        assert_eq!(capped.table[0].value, (MAX_ROWS + 20).to_string());
        assert_eq!(capped.grid.unwrap().rows.len(), MAX_ROWS);
        assert!(capped.table.iter().any(|e| e.label == "Affichage"));
        assert!(RegexTester.run(&Input::new().with("pattern", "a").with("text", "x".repeat(MAX_TEXT + 1))).is_err());
    }

    #[test]
    fn line_breaks_in_matches_stay_on_one_row() {
        assert_eq!(show("a\nb\tc"), "a↵b⇥c");
    }
}
