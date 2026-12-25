//! « Comparateur de textes » : compare deux textes ligne par ligne et montre ce qui a été ajouté, supprimé ou modifié, avec
//! quelques lignes de contexte. Algorithme : plus longue sous-suite commune (programmation dynamique), sans dépendance.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(TextDiff));
}

pub struct TextDiff;

/// Le tableau de la méthode est en O(n × m) en mémoire : au-delà, on refuse plutôt que de saturer la machine.
const MAX_LINES: usize = 4000;
/// Lignes identiques gardées autour de chaque différence.
const CONTEXT: usize = 2;

impl Utility for TextDiff {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "text_diff",
            tr("Comparateur de textes", "Text comparator"),
            tr("Compare deux textes ligne par ligne et montre les lignes ajoutées, supprimées ou modifiées (fichiers de configuration, versions d'un document, réponses d'un serveur).", "Compares two texts line by line and shows the added, removed or modified lines (configuration files, versions of a document, server answers)."),
            tr("Texte", "Text"),
        )
        .order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::textarea("a", tr("Texte d'origine", "Original text")).default_value(json!(tr("serveur = alpha\nport = 80\nmode = test\nlog = oui", "server = alpha\nport = 80\nmode = test\nlog = yes"))),
            Field::textarea("b", tr("Texte modifié", "Modified text")).default_value(json!(tr("serveur = alpha\nport = 8080\nmode = test\nlog = oui\ncache = 5", "server = alpha\nport = 8080\nmode = test\nlog = yes\ncache = 5"))),
            Field::checkbox("ignore_space", tr("Ignorer les espaces en début et fin de ligne et les espaces multiples", "Ignore spaces at the start and end of lines and repeated spaces")),
            Field::checkbox("ignore_case", tr("Ignorer les majuscules", "Ignore case")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let a = input.string("a");
        let b = input.string("b");
        let (ignore_space, ignore_case) = (input.bool("ignore_space"), input.bool("ignore_case"));
        let left: Vec<&str> = a.lines().collect();
        let right: Vec<&str> = b.lines().collect();
        if left.len() > MAX_LINES || right.len() > MAX_LINES {
            return Err(UtilityError::InvalidInput(tf!("{MAX_LINES} lignes au plus par texte.", "{MAX_LINES} lines at most per text.")));
        }
        let ops = diff(&left, &right, |x, y| normalise(x, ignore_space, ignore_case) == normalise(y, ignore_space, ignore_case));
        Ok(report(&ops, &left, &right))
    }
}

/// Forme comparée d'une ligne selon les options.
fn normalise(line: &str, ignore_space: bool, ignore_case: bool) -> String {
    let mut text = if ignore_space { line.split_whitespace().collect::<Vec<_>>().join(" ") } else { line.to_string() };
    if ignore_case {
        text = text.to_lowercase();
    }
    text
}

/// Une étape du script d'édition : indices dans le texte d'origine et/ou le texte modifié.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Same(usize, usize),
    Removed(usize),
    Added(usize),
}

/// Script d'édition minimal entre deux listes de lignes (plus longue sous-suite commune).
pub fn diff<T>(a: &[T], b: &[T], same: impl Fn(&T, &T) -> bool) -> Vec<Op> {
    let (n, m) = (a.len(), b.len());
    // table[i][j] = longueur de la plus longue sous-suite commune de a[i..] et b[j..].
    let mut table = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            table[i][j] = if same(&a[i], &b[j]) { table[i + 1][j + 1] + 1 } else { table[i + 1][j].max(table[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut ops = Vec::with_capacity(n + m);
    while i < n && j < m {
        if same(&a[i], &b[j]) {
            ops.push(Op::Same(i, j));
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            ops.push(Op::Removed(i));
            i += 1;
        } else {
            ops.push(Op::Added(j));
            j += 1;
        }
    }
    ops.extend((i..n).map(Op::Removed));
    ops.extend((j..m).map(Op::Added));
    ops
}

/// Compte « modifiées » les paires suppression + ajout consécutives (une ligne changée = un `Removed` suivi d'un `Added`).
fn count(ops: &[Op]) -> (usize, usize, usize, usize) {
    let (mut same, mut removed, mut added, mut changed) = (0, 0, 0, 0);
    let mut k = 0;
    while k < ops.len() {
        match ops[k] {
            Op::Same(..) => {
                same += 1;
                k += 1;
            }
            Op::Removed(_) | Op::Added(_) => {
                let start = k;
                while k < ops.len() && !matches!(ops[k], Op::Same(..)) {
                    k += 1;
                }
                let r = ops[start..k].iter().filter(|o| matches!(o, Op::Removed(_))).count();
                let a = (k - start) - r;
                changed += r.min(a);
                removed += r - r.min(a);
                added += a - r.min(a);
            }
        }
    }
    (same, removed, added, changed)
}

/// Présente la comparaison : nombre de lignes identiques, modifiées, supprimées et ajoutées, puis tableau des changements avec leurs numéros de ligne.
fn report(ops: &[Op], left: &[&str], right: &[&str]) -> Output {
    let (same, removed, added, changed) = count(ops);
    let mut rows = vec![
        (tr("Lignes identiques", "Identical lines").to_string(), same.to_string()),
        (tr("Lignes modifiées", "Modified lines").into(), changed.to_string()),
        (tr("Lignes supprimées", "Removed lines").into(), removed.to_string()),
        (tr("Lignes ajoutées", "Added lines").into(), added.to_string()),
    ];
    if removed + added + changed == 0 {
        rows.push((tr("Verdict", "Verdict").into(), tr("les deux textes sont identiques", "the two texts are identical").into()));
        return Output::table(rows);
    }
    rows.push((tr("Verdict", "Verdict").into(), tf!("{} ligne(s) différente(s)", "{} different line(s)", removed + added + changed)));
    // On garde les différences et `CONTEXT` lignes identiques autour ; les passages inchangés plus longs sont résumés.
    let keep: Vec<bool> = (0..ops.len())
        .map(|k| {
            let lo = k.saturating_sub(CONTEXT);
            let hi = (k + CONTEXT).min(ops.len() - 1);
            !matches!(ops[k], Op::Same(..)) || ops[lo..=hi].iter().any(|o| !matches!(o, Op::Same(..)))
        })
        .collect();
    let mut grid = Grid::new(&[tr("Changement", "Change"), tr("Ligne (origine)", "Line (original)"), tr("Ligne (modifié)", "Line (modified)"), tr("Texte", "Text")]);
    let mut skipped = 0usize;
    for (k, op) in ops.iter().enumerate() {
        if !keep[k] {
            skipped += 1;
            continue;
        }
        if skipped > 0 {
            grid.push(vec!["…".into(), "".into(), "".into(), tf!("{skipped} ligne(s) identique(s) non affichée(s)", "{skipped} identical line(s) not shown")]);
            skipped = 0;
        }
        grid.push(match *op {
            Op::Same(i, j) => vec!["  ".into(), (i + 1).to_string(), (j + 1).to_string(), left[i].into()],
            Op::Removed(i) => vec![tr("− supprimée", "− removed").into(), (i + 1).to_string(), "".into(), left[i].into()],
            Op::Added(j) => vec![tr("+ ajoutée", "+ added").into(), "".into(), (j + 1).to_string(), right[j].into()],
        });
    }
    if skipped > 0 {
        grid.push(vec!["…".into(), "".into(), "".into(), tf!("{skipped} ligne(s) identique(s) non affichée(s)", "{skipped} identical line(s) not shown")]);
    }
    Output::table(rows)
        .with_grid(grid)
        .with_text(tr("Une ligne modifiée apparaît comme une suppression suivie d'une addition. Les options permettent d'ignorer les espaces (indentation, espaces en fin de ligne) et les majuscules.", "A modified line appears as a removal followed by an addition. The options let you ignore spaces (indentation, trailing spaces) and case."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<&str> {
        text.lines().collect()
    }

    #[test]
    fn identical_texts_have_no_differences() {
        let out = TextDiff.run(&Input::new().with("a", "x\ny").with("b", "x\ny")).unwrap();
        assert!(out.table.iter().any(|e| e.label == "Verdict" && e.value.contains("identiques")));
        assert!(out.grid.is_none());
    }

    #[test]
    fn changes_additions_and_removals_are_told_apart() {
        let a = lines("un\ndeux\ntrois\nquatre");
        let b = lines("un\n2\ntrois\nquatre\ncinq");
        let ops = diff(&a, &b, |x, y| x == y);
        assert_eq!(count(&ops), (3, 0, 1, 1)); // identiques : un, trois, quatre ; modifiée : deux → 2 ; ajoutée : cinq
    }

    #[test]
    fn the_edit_script_rebuilds_both_texts() {
        let a = lines("a\nb\nc\nd\ne");
        let b = lines("b\nc\nx\ne\nf");
        let ops = diff(&a, &b, |x, y| x == y);
        let from_a: Vec<&str> = ops.iter().filter_map(|o| match *o { Op::Same(i, _) | Op::Removed(i) => Some(a[i]), _ => None }).collect();
        let from_b: Vec<&str> = ops.iter().filter_map(|o| match *o { Op::Same(_, j) | Op::Added(j) => Some(b[j]), _ => None }).collect();
        assert_eq!(from_a, a);
        assert_eq!(from_b, b);
    }

    #[test]
    fn options_ignore_spaces_and_case() {
        let strict = TextDiff.run(&Input::new().with("a", "Port  80").with("b", "port 80")).unwrap();
        assert!(strict.grid.is_some());
        let loose = TextDiff.run(&Input::new().with("a", "Port  80 ").with("b", "port 80").with("ignore_space", true).with("ignore_case", true)).unwrap();
        assert!(loose.grid.is_none());
    }

    #[test]
    fn long_unchanged_passages_are_folded_and_big_inputs_refused() {
        let a: String = (0..30).map(|i| format!("ligne {i}\n")).collect();
        let b = a.replace("ligne 15", "LIGNE 15");
        let out = TextDiff.run(&Input::new().with("a", a.as_str()).with("b", b.as_str())).unwrap();
        let grid = out.grid.unwrap();
        assert!(grid.rows.iter().any(|r| r[0] == "…" && r[3].contains("non affichée")));
        assert!(grid.rows.len() < 14);
        let huge = "x\n".repeat(MAX_LINES + 1);
        assert!(TextDiff.run(&Input::new().with("a", huge.as_str()).with("b", "")).is_err());
    }

    #[test]
    fn the_english_report_has_english_labels() {
        use multitool_core::i18n::{with_lang, Lang};
        let out = with_lang(Lang::En, || TextDiff.run(&Input::new().with("a", "one\ntwo").with("b", "one\nthree")).unwrap());
        assert_eq!(out.table[0].label, "Identical lines");
        assert!(out.table.iter().any(|row| row.label == "Verdict" && row.value.ends_with("different line(s)")));
        let grid = out.grid.unwrap();
        assert_eq!(grid.columns[0], "Change");
        assert!(grid.rows.iter().any(|row| row[0] == "− removed") && grid.rows.iter().any(|row| row[0] == "+ added"));
        let same = with_lang(Lang::En, || TextDiff.run(&Input::new().with("a", "x").with("b", "x")).unwrap());
        assert!(same.table.iter().any(|row| row.value == "the two texts are identical"));
    }
}
