//! Export d'un résultat Multitool en PDF (A4) : titre, récapitulatif, tableau à colonnes et texte.
//!
//! Le PDF contient sa propre police (DejaVu Sans, libre) : il s'affiche à l'identique partout.
//! DejaVu couvre le latin (accents français compris), le grec, le cyrillique, l'arménien, le géorgien…
//! Ce moteur n'assemble pas les lettres : les écritures qui l'exigent (arabe, hébreu, langues
//! indiennes, thaï, khmer, birman, de droite à gauche ou à lettres liées) seraient écrites faussement,
//! même quand la police a leurs glyphes. Elles, comme le chinois, le japonais et le coréen, sont
//! donc considérées comme non gérées : `count_unsupported` les compte (l'appelant choisit alors une
//! autre voie) et `render_pdf` les remplace par « ? » en le signalant dans `Report`.

use genpdf::elements::{Break, FrameCellDecorator, LinearLayout, Paragraph, TableLayout};
use genpdf::fonts::{FontData, FontFamily};
use genpdf::style::Style;
use genpdf::{Alignment, Document, Element, Margins, SimplePageDecorator};
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Grid, Output};

const REGULAR: &[u8] = include_bytes!("../fonts/DejaVuSans.ttf");
const BOLD: &[u8] = include_bytes!("../fonts/DejaVuSans-Bold.ttf");

/// Échappe le texte pour l'insérer dans un document XML.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Image SVG d'un code QR (ou de toute [`multitool_core::Matrix`]) : modules noirs sur fond blanc, avec la marge blanche de 4 modules
/// que les lecteurs exigent. Les modules d'une même ligne sont regroupés pour garder un fichier petit.
pub fn render_svg(output: &Output) -> Result<String, String> {
    let matrix = output.matrix.as_ref().ok_or(tr(
        "Ce résultat ne contient pas d'image : seul le QR code peut être exporté en SVG.",
        "This result contains no image: only the QR code can be exported as SVG.",
    ))?;
    let size = matrix.size();
    let quiet = 4;
    let side = size + 2 * quiet;
    let mut path = String::new();
    for (y, row) in matrix.rows.iter().enumerate() {
        let bytes = row.as_bytes();
        let mut x = 0;
        while x < bytes.len() {
            if bytes[x] == b'1' {
                let start = x;
                while x < bytes.len() && bytes[x] == b'1' {
                    x += 1;
                }
                path.push_str(&format!(
                    "M{} {}h{}v1h-{}z",
                    start + quiet,
                    y + quiet,
                    x - start,
                    x - start
                ));
            } else {
                x += 1;
            }
        }
    }
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {side} {side}\" width=\"{px}\" height=\"{px}\" shape-rendering=\"crispEdges\" role=\"img\">\n<title>{title}</title>\n<rect width=\"{side}\" height=\"{side}\" fill=\"#fff\"/>\n<path fill=\"#000\" d=\"{path}\"/>\n</svg>\n",
        px = side * 8,
        title = xml_escape(&matrix.caption),
    ))
}

/// Une cellule CSV : entre guillemets si elle contient le séparateur ou un guillemet.
/// Les cellules qui commencent par `=`, `+`, `-` ou `@` (hors nombres) sont précédées d'une apostrophe : sans cela,
/// un tableur les exécuterait comme une formule (injection CSV), et les résultats viennent parfois du réseau.
fn csv_cell(text: &str) -> String {
    let mut text = text.replace(['\r', '\n'], " ");
    if text.starts_with(['=', '+', '-', '@']) && text.parse::<f64>().is_err() {
        text.insert(0, '\'');
    }
    if text.contains([';', '"']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

/// Ligne CSV : cellules protégées puis séparées par des points-virgules (ouverture directe dans Excel en français).
fn csv_line(cells: &[String]) -> String {
    cells
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(";")
}

/// Résultat au format CSV (séparateur « ; » et BOM UTF-8, ce que le tableur français ouvre correctement).
/// Un résultat à plusieurs parties donne plusieurs blocs séparés par une ligne vide.
pub fn render_csv(output: &Output) -> String {
    let mut blocks: Vec<String> = Vec::new();
    if !output.table.is_empty() {
        let mut lines = vec![csv_line(&[
            tr("Élément", "Item").into(),
            tr("Valeur", "Value").into(),
        ])];
        lines.extend(
            output
                .table
                .iter()
                .map(|e| csv_line(&[e.label.clone(), e.value.clone()])),
        );
        blocks.push(lines.join("\r\n"));
    }
    if let Some(grid) = &output.grid {
        let mut lines = vec![csv_line(&grid.columns)];
        lines.extend(grid.rows.iter().map(|r| csv_line(r)));
        blocks.push(lines.join("\r\n"));
    }
    if let Some(selection) = &output.selection {
        let mut lines = vec![csv_line(&selection.columns)];
        lines.extend(selection.rows.iter().map(|r| csv_line(&r.cells)));
        blocks.push(lines.join("\r\n"));
    }
    if blocks.is_empty() {
        let mut lines = vec![csv_line(&[tr("Texte", "Text").into()])];
        lines.extend(output.text.lines().map(|l| csv_line(&[l.to_string()])));
        blocks.push(lines.join("\r\n"));
    }
    format!("\u{feff}{}\r\n", blocks.join("\r\n\r\n"))
}

/// Lignes d'un tableau sous forme d'objets « colonne : valeur », plus pratiques pour un script.
fn rows_as_objects(columns: &[String], rows: &[Vec<String>]) -> Vec<serde_json::Value> {
    rows.iter()
        .map(|row| {
            let map: serde_json::Map<String, serde_json::Value> = columns
                .iter()
                .cloned()
                .zip(row.iter().map(|c| serde_json::Value::String(c.clone())))
                .collect();
            serde_json::Value::Object(map)
        })
        .collect()
}

/// Résultat au format JSON, avec l'outil, la date et la version de Multitool.
pub fn render_json(
    tool: &str,
    generated_at: &str,
    version: &str,
    output: &Output,
) -> Result<String, String> {
    let document = serde_json::json!({
        "outil": tool,
        "genere_le": generated_at,
        "version_multitool": version,
        "resultat": {
            "texte": output.text,
            "tableau": output.table.iter()
                .map(|e| serde_json::json!({"element": e.label, "valeur": e.value}))
                .collect::<Vec<_>>(),
            "grille": output.grid.as_ref().map(|g| serde_json::json!({
                "colonnes": g.columns,
                "lignes": rows_as_objects(&g.columns, &g.rows),
            })),
            "selection": output.selection.as_ref().map(|s| {
                let rows: Vec<Vec<String>> = s.rows.iter().map(|r| r.cells.clone()).collect();
                serde_json::json!({
                    "titre": s.title,
                    "colonnes": s.columns,
                    "lignes": rows_as_objects(&s.columns, &rows),
                })
            }),
        }
    });
    serde_json::to_string_pretty(&document).map_err(|e| e.to_string())
}

/// Ce que l'appelant doit savoir sur le document produit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// Caractères absents de la police, remplacés par « ? ».
    pub replaced: usize,
}

/// Écritures qui demandent un assemblage des lettres (liaisons, voyelles combinées, sens de lecture
/// de droite à gauche) : ce moteur ne le fait pas, il ne faut donc pas les dessiner lettre à lettre.
fn needs_shaping(c: char) -> bool {
    matches!(c as u32,
        0x0590..=0x0EFF   // hébreu, arabe, syriaque, thaana, n'ko, langues indiennes, thaï, lao
        | 0x0F00..=0x109F // tibétain, birman
        | 0x1780..=0x17FF // khmer
        | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF // formes de présentation hébreu / arabe
    )
}

/// Vrai si le caractère peut être dessiné fidèlement : présent dans la police et sans assemblage.
fn can_draw(face: &ttf_parser::Face<'_>, c: char) -> bool {
    !needs_shaping(c) && face.glyph_index(c).is_some()
}

/// Nombre de caractères que la police intégrée ne sait pas dessiner (arabe, chinois, hindi…).
/// À 0, le PDF produit est fidèle ; sinon l'appelant peut préférer une autre voie (impression).
pub fn count_unsupported(title: &str, output: &Output) -> usize {
    let Ok(face) = ttf_parser::Face::parse(REGULAR, 0) else {
        return usize::MAX;
    };
    let count = |text: &str| sanitize(text, |c| can_draw(&face, c)).1;
    let mut total = count(title) + count(&output.text);
    for entry in &output.table {
        total += count(&entry.label) + count(&entry.value);
    }
    if let Some(grid) = &output.printable_grid() {
        total += grid.columns.iter().map(|c| count(c)).sum::<usize>();
        total += grid
            .rows
            .iter()
            .flatten()
            .map(|cell| count(cell))
            .sum::<usize>();
    }
    total
}

/// Fabrique le PDF. `generated_at` est la date affichée sous le titre (déjà mise en forme).
pub fn render_pdf(
    title: &str,
    generated_at: &str,
    output: &Output,
) -> Result<(Vec<u8>, Report), String> {
    let face = ttf_parser::Face::parse(REGULAR, 0)
        .map_err(|e| tf!("police illisible : {e}", "unreadable font: {e}"))?;
    let mut replaced = 0;
    let mut clean = |text: &str| {
        let (clean, count) = sanitize(text, |c| can_draw(&face, c));
        replaced += count;
        clean
    };

    let title = clean(title);
    let generated_at = clean(generated_at);
    let summary: Vec<(String, String)> = output
        .table
        .iter()
        .map(|entry| (clean(&entry.label), clean(&entry.value)))
        .collect();
    let grid = output.printable_grid().map(|grid| Grid {
        columns: grid.columns.iter().map(|c| clean(c)).collect(),
        rows: grid
            .rows
            .iter()
            .map(|row| row.iter().map(|c| clean(c)).collect())
            .collect(),
    });
    let text = clean(&output.text);

    let font = |data: &[u8]| {
        FontData::new(data.to_vec(), None).map_err(|e| tf!("police : {e}", "font: {e}"))
    };
    let family = FontFamily {
        regular: font(REGULAR)?,
        bold: font(BOLD)?,
        italic: font(REGULAR)?,
        bold_italic: font(BOLD)?,
    };
    let mut document = Document::new(family);
    // Les métadonnées PDF n'acceptent que de l'ASCII avec ce moteur : un accent y deviendrait « Ã© ».
    document.set_title(ascii_fold(&title));
    document.set_font_size(10);
    let mut decorator = SimplePageDecorator::new();
    decorator.set_margins(Margins::trbl(18, 16, 16, 16));
    decorator.set_header(|page| {
        let mut header = LinearLayout::vertical();
        header.push(
            Paragraph::new(tf!(
                "Multitool  -  page {page}",
                "Multitool  -  page {page}"
            ))
            .aligned(Alignment::Right)
            .styled(Style::new().with_font_size(8)),
        );
        header.push(Break::new(0.6));
        header
    });
    document.set_page_decorator(decorator);

    document.push(Paragraph::new(title).styled(Style::new().bold().with_font_size(18)));
    document.push(
        Paragraph::new(tf!(
            "Généré le {generated_at}",
            "Generated on {generated_at}"
        ))
        .styled(Style::new().with_font_size(9)),
    );
    document.push(Break::new(1.2));

    if !summary.is_empty() {
        let mut table = TableLayout::new(vec![2, 5]);
        for (label, value) in &summary {
            table
                .row()
                .element(
                    Paragraph::new(label.as_str())
                        .styled(Style::new().bold())
                        .padded(Margins::vh(0.8, 1)),
                )
                .element(Paragraph::new(value.as_str()).padded(Margins::vh(0.8, 1)))
                .push()
                .map_err(|e| tf!("tableau : {e}", "table: {e}"))?;
        }
        document.push(table);
        document.push(Break::new(1.2));
    }

    if let Some(grid) = grid.filter(|g| !g.columns.is_empty()) {
        document.push(grid_table(&grid)?);
        document.push(Break::new(1.2));
    }

    for line in text.lines() {
        if line.trim().is_empty() {
            document.push(Break::new(0.8));
        } else {
            document.push(Paragraph::new(line));
        }
    }

    let mut bytes = Vec::new();
    document
        .render(&mut bytes)
        .map_err(|e| tf!("création du PDF : {e}", "PDF creation: {e}"))?;
    Ok((bytes, Report { replaced }))
}

/// Tableau à colonnes : largeurs proportionnelles au contenu (bornées), cadre fin, en-tête en gras.
fn grid_table(grid: &Grid) -> Result<TableLayout, String> {
    let weights: Vec<usize> = (0..grid.columns.len())
        .map(|column| {
            let longest = grid
                .rows
                .iter()
                .filter_map(|row| row.get(column))
                .map(|cell| cell.chars().count())
                .chain(std::iter::once(grid.columns[column].chars().count()))
                .max()
                .unwrap_or(1);
            longest.clamp(4, 40)
        })
        .collect();
    let mut table = TableLayout::new(weights);
    table.set_cell_decorator(FrameCellDecorator::new(true, true, false));
    let mut header = table.row();
    for column in &grid.columns {
        header = header.element(
            Paragraph::new(column.as_str())
                .styled(Style::new().bold())
                .padded(Margins::vh(1, 1.5)),
        );
    }
    header
        .push()
        .map_err(|e| tf!("tableau : {e}", "table: {e}"))?;
    for row in &grid.rows {
        let mut line = table.row();
        for cell in row {
            line = line.element(Paragraph::new(cell.as_str()).padded(Margins::vh(0.8, 1.5)));
        }
        line.push()
            .map_err(|e| tf!("tableau : {e}", "table: {e}"))?;
    }
    Ok(table)
}

/// Texte sans accents pour les métadonnées du PDF (« réseau » → « reseau »).
fn ascii_fold(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'à' | 'â' | 'ä' | 'á' | 'ã' | 'å' => 'a',
            'À' | 'Â' | 'Ä' | 'Á' | 'Ã' | 'Å' => 'A',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'É' | 'È' | 'Ê' | 'Ë' => 'E',
            'î' | 'ï' | 'í' | 'ì' => 'i',
            'Î' | 'Ï' | 'Í' | 'Ì' => 'I',
            'ô' | 'ö' | 'ó' | 'ò' | 'õ' => 'o',
            'Ô' | 'Ö' | 'Ó' | 'Ò' | 'Õ' => 'O',
            'ù' | 'û' | 'ü' | 'ú' => 'u',
            'Ù' | 'Û' | 'Ü' | 'Ú' => 'U',
            'ç' => 'c',
            'Ç' => 'C',
            'ñ' => 'n',
            'ÿ' => 'y',
            c if c.is_ascii() => c,
            _ => '?',
        })
        .collect()
}

/// Retire les caractères de contrôle, remplace les tabulations par des espaces et les caractères
/// absents de la police par « ? ». Renvoie le texte nettoyé et le nombre de remplacements.
fn sanitize(text: &str, has_glyph: impl Fn(char) -> bool) -> (String, usize) {
    let mut clean = String::with_capacity(text.len());
    let mut replaced = 0;
    for c in text.chars() {
        match c {
            '\n' => clean.push('\n'),
            '\t' => clean.push_str("    "),
            '\r' => {}
            c if c.is_control() => {}
            c if has_glyph(c) => clean.push(c),
            // Joints sans largeur : invisibles, inutile de les signaler.
            '\u{200b}'..='\u{200f}' | '\u{2060}' | '\u{feff}' => {}
            _ => {
                clean.push('?');
                replaced += 1;
            }
        }
    }
    (clean, replaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svg_groups_runs_of_modules_and_adds_the_quiet_zone() {
        let modules = vec![
            vec![true, true, false],
            vec![false, true, false],
            vec![true, false, true],
        ];
        let matrix = multitool_core::Matrix::from_modules(&modules, "Code <test> & \"essai\"");
        let svg = render_svg(&Output::text("").with_matrix(matrix)).unwrap();
        assert!(
            svg.contains("viewBox=\"0 0 11 11\""),
            "3 modules + 2 marges de 4"
        );
        assert!(
            svg.contains("M4 4h2v1h-2zM5 5h1v1h-1zM4 6h1v1h-1zM6 6h1v1h-1z"),
            "{svg}"
        );
        assert!(svg.contains("<title>Code &lt;test&gt; &amp; &quot;essai&quot;</title>"));
        assert!(svg.contains("fill=\"#fff\"") && svg.starts_with("<?xml"));
        assert!(render_svg(&Output::text("sans image"))
            .unwrap_err()
            .contains("QR code"));
    }

    #[test]
    fn sanitize_replaces_what_the_font_cannot_draw() {
        let only_ascii = |c: char| c.is_ascii();
        assert_eq!(sanitize("abc é 漢", only_ascii), ("abc ? ?".to_string(), 2));
        assert_eq!(
            sanitize("a\tb\r\nc\u{7}\u{200b}", only_ascii),
            ("a    b\nc".to_string(), 0)
        );
    }

    #[test]
    fn the_bundled_font_covers_french_greek_and_cyrillic_but_not_cjk() {
        let face = ttf_parser::Face::parse(REGULAR, 0).unwrap();
        let covered = |text: &str| text.chars().all(|c| face.glyph_index(c).is_some());
        assert!(covered("àâçéèêëîïôùûüÿœæ ÀÉÈÇŒ « » ’ … € → ★ ☺"));
        assert!(covered("Привет мир Γειά σου κόσμε"));
        assert!(!covered("漢字"));
    }

    #[test]
    fn an_empty_result_still_gives_a_valid_pdf() {
        let (bytes, report) = render_pdf("Vide", "24/11/2026", &Output::default()).unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        assert_eq!(report.replaced, 0);
    }

    #[test]
    fn metadata_titles_are_plain_ascii() {
        assert_eq!(
            ascii_fold("Multitool : Scanner de réseau"),
            "Multitool : Scanner de reseau"
        );
        assert_eq!(ascii_fold("Ça ÉCRIT à l'œil"), "Ca ECRIT a l'?il");
    }

    #[test]
    fn coverage_counts_only_what_the_font_cannot_draw() {
        let french = Output::table(vec![("Durée", "12,9 s"), ("Café", "été à Zürich Ω Я")])
            .with_text("Texte accentué : œ € « »");
        assert_eq!(
            count_unsupported("Multitool : Scanner de réseau", &french),
            0
        );
        // L'arabe a des glyphes dans la police mais exige l'assemblage des lettres : non gérée.
        let arabic = Output::text("مرحبا 你好");
        assert_eq!(count_unsupported("Traducteur", &arabic), 7);
        for text in [
            "שלום",
            "नमस्ते",
            "สวัสดี",
            "ជំរាបសួរ",
            "မင်္ဂလာပါ",
            "こんにちは",
            "안녕",
        ] {
            assert!(count_unsupported("x", &Output::text(text)) > 0, "{text}");
        }
        for text in [
            "Привет",
            "Γειά σου",
            "Բարեւ",
            "გამარჯობა",
            "Zażółć gęślą jaźń",
            "Ünïcödé ŝ ǧ",
        ] {
            assert_eq!(count_unsupported("x", &Output::text(text)), 0, "{text}");
        }
        let mut grid = Grid::new(&["IP", "Nom"]);
        grid.push(vec!["10.0.0.1".into(), "漢".into()]);
        assert_eq!(
            count_unsupported("x", &Output::default().with_grid(grid)),
            1
        );
    }
}

#[cfg(test)]
mod export_formats_tests {
    use super::*;
    use multitool_core::{Grid, Output};

    fn sample() -> Output {
        let mut grid = Grid::new(&["Nom", "Détail"]);
        grid.push(vec!["a;b".into(), "il dit \"oui\"".into()]);
        grid.push(vec!["=CMD()".into(), "-12".into()]);
        Output::table(vec![("Machine", "PC-1")]).with_grid(grid)
    }

    #[test]
    fn csv_escapes_and_blocks_formulas() {
        let csv = render_csv(&sample());
        assert!(csv.starts_with('\u{feff}'), "BOM pour Excel");
        assert!(csv.contains("Élément;Valeur\r\nMachine;PC-1"));
        assert!(
            csv.contains("\"a;b\";\"il dit \"\"oui\"\"\""),
            "séparateur et guillemets protégés : {csv}"
        );
        assert!(
            csv.contains("'=CMD();-12"),
            "formule neutralisée, nombre négatif conservé : {csv}"
        );
    }

    #[test]
    fn csv_of_plain_text_has_one_line_per_row() {
        let csv = render_csv(&Output::text("un\ndeux"));
        assert!(csv.contains("Texte\r\nun\r\ndeux"));
    }

    #[test]
    fn json_rows_are_objects() {
        let json = render_json("Test", "now", "1.0", &sample()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["outil"], "Test");
        assert_eq!(value["resultat"]["tableau"][0]["valeur"], "PC-1");
        assert_eq!(value["resultat"]["grille"]["lignes"][1]["Nom"], "=CMD()");
    }
}
