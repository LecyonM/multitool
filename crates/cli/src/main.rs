//! `multitool-cli` : tous les utilitaires de Multitool en ligne de commande, pour les scripts et les tâches planifiées.
//!
//! ```text
//! multitool-cli list [--json]                       liste des outils
//! multitool-cli info <outil>                        champs d'un outil, avec leurs valeurs par défaut
//! multitool-cli run <outil> [--champ valeur …]      exécute un outil
//!     --format text|json|csv|svg   (défaut : text ; svg : image d'un QR code)      --quiet : pas d'avancement sur stderr
//! ```
//!
//! Codes de sortie : 0 réussite, 1 l'outil a échoué, 2 erreur d'utilisation (outil ou champ inconnu, valeur invalide).
//! Les outils « en direct » (capture, ping continu…) et ceux qui demandent des droits d'administrateur restent dans l'application.

use std::io::{BufRead, Write};

use multitool_core::{Field, FieldKind, Input, Output, ProgressUpdate, Registry};
use serde_json::{json, Value};

/// Version affichée par `--version` (celle de tout le projet).
const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
Multitool en ligne de commande

Utilisation :
  multitool-cli list [--json]                      liste des outils
  multitool-cli info <outil>                       champs d'un outil et valeurs par défaut
  multitool-cli run <outil> [--champ valeur ...]   exécute un outil
      --format text|json|csv|svg  format de sortie (défaut : text ; svg : outils qui produisent une image, comme le QR code)
      --quiet                   n'affiche pas l'avancement (stderr)
  multitool-cli --version

Cases à cocher : --champ (cochée) ou --champ=false. Champ secret (mot de passe) : --champ - lit la valeur sur l'entrée standard.
Codes de sortie : 0 réussite, 1 échec de l'outil, 2 erreur d'utilisation.";

/// Point d'entrée : lit les arguments, exécute la commande et termine avec son code de sortie.
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let registry = multitool_utilities::registry();
    let stdin = std::io::stdin();
    let code = execute(
        &args,
        &registry,
        &mut stdin.lock(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    std::process::exit(code);
}

/// Cœur du programme, séparé de `main` pour être testé : flux d'entrée et de sortie injectés, renvoie le code de sortie.
pub fn execute(
    args: &[String],
    registry: &Registry,
    stdin: &mut dyn BufRead,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let Some(command) = args.first().map(String::as_str) else {
        let _ = writeln!(err, "{USAGE}");
        return 2;
    };
    match command {
        "list" => list(registry, &args[1..], out),
        "info" => match args.get(1) {
            Some(id) => info(registry, id, out, err),
            None => usage_error(err, "Précisez l'outil : multitool-cli info <outil>"),
        },
        "run" => match args.get(1) {
            Some(id) => run(registry, id, &args[2..], stdin, out, err),
            None => usage_error(err, "Précisez l'outil : multitool-cli run <outil>"),
        },
        "--version" | "-V" => {
            let _ = writeln!(out, "multitool-cli {VERSION}");
            0
        }
        "--help" | "-h" | "help" => {
            let _ = writeln!(out, "{USAGE}");
            0
        }
        other => usage_error(
            err,
            &format!("Commande inconnue : « {other} ». Essayez --help."),
        ),
    }
}

/// Affiche un message d'usage sur la sortie d'erreur et renvoie le code 2.
fn usage_error(err: &mut dyn Write, message: &str) -> i32 {
    let _ = writeln!(err, "{message}");
    2
}

/// Commande `list` : liste les outils (en JSON avec `--json`).
fn list(registry: &Registry, args: &[String], out: &mut dyn Write) -> i32 {
    let descriptors = registry.descriptors();
    if args.iter().any(|a| a == "--json") {
        let tools: Vec<Value> = descriptors
            .iter()
            .map(|d| json!({"id": d.info.id, "nom": d.info.name, "famille": d.info.category, "description": d.info.description, "en_direct": d.info.live}))
            .collect();
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&tools).unwrap_or_default()
        );
    } else {
        let width = descriptors
            .iter()
            .map(|d| d.info.id.len())
            .max()
            .unwrap_or(0);
        for d in &descriptors {
            let live = if d.info.live {
                " (application seulement)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "{:<width$}  {:<9} {}{live}",
                d.info.id, d.info.category, d.info.name
            );
        }
    }
    0
}

fn info(registry: &Registry, id: &str, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(d) = registry.descriptors().into_iter().find(|d| d.info.id == id) else {
        return usage_error(err, &unknown_tool(registry, id));
    };
    let _ = writeln!(
        out,
        "{} ({}) — {}\n{}\n",
        d.info.name, d.info.id, d.info.category, d.info.description
    );
    if d.fields.is_empty() {
        let _ = writeln!(out, "Aucun champ.");
    }
    for f in &d.fields {
        let default = f
            .default
            .as_ref()
            .map(|v| format!(" [défaut : {}]", value_text(v)))
            .unwrap_or_default();
        let need = if f.required && f.default.is_none() {
            " (obligatoire)"
        } else {
            ""
        };
        let _ = writeln!(out, "  --{:<14} {}{need}{default}", f.id, field_help(f));
    }
    0
}

/// Libellé du champ suivi de son type de valeur.
fn field_help(field: &Field) -> String {
    let kind = match &field.kind {
        FieldKind::Number { .. } => "nombre",
        FieldKind::Checkbox => "case à cocher",
        FieldKind::Select { options } => {
            return format!(
                "{} — {}",
                field.label,
                options
                    .iter()
                    .map(|o| o.value.as_str())
                    .collect::<Vec<_>>()
                    .join(" | ")
            )
        }
        FieldKind::Secret => "secret, « - » = entrée standard",
        FieldKind::Folder => "dossier",
        FieldKind::File => "fichier",
        FieldKind::Text | FieldKind::TextArea => "texte",
    };
    format!("{} — {kind}", field.label)
}

/// Valeur affichée comme texte (une chaîne sans guillemets, le reste en JSON).
fn value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Message pour un outil inconnu, avec les identifiants proches s'il y en a.
fn unknown_tool(registry: &Registry, id: &str) -> String {
    let close: Vec<String> = registry
        .descriptors()
        .into_iter()
        .map(|d| d.info.id)
        .filter(|known| known.contains(id) || id.contains(known.as_str()))
        .collect();
    if close.is_empty() {
        format!("Outil inconnu : « {id} ». `multitool-cli list` donne la liste.")
    } else {
        format!(
            "Outil inconnu : « {id} ». Vouliez-vous dire : {} ?",
            close.join(", ")
        )
    }
}

/// Options de `run`.
#[derive(Debug, PartialEq)]
struct RunOptions {
    format: Format,
    quiet: bool,
    /// Valeurs brutes `(champ, valeur)` ; `None` = option sans valeur (case à cocher).
    values: Vec<(String, Option<String>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Json,
    Csv,
    Svg,
}

/// Lit `--champ valeur`, `--champ=valeur` et `--champ` (case à cocher, sans valeur) ; refuse un champ que l'outil n'a pas.
fn parse_options(args: &[String], fields: &[Field]) -> Result<RunOptions, String> {
    let mut options = RunOptions {
        format: Format::Text,
        quiet: false,
        values: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let Some(body) = args[i].strip_prefix("--") else {
            return Err(format!(
                "Argument inattendu : « {} ». Les champs s'écrivent --nom valeur.",
                args[i]
            ));
        };
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (body.to_string(), None),
        };
        i += 1;
        let field = fields.iter().find(|f| f.id == name);
        if field.is_none() && name != "format" && name != "quiet" {
            return Err(unknown_field(&name, fields));
        }
        let takes_value = field.is_some_and(|f| !matches!(f.kind, FieldKind::Checkbox));
        let value = match inline {
            Some(v) => Some(v),
            None if takes_value || name == "format" => {
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("--{name} attend une valeur."))?;
                i += 1;
                Some(v.clone())
            }
            None => None,
        };
        match (name.as_str(), value) {
            ("quiet", _) => options.quiet = true,
            ("format", Some(v)) => {
                options.format = match v.as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    "csv" => Format::Csv,
                    "svg" => Format::Svg,
                    _ => {
                        return Err(format!(
                            "Format inconnu : « {v} » (text, json, csv ou svg)."
                        ))
                    }
                }
            }
            (_, value) => options.values.push((name, value)),
        }
    }
    Ok(options)
}

/// Convertit les valeurs de la ligne de commande en saisie d'outil, selon le type de chaque champ ; complète avec les valeurs par défaut.
fn build_input(
    fields: &[Field],
    values: &[(String, Option<String>)],
    stdin: &mut dyn BufRead,
) -> Result<Input, String> {
    let mut input = Input::new();
    for (name, raw) in values {
        let field = fields
            .iter()
            .find(|f| &f.id == name)
            .ok_or_else(|| unknown_field(name, fields))?;
        let value = match &field.kind {
            FieldKind::Checkbox => match raw.as_deref() {
                None | Some("true" | "oui" | "1") => json!(true),
                Some("false" | "non" | "0") => json!(false),
                Some(other) => {
                    return Err(format!(
                        "--{name} : « {other} » n'est pas oui/non (true ou false)."
                    ))
                }
            },
            FieldKind::Number { .. } => {
                let text = raw
                    .as_deref()
                    .ok_or_else(|| format!("--{name} attend un nombre."))?;
                let number: f64 = text
                    .trim()
                    .replace(',', ".")
                    .parse()
                    .map_err(|_| format!("--{name} : « {text} » n'est pas un nombre."))?;
                json!(number)
            }
            FieldKind::Select { options } => {
                let text = raw
                    .as_deref()
                    .ok_or_else(|| format!("--{name} attend une valeur."))?;
                if !options.iter().any(|o| o.value == text) {
                    return Err(format!(
                        "--{name} : « {text} » n'est pas un choix valide ({}).",
                        options
                            .iter()
                            .map(|o| o.value.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                json!(text)
            }
            FieldKind::Secret => match raw.as_deref() {
                Some("-") => {
                    let mut line = String::new();
                    stdin
                        .read_line(&mut line)
                        .map_err(|e| format!("Lecture de l'entrée standard impossible : {e}"))?;
                    json!(line.trim_end_matches(['\r', '\n']))
                }
                Some(text) => json!(text),
                None => {
                    return Err(format!(
                        "--{name} attend une valeur (ou « - » pour la lire sur l'entrée standard)."
                    ))
                }
            },
            _ => json!(raw
                .as_deref()
                .ok_or_else(|| format!("--{name} attend une valeur."))?),
        };
        input.0.insert(name.clone(), value);
    }
    for field in fields {
        if !input.0.contains_key(&field.id) {
            if let Some(default) = &field.default {
                input.0.insert(field.id.clone(), default.clone());
            } else if field.required && !matches!(field.kind, FieldKind::Checkbox) {
                return Err(format!("Il manque --{} ({}).", field.id, field.label));
            }
        }
    }
    Ok(input)
}

/// Message pour une option inconnue, avec la liste des options de cet outil.
fn unknown_field(name: &str, fields: &[Field]) -> String {
    let known: Vec<String> = fields
        .iter()
        .map(|f| format!("--{}", f.id))
        .chain(["--format".into(), "--quiet".into()])
        .collect();
    format!(
        "Champ inconnu : « --{name} ». Options de cet outil : {}.",
        known.join(", ")
    )
}

fn run(
    registry: &Registry,
    id: &str,
    args: &[String],
    stdin: &mut dyn BufRead,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let Some(descriptor) = registry.descriptors().into_iter().find(|d| d.info.id == id) else {
        return usage_error(err, &unknown_tool(registry, id));
    };
    if descriptor.info.live {
        return usage_error(
            err,
            &format!(
                "« {} » est un outil en direct : il se lance depuis l'application.",
                descriptor.info.name
            ),
        );
    }
    let fields = descriptor.fields;
    let options = match parse_options(args, &fields) {
        Ok(options) => options,
        Err(message) => return usage_error(err, &message),
    };
    let input = match build_input(&fields, &options.values, stdin) {
        Ok(input) => input,
        Err(message) => return usage_error(err, &message),
    };
    if let Some(reason) = registry.elevation_needed(id, &input) {
        let _ = writeln!(err, "Cette action demande des droits d'administrateur ({reason}) : relancez ce terminal en administrateur.");
        return 1;
    }
    let quiet = options.quiet;
    let result = registry.run_with_progress(id, &input, &|update: ProgressUpdate| {
        if !quiet {
            let percent = update
                .fraction
                .map_or(String::new(), |f| format!("{:>3.0} % ", f * 100.0));
            eprintln!("{percent}{}", update.message);
        }
    });
    match result {
        Ok(output) => {
            let rendered = match options.format {
                Format::Text => Ok(render_text(&output)),
                Format::Csv => Ok(multitool_export::render_csv(&output)),
                Format::Svg => multitool_export::render_svg(&output),
                Format::Json => multitool_export::render_json(
                    &descriptor.info.name,
                    &iso_now(),
                    VERSION,
                    &output,
                ),
            };
            match rendered {
                Ok(text) => {
                    let _ = write!(out, "{text}");
                    if !text.ends_with('\n') {
                        let _ = writeln!(out);
                    }
                    0
                }
                Err(message) => {
                    let _ = writeln!(err, "Mise en forme impossible : {message}");
                    1
                }
            }
        }
        Err(error) => {
            let _ = writeln!(err, "{error}");
            1
        }
    }
}

/// Résultat lisible dans un terminal : récapitulatif, tableaux alignés, texte.
pub fn render_text(output: &Output) -> String {
    let mut text = String::new();
    let label_width = output
        .table
        .iter()
        .map(|e| e.label.chars().count())
        .max()
        .unwrap_or(0);
    for entry in &output.table {
        let pad = label_width - entry.label.chars().count();
        text.push_str(&format!(
            "{}{} : {}\n",
            entry.label,
            " ".repeat(pad),
            entry.value
        ));
    }
    if let Some(grid) = &output.grid {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&aligned(&grid.columns, &grid.rows));
    }
    if let Some(selection) = &output.selection {
        if !text.is_empty() {
            text.push('\n');
        }
        let rows: Vec<Vec<String>> = selection.rows.iter().map(|r| r.cells.clone()).collect();
        text.push_str(&aligned(&selection.columns, &rows));
    }
    if let Some(matrix) = &output.matrix {
        if !text.is_empty() {
            text.push('\n');
        }
        // Les caractères pleins sont les modules blancs : à lire dans un terminal à fond sombre.
        text.push_str(&matrix.to_blocks(2));
    }
    if !output.text.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&output.text);
        text.push('\n');
    }
    text
}

/// Colonnes alignées sur la cellule la plus large (au plus 60 caractères, le reste est coupé par « … »).
fn aligned(columns: &[String], rows: &[Vec<String>]) -> String {
    const MAX: usize = 60;
    let clip = |s: &str| -> String {
        let flat: String = s.chars().map(|c| if c == '\n' { ' ' } else { c }).collect();
        if flat.chars().count() > MAX {
            format!("{}…", flat.chars().take(MAX - 1).collect::<String>())
        } else {
            flat
        }
    };
    let widths: Vec<usize> = (0..columns.len())
        .map(|i| {
            std::iter::once(columns[i].as_str())
                .chain(rows.iter().filter_map(|r| r.get(i).map(String::as_str)))
                .map(|c| clip(c).chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: Vec<String>| -> String {
        let mut out = String::new();
        for (i, cell) in cells.iter().enumerate() {
            let cell = clip(cell);
            if i + 1 == cells.len() {
                out.push_str(&cell);
            } else {
                out.push_str(&format!(
                    "{cell}{}  ",
                    " ".repeat(widths[i] - cell.chars().count())
                ));
            }
        }
        out.trim_end().to_string()
    };
    let mut text = line(columns.to_vec());
    text.push('\n');
    for row in rows {
        text.push_str(&line(row.clone()));
        text.push('\n');
    }
    text
}

/// Date et heure UTC au format ISO 8601, sans dépendance de calendrier.
fn iso_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    iso_from_unix(seconds)
}

/// Date et heure UTC au format ISO 8601 (`1970-01-01T00:00:00Z`) d'un horodatage Unix.
fn iso_from_unix(seconds: u64) -> String {
    let z = (seconds / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let rest = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str], stdin: &str) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(
            &args,
            &multitool_utilities::registry(),
            &mut stdin.as_bytes(),
            &mut out,
            &mut err,
        );
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn list_and_info_describe_the_tools() {
        let (code, out, _) = cli(&["list"], "");
        assert_eq!(code, 0);
        assert!(out
            .lines()
            .any(|l| l.starts_with("subnet_calc") && l.contains("Calculateur de sous-réseaux")));
        let (_, json_out, _) = cli(&["list", "--json"], "");
        let tools: Vec<Value> = serde_json::from_str(&json_out).unwrap();
        assert!(tools.len() > 30 && tools.iter().any(|t| t["id"] == "ntp_test"));
        let (code, info, _) = cli(&["info", "subnet_calc"], "");
        assert_eq!(code, 0);
        assert!(
            info.contains("--network")
                && info.contains("[défaut : 192.168.1.10/24]")
                && info.contains("--split")
        );
    }

    #[test]
    fn a_tool_runs_in_each_format() {
        let (code, text, _) = cli(
            &["run", "subnet_calc", "--network", "10.0.0.7/24", "--quiet"],
            "",
        );
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("10.0.0.0"), "{text}");
        let (_, json_out, _) = cli(
            &[
                "run",
                "subnet_calc",
                "--network=10.0.0.7/24",
                "--format",
                "json",
            ],
            "",
        );
        let document: Value = serde_json::from_str(&json_out).unwrap();
        assert!(document["resultat"]["tableau"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()));
        assert!(document["genere_le"]
            .as_str()
            .is_some_and(|d| d.ends_with('Z')));
        let (_, csv, _) = cli(
            &[
                "run",
                "subnet_calc",
                "--network=10.0.0.7/24",
                "--format=csv",
            ],
            "",
        );
        assert!(csv.starts_with('\u{feff}') && csv.contains("Élément;Valeur"));
    }

    #[test]
    fn defaults_fill_the_missing_fields() {
        let (code, text, _) = cli(&["run", "subnet_calc"], "");
        assert_eq!(code, 0);
        assert!(text.contains("192.168.1.0"), "{text}");
    }

    #[test]
    fn usage_errors_use_exit_code_2_and_say_what_is_wrong() {
        assert_eq!(cli(&[], "").0, 2);
        assert_eq!(cli(&["nimporte"], "").0, 2);
        let (code, _, err) = cli(&["run", "subnet"], "");
        assert_eq!(code, 2);
        assert!(
            err.contains("Vouliez-vous dire") && err.contains("subnet_calc"),
            "{err}"
        );
        let (code, _, err) = cli(&["run", "subnet_calc", "--reseau", "x"], "");
        assert_eq!(code, 2);
        assert!(err.contains("--network"), "{err}");
        assert_eq!(cli(&["run", "subnet_calc", "--split", "abc"], "").0, 2);
        assert_eq!(cli(&["run", "subnet_calc", "--format", "xml"], "").0, 2);
        assert_eq!(cli(&["run", "subnet_calc", "--network"], "").0, 2);
        assert_eq!(cli(&["run", "subnet_calc", "stray"], "").0, 2);
        assert_eq!(cli(&["info"], "").0, 2);
        let (code, _, err) = cli(&["run", "ping_monitor"], "");
        assert_eq!(code, 2);
        assert!(err.contains("en direct"), "{err}");
    }

    #[test]
    fn a_failing_tool_exits_with_code_1() {
        let (code, out, err) = cli(&["run", "subnet_calc", "--network", "pas une adresse"], "");
        assert_eq!(code, 1, "{out}{err}");
        assert!(!err.is_empty());
    }

    #[test]
    fn checkboxes_numbers_selects_and_secrets_are_typed() {
        let fields = vec![
            Field::checkbox("flag", "Drapeau"),
            Field::number("n", "Nombre").optional(),
            Field::select("mode", "Mode", &[("a", "A"), ("b", "B")]).optional(),
            Field::secret("pw", "Mot de passe"),
            Field::text("name", "Nom"),
        ];
        let v = |k: &str, v: Option<&str>| (k.to_string(), v.map(ToString::to_string));
        let input = build_input(
            &fields,
            &[
                v("flag", None),
                v("n", Some("3,5")),
                v("mode", Some("b")),
                v("pw", Some("-")),
                v("name", Some("x")),
            ],
            &mut "s3cret\r\n".as_bytes(),
        )
        .unwrap();
        assert_eq!(input.0["flag"], json!(true));
        assert_eq!(input.0["n"], json!(3.5));
        assert_eq!(input.0["mode"], json!("b"));
        assert_eq!(input.0["pw"], json!("s3cret"));
        assert_eq!(
            build_input(
                &fields,
                &[
                    v("flag", Some("false")),
                    v("name", Some("x")),
                    v("pw", Some("p"))
                ],
                &mut "".as_bytes()
            )
            .unwrap()
            .0["flag"],
            json!(false)
        );
        assert!(build_input(
            &fields,
            &[v("mode", Some("z")), v("name", Some("x"))],
            &mut "".as_bytes()
        )
        .is_err());
        assert!(build_input(&fields, &[v("flag", Some("peut-être"))], &mut "".as_bytes()).is_err());
        assert!(build_input(&fields, &[], &mut "".as_bytes())
            .unwrap_err()
            .contains("Il manque"));
    }

    #[test]
    fn image_outputs_are_drawn_with_blocks_and_exported_as_svg() {
        let matrix =
            multitool_core::Matrix::from_modules(&[vec![true, false], vec![false, true]], "image");
        let output = Output::table(vec![("Taille", "2")]).with_matrix(matrix);
        let text = render_text(&output);
        // 2 modules + marge de 2 de chaque côté = 6 colonnes, 3 lignes de texte ; le centre montre les deux modules noirs.
        let drawing: Vec<&str> = text.lines().skip(1).filter(|l| !l.is_empty()).collect();
        assert_eq!(drawing.len(), 3);
        assert!(drawing.iter().all(|l| l.chars().count() == 6));
        assert_eq!(drawing[1], "██▄▀██");
        assert!(multitool_export::render_svg(&output)
            .unwrap()
            .contains("<svg"));
    }

    #[test]
    fn text_output_is_aligned_and_dates_are_iso() {
        let mut grid = multitool_core::Grid::new(&["A", "Colonne B"]);
        grid.push(vec!["court".into(), "x".into()]);
        grid.push(vec!["bien plus long".into(), "y\nz".into()]);
        let output = Output::table(vec![("Court", "1"), ("Libellé long", "2")])
            .with_grid(grid)
            .with_text("note");
        let text = render_text(&output);
        assert!(
            text.contains("Court        : 1") && text.contains("Libellé long : 2"),
            "{text}"
        );
        assert!(text.contains("A               Colonne B"), "{text}");
        assert!(text.contains("bien plus long  y z"), "{text}");
        assert!(text.trim_end().ends_with("note"));
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_from_unix(1_766_000_000), "2025-12-17T19:33:20Z");
        assert_eq!(
            cli(&["--version"], "").1.trim(),
            format!("multitool-cli {VERSION}")
        );
    }
}
