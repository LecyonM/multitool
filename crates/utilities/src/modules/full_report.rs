//! « Rapport complet de diagnostic » : enchaîne en un clic les contrôles de la machine et du réseau
//! (diagnostic de connexion, adresse publique et position, DNS, latence, fiche de la machine, audit de sécurité,
//! ports en écoute, voisins du réseau) et les réunit dans **un seul résultat**, exportable en PDF pour le support.
//!
//! Le rapport ne refait aucun calcul : il appelle les autres utilitaires avec leurs réglages par défaut les plus
//! légers (pas de test de débit, pas de scan). Si une section échoue (pas d'internet, droits manquants), elle est
//! signalée « non disponible » et les autres continuent.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use super::arp_neighbors::ArpNeighbors;
use super::ip_geolocation::IpGeolocation;
use super::listening_ports::ListeningPorts;
use super::machine_info::MachineInfo;
use super::network_diagnostics::connection_info::ConnectionInfo;
use super::network_diagnostics::diagnosis::NetworkDiagnosis;
use super::network_diagnostics::dns_test::DnsTest;
use super::network_diagnostics::latency::LatencyTest;
use super::security_audit;

/// Enregistre l'utilitaire dans le registre.
pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(FullReport));
}

/// Utilitaire « Rapport complet de diagnostic ».
pub struct FullReport;

/// Nombre maximal de lignes d'un tableau recopiées dans le détail (le reste est résumé).
const MAX_GRID_ROWS: usize = 25;

/// Façon d'obtenir une section : reçoit le site de référence et renvoie le résultat de l'outil appelé.
type Runner = Box<dyn Fn(&str) -> Result<Output, UtilityError>>;

/// Une section du rapport : son titre et la façon de l'obtenir.
struct Section {
    title: &'static str,
    run: Runner,
    /// Libellés (en minuscules) à citer en priorité dans le récapitulatif, du plus important au moins important.
    keys: &'static [&'static str],
    /// Si le résultat est un tableau : ce que compte une ligne (« port »…). Vide = on cite plutôt le texte.
    unit: &'static str,
}

/// Les sections, dans l'ordre d'affichage. Les `keys` sont des fragments de libellés en minuscules, dans les deux langues
/// (les libellés des autres outils suivent la langue courante). `site` est le site de référence pour les tests réseau.
fn sections() -> Vec<Section> {
    /// Prépare l'exécution d'un outil avec ses réglages, pour la lancer plus tard dans le rapport.
    fn run_utility(utility: impl Utility + 'static, input: Input) -> Runner {
        Box::new(move |_| utility.run(&input))
    }
    vec![
        Section {
            title: tr("Diagnostic de la connexion", "Connection diagnosis"),
            run: Box::new(|site| NetworkDiagnosis.run(&Input::new().with("site", site))),
            keys: &["conclusion", "verdict"],
            unit: "",
        },
        Section {
            title: tr("Cartes réseau et adresse publique", "Network cards and public address"),
            run: run_utility(ConnectionInfo, Input::new().with("public_ip", true)),
            keys: &["adresse publique", "public address"],
            unit: "",
        },
        Section {
            title: tr("Position de l'adresse publique", "Location of the public address"),
            run: run_utility(IpGeolocation, Input::new().with("ip", "")),
            keys: &["pays", "ville (approximative)", "country", "city (approximate)"],
            unit: "",
        },
        Section {
            title: tr("Serveurs DNS", "DNS servers"),
            run: Box::new(|site| DnsTest.run(&Input::new().with("name", site).with("system", true))),
            keys: &["verdict", "conclusion"],
            unit: "",
        },
        Section {
            title: tr("Latence", "Latency"),
            run: run_utility(LatencyTest, Input::new().with("count", 5)),
            keys: &["verdict"],
            unit: "",
        },
        Section {
            title: tr("Fiche de la machine", "Machine sheet"),
            run: run_utility(MachineInfo, Input::new()),
            keys: &["système", "processeur", "system", "processor"],
            unit: "",
        },
        Section {
            title: tr("Audit de sécurité", "Security audit"),
            run: Box::new(|_| Ok(security_audit::default_report())),
            keys: &["score de sécurité", "security score"],
            unit: "",
        },
        Section {
            title: tr("Ports en écoute", "Listening ports"),
            run: run_utility(ListeningPorts, Input::new()),
            keys: &[],
            unit: tr("port(s) en écoute", "listening port(s)"),
        },
        Section {
            title: tr("Voisins du réseau local", "Local network neighbors"),
            run: run_utility(ArpNeighbors, Input::new()),
            keys: &[],
            unit: tr("appareil(s) voisin(s)", "neighboring device(s)"),
        },
    ]
}

impl Utility for FullReport {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "full_report",
            tr("Rapport complet de diagnostic", "Full diagnostic report"),
            tr("Enchaîne en un clic le diagnostic de connexion, l'adresse publique et sa position, le DNS, la latence, la fiche de la machine, l'audit de sécurité, les ports en écoute et les voisins du réseau, puis réunit tout dans un seul rapport exportable en PDF pour le support.", "Chains the connection diagnosis, the public address and its location, DNS, latency, the machine sheet, the security audit, the listening ports and the network neighbors in one click, then gathers everything into a single report that can be exported as PDF for support."),
            "Réseau",
        )
        .order(1)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::text("site", tr("Site de référence pour les tests", "Reference site for the tests"))
            .default_value(json!("www.wikipedia.org"))
            .placeholder(tr("exemple.com", "example.com"))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let site = input.string("site");
        let site = if site.trim().is_empty() { "www.wikipedia.org".to_string() } else { site.trim().to_string() };
        let sections = sections();
        let total = sections.len() as f64;
        let mut results = Vec::new();
        for (index, section) in sections.iter().enumerate() {
            progress(ProgressUpdate::new(index as f64 / total, format!("{}…", section.title)));
            results.push((section.title, section.keys, section.unit, (section.run)(&site)));
        }
        Ok(assemble(&results))
    }
}

/// Phrase d'un résultat pour le récapitulatif : d'abord une ligne du tableau dont le libellé figure dans `keys`
/// (dans l'ordre des `keys`), puis le nombre de lignes du tableau (avec son `unit`), puis la première ligne de texte,
/// puis la première ligne du récapitulatif.
pub fn headline(output: &Output, keys: &[&str], unit: &str) -> String {
    for key in keys {
        if let Some(entry) = output.table.iter().find(|e| e.label.to_lowercase().contains(key)) {
            return tf!("{} : {}", "{}: {}", entry.label, entry.value);
        }
    }
    if let (Some(grid), false) = (&output.grid, unit.is_empty()) {
        return format!("{} {unit}", grid.rows.len());
    }
    if let Some(line) = output.text.lines().map(str::trim).find(|l| !l.is_empty()) {
        return line.chars().take(160).collect();
    }
    if let Some(entry) = output.table.first() {
        return tf!("{} : {}", "{}: {}", entry.label, entry.value);
    }
    if let Some(grid) = &output.grid {
        return tf!("{} ligne(s)", "{} line(s)", grid.rows.len());
    }
    tr("Aucune donnée", "No data").to_string()
}

/// Recopie un résultat en texte lisible : texte libre, lignes « libellé : valeur », puis tableau (tronqué).
pub fn flatten(output: &Output) -> String {
    let mut out = String::new();
    if !output.text.trim().is_empty() {
        out.push_str(output.text.trim());
        out.push('\n');
    }
    for entry in &output.table {
        out.push_str(&tf!("{} : {}\n", "{}: {}\n", entry.label, entry.value));
    }
    if let Some(grid) = &output.grid {
        out.push_str(&format!("[{}]\n", grid.columns.join(" | ")));
        for row in grid.rows.iter().take(MAX_GRID_ROWS) {
            out.push_str(&row.join(" | "));
            out.push('\n');
        }
        if grid.rows.len() > MAX_GRID_ROWS {
            out.push_str(&tf!("… et {} autre(s) ligne(s) (voir l'outil concerné).\n", "… and {} more line(s) (see the tool concerned).\n", grid.rows.len() - MAX_GRID_ROWS));
        }
    }
    out
}

/// Assemble le rapport : un récapitulatif (une ligne par section) puis le détail de chacune.
/// Chaque élément : titre, libellés à citer, unité des lignes, résultat.
type Done<'a> = (&'a str, &'a [&'a str], &'a str, Result<Output, UtilityError>);

/// Assemble le rapport complet : une ligne de synthèse par section (ou « non disponible » avec la raison) et le détail de chaque section en texte.
fn assemble(results: &[Done]) -> Output {
    let mut summary = Vec::new();
    let mut detail = String::new();
    let mut failed = 0;
    for (title, keys, unit, result) in results {
        detail.push_str(&format!("=== {title} ===\n"));
        match result {
            Ok(output) => {
                summary.push((title.to_string(), headline(output, keys, unit)));
                detail.push_str(&flatten(output));
            }
            Err(error) => {
                failed += 1;
                summary.push((title.to_string(), tf!("non disponible ({error})", "not available ({error})")));
                detail.push_str(&tf!("Non disponible : {error}\n", "Not available: {error}\n"));
            }
        }
        detail.push('\n');
    }
    let mut table = vec![(tr("Sections", "Sections").to_string(), tf!("{} réalisée(s) sur {}", "{} completed out of {}", results.len() - failed, results.len()))];
    table.extend(summary);
    Output::table(table).with_text(detail.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use multitool_core::Grid;

    fn sample_grid(rows: usize) -> Output {
        let mut grid = Grid::new(&["A", "B"]);
        for i in 0..rows {
            grid.push(vec![i.to_string(), "x".into()]);
        }
        Output::text("").with_grid(grid)
    }

    #[test]
    fn the_headline_prefers_a_verdict_then_text_then_the_table() {
        let verdict = Output::table(vec![("Débit", "10"), ("Conclusion", "Tout va bien")]).with_text("Détails");
        assert_eq!(headline(&verdict, &["conclusion"], ""), "Conclusion : Tout va bien");
        assert_eq!(headline(&Output::text("\n  Première ligne\nSeconde"), &[], ""), "Première ligne");
        assert_eq!(headline(&Output::table(vec![("Système", "Linux")]), &[], ""), "Système : Linux");
        assert_eq!(headline(&sample_grid(3), &[], ""), "3 ligne(s)");
        assert_eq!(headline(&sample_grid(3), &[], "port(s) en écoute"), "3 port(s) en écoute");
        assert_eq!(headline(&Output::text(""), &[], ""), "Aucune donnée");
        // L'ordre des libellés prioritaires compte.
        let both = Output::table(vec![("Ville", "Paris"), ("Pays", "France")]);
        assert_eq!(headline(&both, &["pays", "ville"], ""), "Pays : France");
    }

    #[test]
    fn a_long_grid_is_cut_with_a_note() {
        let text = flatten(&sample_grid(40));
        assert!(text.contains("[A | B]"));
        assert!(text.contains("24 | x") && !text.contains("25 | x"));
        assert!(text.contains("15 autre(s) ligne(s)"));
    }

    #[test]
    fn a_failed_section_is_reported_and_does_not_stop_the_others() {
        let results = vec![
            ("Réseau", &["conclusion"][..], "", Ok(Output::table(vec![("Conclusion", "OK")]))),
            ("DNS", &[][..], "", Err(UtilityError::Failed("pas d'internet".into()))),
        ];
        let report = assemble(&results);
        assert_eq!(report.table[0].value, "1 réalisée(s) sur 2");
        assert_eq!(report.table[1].value, "Conclusion : OK");
        assert!(report.table[2].value.contains("non disponible (pas d'internet)"));
        assert!(report.text.contains("=== DNS ===\nNon disponible : pas d'internet"));
    }

    #[test]
    fn every_section_is_listed_once_with_a_title() {
        let titles: Vec<&str> = sections().iter().map(|s| s.title).collect();
        assert_eq!(titles.len(), 9);
        let mut unique = titles.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), titles.len());
    }
}
