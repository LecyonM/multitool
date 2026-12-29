//! « Client SNMP » : interroge un équipement du réseau (imprimante, commutateur, routeur, NAS, borne Wi-Fi…) en **lecture seule**
//! avec SNMP v1 ou v2c : fiche de l'équipement (nom, fabricant, durée de fonctionnement, niveaux d'encre), état et trafic des interfaces,
//! parcours d'une branche (`snmpwalk`) ou lecture d'objets précis (`snmpget`).
//!
//! Seuls `GET`, `GETNEXT` et `GETBULK` sont émis : rien n'est jamais écrit sur l'équipement. SNMP v3 (authentification et chiffrement)
//! n'est pas pris en charge.
//!
//! - `ber.rs`     : l'encodage des messages (BER), lu avec contrôle des tailles ;
//! - `session.rs` : l'envoi UDP, les nouvelles tentatives, la lecture d'une branche, et un faux agent pour les essais ;
//! - `mib.rs`     : les noms d'objets et la lecture « humaine » des valeurs ;
//! - `mod.rs`     : les champs, les quatre modes et leur rapport.

mod ber;
mod mib;
mod session;

use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Registry, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use ber::{Oid, Value};
use session::{Client, Failure, Version};

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(SnmpClient));
}

pub struct SnmpClient;

/// Lignes lues au plus dans une branche (le mode « parcourir »).
const WALK_LIMIT: usize = 500;
/// Lignes lues au plus dans une table d'interfaces ou de fournitures.
const TABLE_LIMIT: usize = 20_000;
/// Objets lus au plus en une fois dans le mode « lire ».
const GET_LIMIT: usize = 60;

#[derive(Clone, Copy)]
struct Settings {
    timeout: Duration,
    retries: u32,
}

impl Utility for SnmpClient {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "snmp_client",
            tr("Client SNMP", "SNMP client"),
            tr("Interroge un équipement du réseau (imprimante, commutateur, routeur, NAS) en lecture seule : nom, fabricant, durée de fonctionnement, niveaux d'encre, état et trafic des interfaces, ou n'importe quel objet SNMP (v1 et v2c).", "Queries a network device (printer, switch, router, NAS) read-only: name, manufacturer, uptime, ink levels, interface status and traffic, or any SNMP object (v1 and v2c)."),
            "Réseau",
        )
        .order(127)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("host", tr("Équipement (nom ou adresse IP)", "Device (name or IP address)")).placeholder(tr("ex. 192.168.1.1 ou imprimante.local", "e.g. 192.168.1.1 or printer.local")),
            Field::secret("community", tr("Communauté SNMP (vide = public)", "SNMP community (empty = public)")).optional().placeholder("public"),
            Field::select("version", tr("Version de SNMP", "SNMP version"), &[("2c", tr("v2c (la plus courante)", "v2c (the most common)")), ("1", tr("v1 (anciens équipements)", "v1 (older devices)"))]).default_value(json!("2c")),
            Field::select(
                "mode",
                tr("Que lire ?", "What to read?"),
                &[
                    ("device", tr("Fiche de l'équipement (nom, fabricant, imprimante)", "Device sheet (name, manufacturer, printer)")),
                    ("interfaces", tr("Interfaces réseau (état, débit, octets, erreurs)", "Network interfaces (status, speed, bytes, errors)")),
                    ("walk", tr("Parcourir une branche (snmpwalk)", "Walk a branch (snmpwalk)")),
                    ("get", tr("Lire des objets précis (snmpget)", "Read specific objects (snmpget)")),
                ],
            )
            .default_value(json!("device")),
            Field::textarea("oid", tr("OID ou noms d'objets (modes « parcourir » et « lire »)", "OIDs or object names (“walk” and “read” modes)"))
                .optional()
                .placeholder(tr("1.3.6.1.2.1.1 ou system, ifTable… (un par ligne pour « lire », ex. sysName.0)", "1.3.6.1.2.1.1 or system, ifTable… (one per line for “read”, e.g. sysName.0)")),
            Field::number("port", tr("Port UDP de l'agent", "Agent UDP port")).optional().range(1.0, 65535.0).default_value(json!(161)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        run_with(input, Settings { timeout: Duration::from_millis(2000), retries: 1 })
    }
}

fn run_with(input: &Input, settings: Settings) -> Result<Output, UtilityError> {
    let invalid = |text: &str| UtilityError::InvalidInput(text.to_string());
    let host = input.string("host");
    let host = host.trim();
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_whitespace() || c == '/') {
        return Err(invalid(tr("Saisissez le nom ou l'adresse IP de l'équipement, par exemple 192.168.1.1.", "Enter the name or IP address of the device, for example 192.168.1.1.")));
    }
    let port = match input.number("port") {
        Some(p) if (1.0..=65535.0).contains(&p) && p.fract() == 0.0 => p as u16,
        Some(_) => return Err(invalid(tr("Le port doit être un nombre entier entre 1 et 65535 (161 par défaut).", "The port must be a whole number between 1 and 65535 (161 by default)."))),
        None => 161,
    };
    let version = if input.string("version").trim() == "1" { Version::V1 } else { Version::V2c };
    let community = match input.string("community").trim() {
        "" => "public".to_string(),
        text if text.len() <= 255 => text.to_string(),
        _ => return Err(invalid(tr("La communauté est trop longue (255 caractères au plus).", "The community is too long (255 characters at most)."))),
    };
    let mode = input.string("mode");
    // Les OID sont vérifiés avant d'ouvrir le moindre port : une faute de frappe ne coûte pas de délai d'attente.
    let oids = parse_oids(&input.string("oid"), mode.trim()).map_err(UtilityError::InvalidInput)?;
    let peer = resolve_peer(host, port).map_err(UtilityError::InvalidInput)?;
    let mut client = Client::connect(peer, version, &community, settings.timeout, settings.retries).map_err(UtilityError::Failed)?;
    let outcome = match mode.trim() {
        "interfaces" => interfaces(&mut client),
        "walk" => walk(&mut client, &oids),
        "get" => get(&mut client, &oids),
        _ => device(&mut client),
    };
    outcome
        .map(|output| {
            let text = notes(version, &output.text);
            output.with_text(text)
        })
        .map_err(|failure| UtilityError::Failed(tf!("{host} : {}", "{host}: {}", failure.explain())))
}

/// Premier résultat d'adresse (IPv4 d'abord : c'est ce que parlent presque tous les équipements SNMP).
fn resolve_peer(host: &str, port: u16) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|_| tf!("« {host} » est introuvable : vérifiez le nom ou saisissez l'adresse IP.", "“{host}” was not found: check the name or enter the IP address."))?.collect();
    addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first()).copied().ok_or_else(|| tf!("« {host} » n'a aucune adresse.", "“{host}” has no address."))
}

/// Objets demandés : un par ligne (ou séparés par des virgules) ; « parcourir » prend `system` si rien n'est saisi.
fn parse_oids(text: &str, mode: &str) -> Result<Vec<Oid>, String> {
    let wanted: Vec<&str> = text.split(['\n', ',', ';']).map(str::trim).filter(|s| !s.is_empty()).collect();
    match mode {
        "walk" => match wanted.as_slice() {
            [] => Ok(vec![mib::resolve("system")?]),
            [one] => Ok(vec![mib::resolve(one)?]),
            _ => Err(tr("Le mode « parcourir » prend une seule branche ; pour plusieurs objets, choisissez « lire des objets précis ».", "The “walk” mode takes a single branch; for several objects, choose “read specific objects”.").into()),
        },
        "get" => {
            if wanted.is_empty() {
                return Err(tr("Indiquez au moins un objet à lire, par exemple sysName.0 ou 1.3.6.1.2.1.1.5.0.", "Enter at least one object to read, for example sysName.0 or 1.3.6.1.2.1.1.5.0.").into());
            }
            if wanted.len() > GET_LIMIT {
                return Err(tf!("{GET_LIMIT} objets au plus à la fois ({} saisis).", "{GET_LIMIT} objects at most at a time ({} entered).", wanted.len()));
            }
            wanted.into_iter().map(mib::resolve).collect()
        }
        _ => Ok(Vec::new()),
    }
}

/// Remarques sous le tableau : sécurité de SNMP v1/v2c, et ce que la lecture n'a pas pu dire.
fn notes(version: Version, own: &str) -> String {
    let mut lines = vec![tf!(
        "SNMP {} n'est ni chiffré ni authentifié : la communauté circule en clair. Cet outil ne fait que lire (GET, GETNEXT, GETBULK) et n'écrit rien sur l'équipement ; SNMP v3 n'est pas pris en charge.", "SNMP {} is neither encrypted nor authenticated: the community travels in clear text. This tool only reads (GET, GETNEXT, GETBULK) and writes nothing to the device; SNMP v3 is not supported.",
        if version == Version::V1 { "v1" } else { "v2c" }
    )];
    if !own.is_empty() {
        lines.insert(0, own.to_string());
    }
    lines.join("\n\n")
}

// ───────────────────────── fiche de l'équipement ─────────────────────────

fn device(client: &mut Client) -> Result<Output, Failure> {
    let system = |name: &str| mib::lookup(name).map(|o| o.child(0)).unwrap_or_else(|| Oid(vec![1, 3]));
    let wanted = ["sysDescr", "sysObjectID", "sysUpTime", "sysContact", "sysName", "sysLocation", "sysServices", "ifNumber"];
    let answers = client.get_many(&wanted.iter().map(|n| system(n)).collect::<Vec<_>>())?;
    let read = |name: &str| answers.iter().find(|(o, _)| *o == system(name)).and_then(|(o, v)| v.as_ref().map(|v| mib::describe(o, v))).filter(|t| !t.is_empty());
    let object_id = answers.iter().find_map(|(o, v)| match v {
        Some(Value::Oid(id)) if *o == system("sysObjectID") => Some(id.clone()),
        _ => None,
    });

    let mut rows: Vec<(String, String)> = Vec::new();
    let mut add = |label: &str, value: Option<String>| {
        if let Some(value) = value {
            rows.push((label.to_string(), value));
        }
    };
    add(tr("Nom", "Name"), read("sysName"));
    add(tr("Description", "Description"), read("sysDescr"));
    add(tr("Fabricant", "Manufacturer"), object_id.as_ref().and_then(mib::vendor).map(str::to_string));
    add(tr("Rôle probable", "Probable role"), read("sysServices").map(|t| t.split_once(tr(" : ", ": ")).map_or(t.clone(), |(_, r)| r.to_string())));
    add(tr("Emplacement", "Location"), read("sysLocation"));
    add(tr("Contact", "Contact"), read("sysContact"));
    add(tr("En fonctionnement depuis", "Up since"), read("sysUpTime"));
    add(tr("Interfaces", "Interfaces"), read("ifNumber"));
    // Rubriques facultatives : un équipement qui ne les connaît pas n'est pas une erreur.
    add(tr("Matériel", "Hardware"), hardware(client));
    let supplies = printer_supplies(client);
    add(tr("Numéro de série", "Serial number"), client.walk(&mib::lookup("prtGeneralSerialNumber").unwrap_or_else(|| Oid(vec![1, 3])), 1).ok().and_then(|w| w.rows.into_iter().next()).map(|(o, v)| mib::describe(&o, &v)).filter(|t| !t.is_empty()));
    if !supplies.rows.is_empty() {
        add(tr("Pages imprimées", "Pages printed"), printed_pages(client));
    }
    let mut output = Output::table(rows);
    if !supplies.rows.is_empty() {
        output = output.with_grid(supplies);
    }
    Ok(output)
}

/// Premiers composants matériels déclarés (`hrDeviceDescr` : modèle d'imprimante, processeurs, cartes réseau).
fn hardware(client: &mut Client) -> Option<String> {
    let walk = client.walk(&mib::lookup("hrDeviceDescr")?, 6).ok()?;
    let names: Vec<String> = walk.rows.iter().map(|(o, v)| mib::describe(o, v)).filter(|t| !t.is_empty()).collect();
    (!names.is_empty()).then(|| names.join(", "))
}

fn printed_pages(client: &mut Client) -> Option<String> {
    let walk = client.walk(&mib::lookup("prtMarkerLifeCount")?, 1).ok()?;
    walk.rows.first().and_then(|(_, v)| v.number()).map(|n| n.to_string())
}

/// Niveaux d'encre, de toner et autres fournitures d'une imprimante (Printer-MIB) ; tableau vide si ce n'est pas une imprimante.
fn printer_supplies(client: &mut Client) -> Grid {
    let mut grid = Grid::new(&[tr("Fourniture", "Supply"), tr("Niveau", "Level"), tr("Détail", "Detail")]);
    // L'entrée du tableau est le parent de la colonne « description » ; chaque fourniture est repérée par les nombres qui suivent la colonne.
    let Some(base) = mib::lookup("prtMarkerSuppliesDescription").map(|o| Oid(o.0[..o.0.len() - 1].to_vec())) else { return grid };
    let Ok(walk) = client.walk(&base, 400) else { return grid };
    let mut by_index: BTreeMap<Vec<u32>, BTreeMap<u32, Value>> = BTreeMap::new();
    for (oid, value) in walk.rows {
        if let [column, key @ ..] = oid.suffix_after(&base) {
            by_index.entry(key.to_vec()).or_default().insert(*column, value);
        }
    }
    for cells in by_index.values() {
        let name = cells.get(&6).and_then(Value::bytes).map(mib::text_or_hex).unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let (level, detail) = supply_level(cells.get(&9).and_then(Value::signed), cells.get(&8).and_then(Value::signed));
        grid.push(vec![name, level, detail]);
    }
    grid
}

/// Niveau d'une fourniture : pourcentage, ou la raison pour laquelle il n'y en a pas (valeurs négatives réservées de la norme).
fn supply_level(level: Option<i64>, capacity: Option<i64>) -> (String, String) {
    match (level, capacity) {
        (Some(-3), _) => (tr("niveau correct", "level OK").into(), tr("l'imprimante dit « il en reste » sans pouvoir le mesurer", "the printer says “some left” without being able to measure it").into()),
        (Some(-2), _) | (None, _) => (tr("inconnu", "unknown").into(), tr("niveau non communiqué par l'imprimante", "level not reported by the printer").into()),
        (Some(-1), _) => (tr("autre", "other").into(), String::new()),
        (Some(0), _) => (tr("VIDE", "EMPTY").into(), tr("à remplacer", "to replace").into()),
        (Some(level), Some(max)) if max > 0 => {
            let percent = (level * 100 / max).clamp(0, 100);
            let hint = if percent <= 10 { tr("presque vide : prévoir le remplacement", "almost empty: plan the replacement") } else { "" };
            (tf!("{percent} %", "{percent} %"), hint.to_string())
        }
        (Some(level), _) => (level.to_string(), tr("capacité inconnue", "unknown capacity").into()),
    }
}

// ───────────────────────── interfaces ─────────────────────────

#[derive(Default)]
struct Interface {
    description: String,
    name: String,
    alias: String,
    kind: Option<i64>,
    speed: u64,
    admin: Option<i64>,
    oper: Option<i64>,
    received: Option<u64>,
    sent: Option<u64>,
    errors_in: Option<u64>,
    errors_out: Option<u64>,
}

impl Interface {
    fn apply(&mut self, table: &str, column: u32, value: &Value) {
        let text = || value.bytes().map(mib::text_or_hex).unwrap_or_default();
        match (table, column) {
            ("if", 2) => self.description = text(),
            ("if", 3) => self.kind = value.signed(),
            ("if", 5) => self.speed = self.speed.max(value.number().unwrap_or(0)),
            ("if", 7) => self.admin = value.signed(),
            ("if", 8) => self.oper = value.signed(),
            ("if", 10) => self.received = self.received.or(value.number()),
            ("if", 14) => self.errors_in = value.number(),
            ("if", 16) => self.sent = self.sent.or(value.number()),
            ("if", 20) => self.errors_out = value.number(),
            // ifXTable : compteurs 64 bits et débit en Mb/s, plus fiables sur les liens rapides
            ("x", 1) => self.name = text(),
            ("x", 6) => self.received = value.number(),
            ("x", 10) => self.sent = value.number(),
            ("x", 15) => self.speed = value.number().map_or(self.speed, |mbps| if mbps > 0 { mbps * 1_000_000 } else { self.speed }),
            ("x", 18) => self.alias = text(),
            _ => {}
        }
    }

    fn state(&self) -> String {
        match (self.admin, self.oper) {
            (Some(2), _) => tr("désactivée", "disabled").into(),
            (_, Some(code)) => mib::if_status(code).to_string(),
            _ => "?".into(),
        }
    }
}

/// Lit des colonnes d'une table d'interfaces (le dernier nombre de l'OID est l'indice de l'interface).
fn read_columns(client: &mut Client, entry: &Oid, table: &'static str, columns: &[u32], found: &mut BTreeMap<u32, Interface>) -> Result<(), Failure> {
    for column in columns {
        let branch = entry.child(*column);
        for (oid, value) in client.walk(&branch, TABLE_LIMIT)?.rows {
            if let [index] = oid.suffix_after(&branch) {
                found.entry(*index).or_default().apply(table, *column, &value);
            }
        }
    }
    Ok(())
}

fn interfaces(client: &mut Client) -> Result<Output, Failure> {
    let mut found: BTreeMap<u32, Interface> = BTreeMap::new();
    let entry_of = |name: &str| mib::lookup(name).map_or_else(|| Oid(vec![1, 3]), |table| table.child(1));
    // ifTable est obligatoire ; ifXTable (noms, alias, compteurs 64 bits) n'existe pas sur tous les équipements.
    read_columns(client, &entry_of("ifTable"), "if", &[2, 3, 5, 7, 8, 10, 14, 16, 20], &mut found)?;
    let _ = read_columns(client, &entry_of("ifXTable"), "x", &[1, 6, 10, 15, 18], &mut found);
    Ok(interfaces_report(&found))
}

fn interfaces_report(found: &BTreeMap<u32, Interface>) -> Output {
    let count = |predicate: &dyn Fn(&Interface) -> bool| found.values().filter(|i| predicate(i)).count();
    let up = count(&|i| i.admin != Some(2) && i.oper == Some(1));
    let disabled = count(&|i| i.admin == Some(2));
    let with_errors = count(&|i| i.errors_in.unwrap_or(0) + i.errors_out.unwrap_or(0) > 0);
    let summary = vec![
        (tr("Interfaces", "Interfaces").to_string(), found.len().to_string()),
        (tr("Actives", "Up").to_string(), up.to_string()),
        (tr("Désactivées par l'administrateur", "Disabled by the administrator").to_string(), disabled.to_string()),
        (tr("Avec des erreurs", "With errors").to_string(), with_errors.to_string()),
    ];
    let mut grid = Grid::new(&[tr("N°", "No."), tr("Nom", "Name"), tr("Alias", "Alias"), tr("Type", "Type"), tr("Vitesse", "Speed"), tr("État", "State"), tr("Reçu", "Received"), tr("Émis", "Sent"), tr("Erreurs (reçues / émises)", "Errors (received / sent)")]);
    for (index, i) in found {
        let name = if i.name.is_empty() { i.description.clone() } else { i.name.clone() };
        let counted = |n: Option<u64>| n.map_or_else(|| "—".to_string(), mib::size);
        let errors = match (i.errors_in, i.errors_out) {
            (None, None) => "—".to_string(),
            (a, b) => format!("{} / {}", a.unwrap_or(0), b.unwrap_or(0)),
        };
        let kind = i.kind.map_or_else(String::new, mib::if_type);
        grid.push(vec![index.to_string(), name, i.alias.clone(), kind, mib::speed(i.speed), i.state(), counted(i.received), counted(i.sent), errors]);
    }
    let note = if found.is_empty() { tr("Aucune interface n'a été trouvée : l'agent ne publie pas la table des interfaces à cette communauté.", "No interface was found: the agent does not publish the interface table to this community.").to_string() } else { tr("Les compteurs d'octets et d'erreurs sont cumulés depuis le démarrage de l'équipement (ou la dernière remise à zéro) ; relancez la lecture pour mesurer un débit.", "The byte and error counters are cumulative since the device started (or the last reset); run the reading again to measure a rate.").to_string() };
    Output::table(summary).with_grid(grid).with_text(note)
}

// ───────────────────────── parcourir et lire ─────────────────────────

fn objects_grid(rows: &[(Oid, Option<Value>)]) -> Grid {
    let mut grid = Grid::new(&["OID", tr("Nom", "Name"), tr("Type", "Type"), tr("Valeur", "Value")]);
    for (oid, value) in rows {
        match value {
            Some(v) => grid.push(vec![oid.to_string(), mib::name_of(oid), mib::kind_name(v).to_string(), mib::describe(oid, v)]),
            None => grid.push(vec![oid.to_string(), mib::name_of(oid), tr("Absent", "Missing").to_string(), tr("(cet objet n'existe pas sur l'équipement)", "(this object does not exist on the device)").to_string()]),
        }
    }
    grid
}

fn walk(client: &mut Client, oids: &[Oid]) -> Result<Output, Failure> {
    let root = oids.first().cloned().unwrap_or_else(|| Oid(vec![1, 3, 6, 1, 2, 1, 1]));
    let result = client.walk(&root, WALK_LIMIT)?;
    let rows: Vec<(Oid, Option<Value>)> = result.rows.into_iter().map(|(o, v)| (o, Some(v))).collect();
    let summary = vec![(tr("Branche", "Branch").to_string(), tf!("{root} ({})", "{root} ({})", mib::name_of(&root))), (tr("Lignes lues", "Lines read").to_string(), rows.len().to_string())];
    let text = if result.truncated {
        tf!("La lecture s'arrête à {WALK_LIMIT} lignes : choisissez une branche plus précise pour voir la suite.", "Reading stops at {WALK_LIMIT} lines: choose a more precise branch to see the rest.")
    } else if rows.is_empty() {
        tr("Aucun objet sous cette branche : elle n'existe pas sur cet équipement, ou cette communauté n'a pas le droit de la lire (beaucoup d'agents limitent les « vues »).", "No object under this branch: it does not exist on this device, or this community is not allowed to read it (many agents restrict the “views”).").to_string()
    } else {
        String::new()
    };
    Ok(Output::table(summary).with_grid(objects_grid(&rows)).with_text(text))
}

fn get(client: &mut Client, oids: &[Oid]) -> Result<Output, Failure> {
    let rows = client.get_many(oids)?;
    let missing = rows.iter().filter(|(_, v)| v.is_none()).count();
    let summary = vec![(tr("Objets demandés", "Objects requested").to_string(), oids.len().to_string()), (tr("Absents", "Missing").to_string(), missing.to_string())];
    Ok(Output::table(summary).with_grid(objects_grid(&rows)))
}

#[cfg(test)]
mod tests {
    use super::session::testing::{serve, Agent};
    use super::*;

    fn settings() -> Settings {
        Settings { timeout: Duration::from_millis(400), retries: 1 }
    }

    fn base() -> Input {
        Input::new().with("community", "public")
    }

    fn at(addr: SocketAddr, input: Input) -> Input {
        input.with("host", addr.ip().to_string()).with("port", addr.port())
    }

    fn cell<'a>(output: &'a Output, label: &str) -> &'a str {
        output.table.iter().find(|e| e.label == label).map(|e| e.value.as_str()).unwrap_or_else(|| panic!("« {label} » absent : {:?}", output.table))
    }

    fn switch() -> Agent {
        let mut a = Agent::new("public")
            .text("1.3.6.1.2.1.1.1.0", "Cisco IOS Software, C2960 Version 15.0")
            .with("1.3.6.1.2.1.1.2.0", Value::Oid(Oid::parse("1.3.6.1.4.1.9.1.1208").unwrap()))
            .with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(12_345_600))
            .text("1.3.6.1.2.1.1.4.0", "reseau@exemple.fr")
            .text("1.3.6.1.2.1.1.5.0", "sw-etage1")
            .text("1.3.6.1.2.1.1.6.0", "Local technique")
            .with("1.3.6.1.2.1.1.7.0", Value::Integer(6))
            .with("1.3.6.1.2.1.2.1.0", Value::Integer(3));
        let ports = [(1u32, "Gi0/1", 1, 1, 1_000_000_000u32, 5_000_000_000u64, 0u32), (2, "Gi0/2", 1, 2, 100_000_000, 0, 0), (3, "Gi0/3", 2, 2, 0, 0, 7)];
        for (i, name, admin, oper, speed, bytes, errors) in ports {
            a = a
                .text(&format!("1.3.6.1.2.1.2.2.1.2.{i}"), &format!("GigabitEthernet{name}"))
                .with(&format!("1.3.6.1.2.1.2.2.1.3.{i}"), Value::Integer(6))
                .with(&format!("1.3.6.1.2.1.2.2.1.5.{i}"), Value::Gauge32(speed))
                .with(&format!("1.3.6.1.2.1.2.2.1.7.{i}"), Value::Integer(admin))
                .with(&format!("1.3.6.1.2.1.2.2.1.8.{i}"), Value::Integer(oper))
                .with(&format!("1.3.6.1.2.1.2.2.1.10.{i}"), Value::Counter32(bytes as u32))
                .with(&format!("1.3.6.1.2.1.2.2.1.14.{i}"), Value::Counter32(errors))
                .with(&format!("1.3.6.1.2.1.2.2.1.16.{i}"), Value::Counter32(1024))
                .with(&format!("1.3.6.1.2.1.2.2.1.20.{i}"), Value::Counter32(0))
                .text(&format!("1.3.6.1.2.1.31.1.1.1.1.{i}"), name)
                .with(&format!("1.3.6.1.2.1.31.1.1.1.6.{i}"), Value::Counter64(bytes))
                .with(&format!("1.3.6.1.2.1.31.1.1.1.10.{i}"), Value::Counter64(2048))
                .with(&format!("1.3.6.1.2.1.31.1.1.1.15.{i}"), Value::Gauge32(speed / 1_000_000));
        }
        a.text("1.3.6.1.2.1.31.1.1.1.18.1", "vers le routeur")
    }

    fn printer() -> Agent {
        let mut a = Agent::new("public")
            .text("1.3.6.1.2.1.1.1.0", "HP ETHERNET MULTI-ENVIRONMENT")
            .with("1.3.6.1.2.1.1.2.0", Value::Oid(Oid::parse("1.3.6.1.4.1.11.2.3.9.1").unwrap()))
            .with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(360_000))
            .text("1.3.6.1.2.1.1.5.0", "IMP-COMPTA")
            .with("1.3.6.1.2.1.1.7.0", Value::Integer(72))
            .text("1.3.6.1.2.1.25.3.2.1.3.1", "HP LaserJet Pro M404dn")
            .text("1.3.6.1.2.1.43.5.1.1.17.1", "VNB3K12345")
            .with("1.3.6.1.2.1.43.10.2.1.4.1.1", Value::Counter32(48_210));
        for (i, name, level, max) in [(1u32, "Cartouche noire", 42i64, 100i64), (2, "Kit de maintenance", -3, -2), (3, "Tambour", 0, 100), (4, "Cartouche couleur", -2, 100)] {
            a = a
                .with(&format!("1.3.6.1.2.1.43.11.1.1.4.1.{i}"), Value::Integer(3))
                .text(&format!("1.3.6.1.2.1.43.11.1.1.6.1.{i}"), name)
                .with(&format!("1.3.6.1.2.1.43.11.1.1.8.1.{i}"), Value::Integer(max))
                .with(&format!("1.3.6.1.2.1.43.11.1.1.9.1.{i}"), Value::Integer(level));
        }
        a
    }

    #[test]
    fn the_device_sheet_reads_system_vendor_role_and_uptime() {
        let addr = serve(switch());
        let output = run_with(&at(addr, base()), settings()).unwrap();
        assert_eq!(cell(&output, "Nom"), "sw-etage1");
        assert_eq!(cell(&output, "Fabricant"), "Cisco");
        assert_eq!(cell(&output, "Rôle probable"), "commutateur (couche 2), routeur (couche 3)");
        assert_eq!(cell(&output, "Emplacement"), "Local technique");
        assert_eq!(cell(&output, "Contact"), "reseau@exemple.fr");
        assert_eq!(cell(&output, "En fonctionnement depuis"), "1 j 10 h");
        assert_eq!(cell(&output, "Interfaces"), "3");
        assert!(output.grid.is_none(), "pas une imprimante : pas de tableau de fournitures");
        assert!(output.text.contains("clair"), "{}", output.text);
        assert!(output.text.contains("n'écrit rien"), "{}", output.text);
    }

    #[test]
    fn a_printer_shows_hardware_serial_pages_and_supply_levels() {
        let addr = serve(printer());
        let output = run_with(&at(addr, base().with("version", "1")), settings()).unwrap();
        assert_eq!(cell(&output, "Fabricant"), "HP / HPE");
        assert_eq!(cell(&output, "Matériel"), "HP LaserJet Pro M404dn");
        assert_eq!(cell(&output, "Numéro de série"), "VNB3K12345");
        assert_eq!(cell(&output, "Pages imprimées"), "48210");
        assert_eq!(cell(&output, "Rôle probable"), "transport (couche 4), applications (couche 7)");
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.columns, vec!["Fourniture", "Niveau", "Détail"]);
        let levels: Vec<(&str, &str)> = grid.rows.iter().map(|r| (r[0].as_str(), r[1].as_str())).collect();
        assert_eq!(levels, vec![("Cartouche noire", "42 %"), ("Kit de maintenance", "niveau correct"), ("Tambour", "VIDE"), ("Cartouche couleur", "inconnu")]);
        assert!(output.text.contains("v1"), "{}", output.text);
    }

    #[test]
    fn interfaces_are_listed_with_state_speed_traffic_and_errors() {
        for version in ["2c", "1"] {
            let addr = serve(switch());
            let output = run_with(&at(addr, base().with("mode", "interfaces").with("version", version)), settings()).unwrap();
            assert_eq!(cell(&output, "Interfaces"), "3", "{version}");
            assert_eq!(cell(&output, "Actives"), "1");
            assert_eq!(cell(&output, "Désactivées par l'administrateur"), "1");
            assert_eq!(cell(&output, "Avec des erreurs"), "1");
            let grid = output.grid.as_ref().unwrap();
            assert_eq!(grid.rows.len(), 3);
            let first = &grid.rows[0];
            assert_eq!(first[0], "1");
            assert_eq!(first[1], "Gi0/1", "le nom court (ifName) passe avant la description");
            assert_eq!(first[2], "vers le routeur");
            assert_eq!(first[3], "Ethernet (ethernetCsmacd)");
            assert_eq!(first[4], "1 Gb/s");
            assert_eq!(first[5], "actif");
            assert_eq!(first[6], "4,7 Go", "compteur 64 bits d'ifXTable");
            assert_eq!(grid.rows[1][5], "inactif");
            assert_eq!(grid.rows[2][5], "désactivée");
            assert_eq!(grid.rows[2][8], "7 / 0");
            assert!(output.text.contains("cumulés"), "{}", output.text);
        }
    }

    #[test]
    fn walk_lists_a_branch_by_name_and_says_when_it_is_empty() {
        let addr = serve(switch());
        let output = run_with(&at(addr, base().with("mode", "walk").with("oid", "system")), settings()).unwrap();
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.columns, vec!["OID", "Nom", "Type", "Valeur"]);
        assert_eq!(grid.rows.len(), 7);
        assert_eq!(grid.rows[0], vec!["1.3.6.1.2.1.1.1.0", "sysDescr.0", "Texte", "Cisco IOS Software, C2960 Version 15.0"]);
        assert_eq!(grid.rows[2][3], "1 j 10 h");
        assert!(cell(&output, "Branche").starts_with("1.3.6.1.2.1.1 (system)"));
        // sans saisie : la branche « system »
        let default = run_with(&at(addr, base().with("mode", "walk")), settings()).unwrap();
        assert_eq!(default.grid.as_ref().unwrap().rows.len(), 7);
        let empty = run_with(&at(addr, base().with("mode", "walk").with("oid", "1.3.6.1.2.1.99")), settings()).unwrap();
        assert!(empty.text.contains("Aucun objet"), "{}", empty.text);
    }

    #[test]
    fn a_walk_is_cut_at_the_limit_with_a_notice() {
        let mut big = Agent::new("public");
        for i in 1..=(WALK_LIMIT as u32 + 30) {
            big = big.with(&format!("1.3.6.1.2.1.2.2.1.2.{i}"), Value::Text(format!("if{i}").into_bytes()));
        }
        let addr = serve(big);
        let output = run_with(&at(addr, base().with("mode", "walk").with("oid", "ifDescr")), settings()).unwrap();
        assert_eq!(output.grid.as_ref().unwrap().rows.len(), WALK_LIMIT);
        assert!(output.text.contains("s'arrête"), "{}", output.text);
    }

    #[test]
    fn get_reads_named_objects_and_marks_the_missing_ones() {
        let addr = serve(switch());
        let output = run_with(&at(addr, base().with("mode", "get").with("oid", "sysName.0\n1.3.6.1.2.1.1.3.0, sysContact.9")), settings()).unwrap();
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.rows.len(), 3);
        assert_eq!(grid.rows[0], vec!["1.3.6.1.2.1.1.5.0", "sysName.0", "Texte", "sw-etage1"]);
        assert_eq!(grid.rows[1][3], "1 j 10 h");
        assert_eq!(grid.rows[2][2], "Absent");
        assert_eq!(cell(&output, "Absents"), "1");
    }

    #[test]
    fn a_wrong_community_or_a_dead_address_is_a_clear_error() {
        let addr = serve(switch());
        let err = run_with(&at(addr, Input::new().with("community", "privee")), settings()).unwrap_err();
        match err {
            UtilityError::Failed(text) => assert!(text.contains("communauté") && text.contains("aucune réponse"), "{text}"),
            other => panic!("{other:?}"),
        }
        // sans communauté saisie : « public »
        assert!(run_with(&at(addr, Input::new()), settings()).is_ok());
    }

    #[test]
    fn bad_input_is_refused_before_anything_is_sent() {
        let s = settings();
        let invalid = |input: Input| match run_with(&input, s) {
            Err(UtilityError::InvalidInput(text)) => text,
            other => panic!("{:?}", other.map(|o| o.text)),
        };
        assert!(invalid(Input::new()).contains("adresse IP"));
        assert!(invalid(Input::new().with("host", "a b")).contains("adresse IP"));
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("port", 70000)).contains("port"));
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("port", 1.5)).contains("port"));
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("mode", "get")).contains("au moins un objet"));
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("mode", "get").with("oid", "pasUnObjet")).contains("inconnu"));
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("mode", "walk").with("oid", "1.3.x")).contains("OID invalide"));
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("mode", "walk").with("oid", "system\nifTable")).contains("une seule branche"));
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("community", "x".repeat(300))).contains("trop longue"));
        let many = (0..=GET_LIMIT).map(|i| format!("1.3.6.1.2.1.1.{}", i + 1)).collect::<Vec<_>>().join("\n");
        assert!(invalid(Input::new().with("host", "127.0.0.1").with("mode", "get").with("oid", many)).contains("60 objets"));
    }

    #[test]
    fn the_tool_has_the_expected_shape() {
        let info = SnmpClient.info();
        assert_eq!(info.id, "snmp_client");
        let fields = SnmpClient.fields();
        let ids: Vec<&str> = fields.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["host", "community", "version", "mode", "oid", "port"]);
    }

    #[test]
    fn supply_levels_follow_the_standards_reserved_values() {
        assert_eq!(supply_level(Some(42), Some(100)).0, "42 %");
        assert_eq!(supply_level(Some(5), Some(100)).1, "presque vide : prévoir le remplacement");
        assert_eq!(supply_level(Some(150), Some(100)).0, "100 %", "plafonné");
        assert_eq!(supply_level(Some(-3), Some(-2)).0, "niveau correct");
        assert_eq!(supply_level(Some(-2), None).0, "inconnu");
        assert_eq!(supply_level(None, None).0, "inconnu");
        assert_eq!(supply_level(Some(0), Some(100)).0, "VIDE");
        assert_eq!(supply_level(Some(7), Some(-2)).1, "capacité inconnue");
    }
}
