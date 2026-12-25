//! Analyse statique des programmes (PE Windows, ELF Linux) : structure, packers, imports suspects.
//! Le programme est seulement lu, jamais lancé.

use multitool_core::i18n::tr;
use multitool_core::tf;
use goblin::pe::PE;

use super::model::{entropy, Finding, Level};

/// Noms de sections (en minuscules) laissés par les compresseurs/protecteurs connus, associés au nom de l'outil.
/// Un nom présent dans la table est un indice, pas une preuve : un éditeur légitime peut aussi compresser son programme.
const PACKER_SECTIONS: &[(&str, &str)] = &[
    ("upx0", "UPX"), ("upx1", "UPX"), ("upx2", "UPX"), (".aspack", "ASPack"), (".adata", "ASPack"),
    (".themida", "Themida"), (".vmp0", "VMProtect"), (".vmp1", "VMProtect"), (".petite", "Petite"),
    (".mpress1", "MPRESS"), (".mpress2", "MPRESS"), (".nsp0", "NsPack"), (".nsp1", "NsPack"),
    (".enigma1", "Enigma"), (".yp", "Y0da"), (".boom", "The Boomerang"),
];

/// Famille de fonctions Windows importées dont la combinaison révèle un comportement (injection, enregistreur de frappe…).
/// Un constat est émis quand au moins `min` des `names` figurent dans la table d'imports.
struct Group {
    names: &'static [&'static str],
    min: usize,
    level: Level,
    title: &'static str,
    detail: &'static str,
}

/// Catalogue des comportements recherchés dans les imports d'un PE (construit à chaque usage : les textes suivent la langue courante). Les seuils `min` sont choisis pour éviter les faux positifs : une fonction isolée comme `CreateProcessW` est banale.
fn groups() -> Vec<Group> {
    vec![
    Group { names: &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"], min: 2, level: Level::High, title: tr("Injection de code dans d'autres processus", "Code injection into other processes"), detail: tr("Le programme sait écrire du code dans la mémoire d'un autre programme et l'y exécuter.", "The program can write code into the memory of another program and run it there.") },
    Group { names: &["URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile", "WinHttpOpen", "WinHttpReadData", "HttpSendRequestA", "HttpSendRequestW"], min: 1, level: Level::Low, title: tr("Accès à Internet", "Internet access"), detail: tr("Le programme communique sur le réseau (normal pour beaucoup de logiciels).", "The program communicates over the network (normal for many programs).") },
    Group { names: &["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState", "GetForegroundWindow"], min: 2, level: Level::High, title: tr("Surveillance du clavier", "Keyboard monitoring"), detail: tr("Le programme lit les touches tapées ou la fenêtre active : fonctionnement d'un enregistreur de frappe.", "The program reads the keys typed or the active window: how a keylogger works.") },
    Group { names: &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "GetTickCount", "QueryPerformanceCounter"], min: 3, level: Level::Medium, title: tr("Détection d'analyse (anti-débogage)", "Analysis detection (anti-debugging)"), detail: tr("Le programme cherche à savoir s'il est observé, ce que font les logiciels qui ont quelque chose à cacher.", "The program tries to find out whether it is being observed, which is what software with something to hide does.") },
    Group { names: &["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW"], min: 2, level: Level::Medium, title: tr("Écriture dans le registre ou création de service", "Registry writes or service creation"), detail: tr("Le programme peut s'installer pour démarrer avec Windows.", "The program can install itself to start with Windows.") },
    Group { names: &["CryptEncrypt", "CryptGenKey", "CryptAcquireContextA", "CryptAcquireContextW", "BCryptEncrypt", "FindFirstFileW", "FindNextFileW", "FindFirstFileA", "FindNextFileA", "MoveFileExW", "DeleteFileW"], min: 4, level: Level::Medium, title: tr("Chiffrement et parcours de fichiers", "Encryption and file browsing"), detail: tr("Chiffrer des données et parcourir les dossiers est la combinaison d'un rançongiciel — ou d'un outil de sauvegarde ou de chiffrement.", "Encrypting data and browsing folders is the combination of ransomware — or of a backup or encryption tool.") },
    Group { names: &["AdjustTokenPrivileges", "LookupPrivilegeValueA", "LookupPrivilegeValueW", "OpenProcessToken", "ImpersonateLoggedOnUser", "DuplicateTokenEx"], min: 3, level: Level::Medium, title: tr("Manipulation de privilèges", "Privilege manipulation"), detail: tr("Le programme cherche à obtenir des droits plus élevés.", "The program tries to obtain higher rights.") },
    Group { names: &["WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"], min: 1, level: Level::Info, title: tr("Lancement d'autres programmes", "Launching other programs"), detail: tr("Le programme peut lancer d'autres programmes.", "The program can launch other programs.") },
    ]
}

/// Analyse statique d'un exécutable Windows (jamais lancé) : sections, packers, entropie, point d'entrée, signature, imports.
/// Renvoie les constats ; si l'en-tête est illisible, un unique constat de gravité élevée et rien d'autre.
pub fn analyze_pe(bytes: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    let pe = match PE::parse(bytes) {
        Ok(pe) => pe,
        Err(e) => {
            out.push(Finding::new(Level::High, tr("Programme Windows illisible", "Unreadable Windows program"), tf!("L'en-tête annonce un programme Windows mais sa structure est incorrecte ({e}). Les fichiers corrompus ou truqués pour tromper les analyseurs ont cet aspect.", "The header announces a Windows program but its structure is incorrect ({e}). Corrupted files, or files tampered with to fool analysers, look like this."), tr("Ne l'exécutez pas ; retéléchargez-le depuis la source officielle.", "Do not run it; download it again from the official source.")));
            return out;
        }
    };
    // (Nom trompeur : il s'agit du genre — DLL ou programme —, pas de l'adresse de base.)
    let image_base_kind = if pe.is_lib { tr("bibliothèque (DLL)", "DLL") } else { tr("programme", "program") };
    out.push(Finding::info(tr("Type de programme", "Program type"), tf!("{image_base_kind} Windows {}, {} section(s).", "Windows {image_base_kind} ({}), {} section(s).", if pe.is_64 { tr("64 bits", "64-bit") } else { tr("32 bits", "32-bit") }, pe.sections.len())));

    let mut packers: Vec<&str> = Vec::new();
    let mut high_entropy = Vec::new();
    let mut rwx = Vec::new();
    let mut empty_raw = Vec::new();
    let mut raw_end = 0usize;
    for s in &pe.sections {
        let name = s.name().unwrap_or("?").trim_end_matches('\0').to_string();
        let lower = name.to_lowercase();
        if let Some((_, p)) = PACKER_SECTIONS.iter().find(|(n, _)| *n == lower) {
            if !packers.contains(p) {
                packers.push(p);
            }
        }
        let start = s.pointer_to_raw_data as usize;
        let size = s.size_of_raw_data as usize;
        raw_end = raw_end.max(start.saturating_add(size));
        if size > 0 && start < bytes.len() {
            let data = &bytes[start..bytes.len().min(start + size)];
            // Au-dessus de 7,2 bits/octet, les données sont chiffrées ou compressées ; on ignore les sections de moins de 2 Kio, trop petites pour une entropie fiable.
            if data.len() > 2048 && entropy(data) > 7.2 {
                high_entropy.push(name.clone());
            }
        }
        // Bits de `Characteristics` d'une section PE : IMAGE_SCN_MEM_EXECUTE (0x2000_0000) et IMAGE_SCN_MEM_WRITE (0x8000_0000).
        const EXEC: u32 = 0x2000_0000;
        const WRITE: u32 = 0x8000_0000;
        if s.characteristics & EXEC != 0 && s.characteristics & WRITE != 0 {
            rwx.push(name.clone());
        }
        // Section sans octets sur disque mais très grande en mémoire (> 64 Kio) : réservée pour y décompresser du code au lancement.
        if s.size_of_raw_data == 0 && s.virtual_size > 0x10000 {
            empty_raw.push(name);
        }
    }
    if !packers.is_empty() {
        out.push(Finding::new(Level::Medium, tr("Programme compressé ou protégé", "Packed or protected program"), tf!("Sections typiques de : {}. Ces outils sont utilisés par des logiciels légitimes, mais aussi pour cacher le vrai code des logiciels malveillants.", "Typical sections of: {}. These tools are used by legitimate software, but also to hide the real code of malware.", packers.join(", ")), tr("Redoublez de prudence si l'éditeur n'est pas connu.", "Be extra careful if the publisher is not known.")));
    }
    if !high_entropy.is_empty() {
        out.push(Finding::new(Level::Medium, tr("Code très « aléatoire » (chiffré ou compressé)", "Very “random” code (encrypted or compressed)"), tf!("Section(s) {} à forte entropie : le vrai code est probablement caché et ne se révèle qu'à l'exécution.", "High-entropy section(s) {}: the real code is probably hidden and only shows itself when it runs.", high_entropy.join(", ")), tr("À éviter si l'éditeur n'est pas connu.", "Avoid if the publisher is not known.")));
    }
    if !rwx.is_empty() {
        out.push(Finding::new(Level::Medium, tr("Section à la fois modifiable et exécutable", "Section that is both writable and executable"), tf!("{} : le programme peut écrire du code puis l'exécuter, ce qui est typique de l'auto-modification.", "{}: the program can write code then run it, which is typical of self-modification.", rwx.join(", ")), tr("Vérifiez l'éditeur.", "Check the publisher.")));
    }
    if !empty_raw.is_empty() {
        out.push(Finding::new(Level::Medium, tr("Section vide sur le disque mais grande en mémoire", "Section empty on disk but large in memory"), tf!("{} : le code sera décompressé dans cet espace au lancement.", "{}: the code will be unpacked into this space at launch.", empty_raw.join(", ")), tr("Typique des programmes compressés.", "Typical of packed programs.")));
    }
    // « Overlay » : octets après la dernière section. Signalé s'il dépasse 4 Kio et 30 % du fichier (installateurs, mais aussi charges cachées).
    let overlay = bytes.len().saturating_sub(raw_end);
    if raw_end > 0 && overlay > 4096 && overlay * 100 / bytes.len().max(1) > 30 {
        out.push(Finding::new(Level::Low, tr("Données ajoutées après la fin du programme", "Data appended after the end of the program"), tf!("{} Ko ({} % du fichier) à la suite du programme : fréquent pour les installateurs, mais aussi pour cacher une charge utile.", "{} KB ({}% of the file) after the program: common for installers, but also used to hide a payload.", overlay / 1024, overlay * 100 / bytes.len()), tr("Vérifiez la signature et l'éditeur.", "Check the signature and the publisher.")));
    }
    // Point d'entrée hors de la section de code.
    let entry = pe.entry as u32;
    if entry != 0 && !pe.is_lib {
        let in_code = pe.sections.iter().any(|s| {
            s.characteristics & 0x2000_0000 != 0 && entry >= s.virtual_address && entry < s.virtual_address + s.virtual_size.max(s.size_of_raw_data)
        });
        if !in_code {
            out.push(Finding::new(Level::High, tr("Point d'entrée hors du code", "Entry point outside the code"), tr("Le programme démarre dans une zone qui n'est pas prévue pour du code : technique des programmes compressés ou infectés.", "The program starts in an area that is not meant for code: a technique of packed or infected programs."), tr("Ne l'exécutez pas.", "Do not run it.")));
        }
    }
    if pe.header.coff_header.time_date_stamp == 0 {
        out.push(Finding::info(tr("Date de compilation effacée", "Compilation date erased"), tr("La date de fabrication est à zéro : certains compilateurs le font, mais c'est aussi un moyen de masquer l'origine.", "The build date is zero: some compilers do this, but it is also a way to hide the origin.")));
    // 4 102 444 800 = 1er janvier 2100 en secondes Unix : au-delà, l'horodatage est forcément falsifié.
    } else if pe.header.coff_header.time_date_stamp > 4_102_444_800 {
        out.push(Finding::new(Level::Low, tr("Date de compilation impossible", "Impossible compilation date"), tr("La date de fabrication est dans un futur lointain : valeur falsifiée.", "The build date is in the distant future: forged value."), tr("Vérifiez l'éditeur.", "Check the publisher.")));
    }
    let signed = pe.header.optional_header.as_ref().and_then(|o| o.data_directories.get_certificate_table().copied()).is_some_and(|d| d.size > 0);
    out.push(Finding::info(tr("Signature numérique intégrée", "Embedded digital signature"), if signed { tr("Le fichier contient une signature (sa validité est vérifiée séparément sous Windows).", "The file contains a signature (its validity is checked separately under Windows).") } else { tr("Aucune signature numérique : on ne peut pas vérifier l'éditeur.", "No digital signature: the publisher cannot be verified.") }));
    if !signed {
        out.push(Finding::new(Level::Low, tr("Programme non signé", "Unsigned program"), tr("Un logiciel d'un éditeur sérieux est presque toujours signé. L'absence de signature ne prouve rien, mais empêche de vérifier l'auteur.", "A program from a serious publisher is almost always signed. The absence of a signature proves nothing, but prevents the author from being verified."), tr("Téléchargez-le seulement depuis le site officiel de l'éditeur.", "Download it only from the publisher's official site.")));
    }

    let imports: Vec<String> = pe.imports.iter().map(|i| i.name.to_string()).collect();
    if imports.len() < 8 && !pe.is_lib {
        out.push(Finding::new(Level::Medium, tr("Presque aucune fonction importée", "Almost no imported functions"), tf!("Seulement {} fonction(s) déclarée(s) : le programme charge le reste dynamiquement pour ne pas être lu facilement.", "Only {} function(s) declared: the program loads the rest dynamically so as not to be read easily.", imports.len()), tr("Typique des programmes compressés.", "Typical of packed programs.")));
    }
    // Un programme qui n'importe presque que `LoadLibrary`/`GetProcAddress` résout ses fonctions à l'exécution pour masquer ce qu'il fait.
    let dyn_loaders = ["LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LoadLibraryExA", "LoadLibraryExW"];
    let dyn_count = imports.iter().filter(|n| dyn_loaders.contains(&n.as_str())).count();
    if dyn_count >= 2 && imports.len() < 25 {
        out.push(Finding::new(Level::Low, tr("Imports chargés dynamiquement", "Dynamically loaded imports"), tr("LoadLibrary et GetProcAddress dominent les imports : le programme cache les fonctions qu'il utilise.", "LoadLibrary and GetProcAddress dominate the imports: the program hides the functions it uses."), tr("À considérer avec les autres signes.", "To be considered with the other signs.")));
    }
    for g in groups() {
        let hit: Vec<&str> = g.names.iter().copied().filter(|n| imports.iter().any(|i| i == n)).collect();
        if hit.len() >= g.min {
            out.push(Finding::new(g.level, g.title, tf!("{} Fonctions repérées : {}.", "{} Functions found: {}.", g.detail, hit.join(", ")), if g.level <= Level::Medium { tr("Vérifiez que l'éditeur est connu avant de l'exécuter.", "Check that the publisher is known before running it.") } else { "" }));
        }
    }
    out
}

/// Analyse statique d'un exécutable Linux : table de sections, segments inscriptibles+exécutables, appels sensibles, marque UPX, entropie.
/// Ne plante pas sur un fichier tronqué ou truqué : l'erreur d'analyse devient un constat.
pub fn analyze_elf(bytes: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    match goblin::elf::Elf::parse(bytes) {
        Ok(elf) => {
            out.push(Finding::info(tr("Type de programme", "Program type"), tf!("Exécutable Linux {}.", "Linux executable ({}).", if elf.is_64 { tr("64 bits", "64-bit") } else { tr("32 bits", "32-bit") })));
            if elf.section_headers.is_empty() {
                out.push(Finding::new(Level::Medium, tr("Aucune table de sections", "No section table"), tr("Le programme a été dépouillé de sa table de sections, ce que font les compresseurs (UPX) et certains logiciels malveillants.", "The program has been stripped of its section table, which is what packers (UPX) and some malware do."), tr("Vérifiez la provenance.", "Check where it comes from.")));
            }
            // `p_flags` : bit 1 = exécutable, 2 = inscriptible, 4 = lisible ; 7 = les trois à la fois, sur un segment chargé en mémoire.
            let rwx = elf.program_headers.iter().any(|p| p.p_type == goblin::elf::program_header::PT_LOAD && p.p_flags & 7 == 7);
            if rwx {
                out.push(Finding::new(Level::Medium, tr("Segment modifiable et exécutable", "Writable and executable segment"), tr("Une zone mémoire est à la fois inscriptible et exécutable : auto-modification ou code injecté.", "A memory area is both writable and executable: self-modification or injected code."), tr("Vérifiez la provenance.", "Check where it comes from.")));
            }
            let libs = elf.libraries.len();
            if libs == 0 && !elf.section_headers.is_empty() {
                out.push(Finding::info(tr("Programme autonome", "Standalone program"), tr("Aucune bibliothèque externe (compilation statique).", "No external library (static build).")));
            }
            let sus = ["ptrace", "fork", "execve", "dlopen", "mprotect", "setuid", "prctl"];
            let found: Vec<&str> = sus.iter().copied().filter(|s| elf.dynsyms.iter().any(|d| elf.dynstrtab.get_at(d.st_name) == Some(s))).collect();
            if found.len() >= 4 {
                out.push(Finding::new(Level::Low, tr("Appels système sensibles", "Sensitive system calls"), tf!("Fonctions repérées : {}.", "Functions found: {}.", found.join(", ")), tr("Vérifiez la provenance.", "Check where it comes from.")));
            }
        }
        Err(e) => out.push(Finding::new(Level::High, tr("Programme Linux illisible", "Unreadable Linux program"), tf!("L'en-tête annonce un exécutable Linux mais sa structure est incorrecte ({e}).", "The header announces a Linux executable but its structure is incorrect ({e})."), tr("Ne l'exécutez pas.", "Do not run it."))),
    }
    // Marque laissée par UPX dans les binaires qu'il compresse.
    if bytes.windows(4).take(4096).any(|w| w == b"UPX!") || bytes.windows(4).any(|w| w == b"UPX!") {
        out.push(Finding::new(Level::Medium, tr("Programme compressé avec UPX", "Program packed with UPX"), tr("La marque UPX est présente : le vrai code est compressé.", "The UPX mark is present: the real code is packed."), tr("Redoublez de prudence si l'éditeur n'est pas connu.", "Be extra careful if the publisher is not known.")));
    }
    if entropy(&bytes[..bytes.len().min(4 * 1024 * 1024)]) > 7.4 {
        out.push(Finding::new(Level::Medium, tr("Contenu presque aléatoire", "Almost random content"), tr("Le fichier est chiffré ou compressé : son contenu réel est caché.", "The file is encrypted or compressed: its real content is hidden."), tr("À éviter si l'origine est inconnue.", "Avoid if the publisher is unknown.")));
    }
    out
}

/// Fabrique un PE32+ minimal pour les tests (en-tête DOS, COFF, en-tête optionnel de 240 octets, sections, imports).
#[cfg(test)]
pub mod testing {
    pub struct Section<'a> {
        pub name: &'a str,
        pub data: Vec<u8>,
        pub virtual_size: u32,
        pub flags: u32,
    }

    pub const CODE: u32 = 0x6000_0020; // code, lisible, exécutable
    pub const RWX: u32 = 0xE000_0020;
    pub const DATA: u32 = 0xC000_0040;

    /// `imports` : liste de fonctions d'une seule bibliothèque, placées dans une section `.idata` à adresse virtuelle = adresse disque.
    pub fn build_pe(sections: Vec<Section>, entry: u32, imports: &[&str]) -> Vec<u8> {
        let mut sections = sections;
        if !imports.is_empty() {
            sections.push(Section { name: ".idata", data: Vec::new(), virtual_size: 0, flags: DATA });
        }
        let headers_size = 0x400usize;
        let mut raw_offsets = Vec::new();
        let mut cursor = headers_size;
        let mut va = 0x1000u32;
        let mut layout = Vec::new();
        for s in &sections {
            let raw_size = (s.data.len().max(if s.name == ".idata" { 0x400 } else { 0 }) + 0x1ff) & !0x1ff;
            raw_offsets.push((cursor, raw_size));
            layout.push((va, s.virtual_size.max(raw_size as u32)));
            cursor += raw_size;
            va += ((layout.last().unwrap().1) + 0xfff) & !0xfff;
        }
        // Table d'imports (dans la dernière section) : RVA = va + (offset - début de section), pour une section d'indice i.
        let mut idata = Vec::new();
        let mut import_dir = (0u32, 0u32);
        if !imports.is_empty() {
            let i = sections.len() - 1;
            let base = layout[i].0;
            let dll = b"kernel32.dll\0";
            let desc_size = 40usize;
            let thunks_len = (imports.len() + 1) * 8;
            let ilt = desc_size;
            let names_start = ilt + thunks_len;
            let mut names = Vec::new();
            let mut thunk_vals = Vec::new();
            for f in imports {
                thunk_vals.push((names_start + names.len()) as u64);
                names.extend_from_slice(&[0, 0]);
                names.extend_from_slice(f.as_bytes());
                names.push(0);
                if names.len() % 2 == 1 {
                    names.push(0);
                }
            }
            let dll_off = names_start + names.len();
            idata.resize(desc_size, 0);
            idata[0..4].copy_from_slice(&(base + ilt as u32).to_le_bytes());
            idata[12..16].copy_from_slice(&(base + dll_off as u32).to_le_bytes());
            idata[16..20].copy_from_slice(&(base + ilt as u32).to_le_bytes());
            for v in &thunk_vals {
                idata.extend_from_slice(&(base as u64 + v).to_le_bytes());
            }
            idata.extend_from_slice(&0u64.to_le_bytes());
            idata.extend_from_slice(&names);
            idata.extend_from_slice(dll);
            import_dir = (base, idata.len() as u32);
            sections[i].data = idata.clone();
        }
        let mut out = vec![0u8; headers_size];
        out[0] = b'M';
        out[1] = b'Z';
        out[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        out[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        out[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        out[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        out[coff + 4..coff + 8].copy_from_slice(&0x5F00_0000u32.to_le_bytes());
        out[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        out[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
        let opt = coff + 20;
        out[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        out[opt + 16..opt + 20].copy_from_slice(&entry.to_le_bytes());
        out[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        out[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        out[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        out[opt + 56..opt + 60].copy_from_slice(&(va).to_le_bytes());
        out[opt + 60..opt + 64].copy_from_slice(&(headers_size as u32).to_le_bytes());
        out[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        out[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        // Répertoire d'imports : indice 1, à opt + 112 + 8.
        out[opt + 120..opt + 124].copy_from_slice(&import_dir.0.to_le_bytes());
        out[opt + 124..opt + 128].copy_from_slice(&import_dir.1.to_le_bytes());
        let mut sh = opt + 240;
        for (i, s) in sections.iter().enumerate() {
            let mut name = [0u8; 8];
            name[..s.name.len().min(8)].copy_from_slice(&s.name.as_bytes()[..s.name.len().min(8)]);
            out[sh..sh + 8].copy_from_slice(&name);
            out[sh + 8..sh + 12].copy_from_slice(&layout[i].1.to_le_bytes());
            out[sh + 12..sh + 16].copy_from_slice(&layout[i].0.to_le_bytes());
            let raw_size = if s.data.is_empty() && s.name != ".idata" { 0 } else { raw_offsets[i].1 as u32 };
            out[sh + 16..sh + 20].copy_from_slice(&raw_size.to_le_bytes());
            out[sh + 20..sh + 24].copy_from_slice(&(raw_offsets[i].0 as u32).to_le_bytes());
            out[sh + 36..sh + 40].copy_from_slice(&s.flags.to_le_bytes());
            sh += 40;
        }
        for (i, s) in sections.iter().enumerate() {
            let (_, size) = raw_offsets[i];
            let want = if s.data.is_empty() && s.name != ".idata" { 0 } else { size };
            let mut data = s.data.clone();
            data.resize(want, 0);
            out.extend_from_slice(&data);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn titles(f: &[Finding]) -> Vec<String> {
        f.iter().map(|f| f.title.clone()).collect()
    }

    fn has(f: &[Finding], start: &str) -> Option<Level> {
        f.iter().find(|f| f.title.starts_with(start)).map(|f| f.level)
    }

    fn code() -> Section<'static> {
        Section { name: ".text", data: (0..2048u32).map(|i| (i % 13) as u8).collect(), virtual_size: 0, flags: CODE }
    }

    #[test]
    fn a_well_formed_pe_parses() {
        let pe = build_pe(vec![code()], 0x1000, &["ExitProcess", "GetStdHandle", "WriteFile", "ReadFile", "CloseHandle", "CreateFileW", "HeapAlloc", "HeapFree"]);
        let f = analyze_pe(&pe);
        assert!(has(&f, "Type de programme").is_some(), "{:?}", titles(&f));
        assert!(has(&f, "Point d'entrée hors du code").is_none(), "{:?}", titles(&f));
        assert!(has(&f, "Presque aucune fonction").is_none(), "{:?}", titles(&f));
        assert_eq!(has(&f, "Programme non signé"), Some(Level::Low));
    }

    #[test]
    fn packer_sections_and_rwx_are_found() {
        let upx0 = Section { name: "UPX0", data: Vec::new(), virtual_size: 0x20000, flags: RWX };
        let upx1 = Section { name: "UPX1", data: (0..4096u32).map(|i| (i.wrapping_mul(2654435761u32) >> 24) as u8).collect(), virtual_size: 0, flags: RWX };
        let pe = build_pe(vec![upx0, upx1], 0x1000, &[]);
        let f = analyze_pe(&pe);
        assert_eq!(has(&f, "Programme compressé ou protégé"), Some(Level::Medium), "{:?}", titles(&f));
        assert!(has(&f, "Section à la fois modifiable").is_some());
        assert!(has(&f, "Section vide sur le disque").is_some(), "{:?}", titles(&f));
        assert!(has(&f, "Presque aucune fonction").is_some());
    }

    #[test]
    fn entry_point_outside_code_is_flagged() {
        let data = Section { name: ".data", data: vec![1; 1024], virtual_size: 0, flags: DATA };
        let pe = build_pe(vec![code(), data], 0x3000, &["ExitProcess"]);
        let f = analyze_pe(&pe);
        assert_eq!(has(&f, "Point d'entrée hors du code"), Some(Level::High), "{:?}", titles(&f));
    }

    #[test]
    fn injection_imports_are_reported_by_name() {
        let imports = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess", "ExitProcess", "GetProcAddress", "LoadLibraryA", "CloseHandle", "Sleep"];
        let f = analyze_pe(&build_pe(vec![code()], 0x1000, &imports));
        let inj = f.iter().find(|f| f.title.starts_with("Injection de code")).unwrap_or_else(|| panic!("{:?}", titles(&f)));
        assert_eq!(inj.level, Level::High);
        assert!(inj.detail.contains("WriteProcessMemory") && inj.detail.contains("CreateRemoteThread"));
    }

    #[test]
    fn keylogger_imports_are_reported() {
        let imports = ["SetWindowsHookExW", "GetAsyncKeyState", "GetForegroundWindow", "ExitProcess", "CloseHandle", "Sleep", "HeapAlloc", "HeapFree"];
        let f = analyze_pe(&build_pe(vec![code()], 0x1000, &imports));
        assert_eq!(has(&f, "Surveillance du clavier"), Some(Level::High), "{:?}", titles(&f));
    }

    #[test]
    fn truncated_or_forged_headers_are_reported() {
        let mut pe = build_pe(vec![code()], 0x1000, &[]);
        pe.truncate(0x90);
        let f = analyze_pe(&pe);
        assert_eq!(has(&f, "Programme Windows illisible"), Some(Level::High));
    }

    #[test]
    fn elf_checks_do_not_panic_on_garbage() {
        let mut elf = vec![0x7F, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.extend(vec![0u8; 64]);
        let f = analyze_elf(&elf);
        assert!(!f.is_empty());
        let packed = [vec![0x7F, b'E', b'L', b'F'], vec![0u8; 100], b"UPX!".to_vec()].concat();
        assert!(has(&analyze_elf(&packed), "Programme compressé avec UPX").is_some());
    }
}
