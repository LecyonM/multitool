//! Analyse statique des programmes (PE Windows, ELF Linux) : structure, packers, imports suspects.
//! Le programme est seulement lu, jamais lancé.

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

/// Catalogue des comportements recherchés dans les imports d'un PE. Les seuils `min` sont choisis pour éviter les faux positifs : une fonction isolée comme `CreateProcessW` est banale.
const GROUPS: &[Group] = &[
    Group { names: &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"], min: 2, level: Level::High, title: "Injection de code dans d'autres processus", detail: "Le programme sait écrire du code dans la mémoire d'un autre programme et l'y exécuter." },
    Group { names: &["URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile", "WinHttpOpen", "WinHttpReadData", "HttpSendRequestA", "HttpSendRequestW"], min: 1, level: Level::Low, title: "Accès à Internet", detail: "Le programme communique sur le réseau (normal pour beaucoup de logiciels)." },
    Group { names: &["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState", "GetForegroundWindow"], min: 2, level: Level::High, title: "Surveillance du clavier", detail: "Le programme lit les touches tapées ou la fenêtre active : fonctionnement d'un enregistreur de frappe." },
    Group { names: &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "GetTickCount", "QueryPerformanceCounter"], min: 3, level: Level::Medium, title: "Détection d'analyse (anti-débogage)", detail: "Le programme cherche à savoir s'il est observé, ce que font les logiciels qui ont quelque chose à cacher." },
    Group { names: &["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW"], min: 2, level: Level::Medium, title: "Écriture dans le registre ou création de service", detail: "Le programme peut s'installer pour démarrer avec Windows." },
    Group { names: &["CryptEncrypt", "CryptGenKey", "CryptAcquireContextA", "CryptAcquireContextW", "BCryptEncrypt", "FindFirstFileW", "FindNextFileW", "FindFirstFileA", "FindNextFileA", "MoveFileExW", "DeleteFileW"], min: 4, level: Level::Medium, title: "Chiffrement et parcours de fichiers", detail: "Chiffrer des données et parcourir les dossiers est la combinaison d'un rançongiciel — ou d'un outil de sauvegarde ou de chiffrement." },
    Group { names: &["AdjustTokenPrivileges", "LookupPrivilegeValueA", "LookupPrivilegeValueW", "OpenProcessToken", "ImpersonateLoggedOnUser", "DuplicateTokenEx"], min: 3, level: Level::Medium, title: "Manipulation de privilèges", detail: "Le programme cherche à obtenir des droits plus élevés." },
    Group { names: &["WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"], min: 1, level: Level::Info, title: "Lancement d'autres programmes", detail: "Le programme peut lancer d'autres programmes." },
];

/// Analyse statique d'un exécutable Windows (jamais lancé) : sections, packers, entropie, point d'entrée, signature, imports.
/// Renvoie les constats ; si l'en-tête est illisible, un unique constat de gravité élevée et rien d'autre.
pub fn analyze_pe(bytes: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    let pe = match PE::parse(bytes) {
        Ok(pe) => pe,
        Err(e) => {
            out.push(Finding::new(Level::High, "Programme Windows illisible", format!("L'en-tête annonce un programme Windows mais sa structure est incorrecte ({e}). Les fichiers corrompus ou truqués pour tromper les analyseurs ont cet aspect."), "Ne l'exécutez pas ; retéléchargez-le depuis la source officielle."));
            return out;
        }
    };
    // (Nom trompeur : il s'agit du genre — DLL ou programme —, pas de l'adresse de base.)
    let image_base_kind = if pe.is_lib { "bibliothèque (DLL)" } else { "programme" };
    out.push(Finding::info("Type de programme", format!("{image_base_kind} Windows {}, {} section(s).", if pe.is_64 { "64 bits" } else { "32 bits" }, pe.sections.len())));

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
        out.push(Finding::new(Level::Medium, "Programme compressé ou protégé", format!("Sections typiques de : {}. Ces outils sont utilisés par des logiciels légitimes, mais aussi pour cacher le vrai code des logiciels malveillants.", packers.join(", ")), "Redoublez de prudence si l'éditeur n'est pas connu."));
    }
    if !high_entropy.is_empty() {
        out.push(Finding::new(Level::Medium, "Code très « aléatoire » (chiffré ou compressé)", format!("Section(s) {} à forte entropie : le vrai code est probablement caché et ne se révèle qu'à l'exécution.", high_entropy.join(", ")), "À éviter si l'éditeur n'est pas connu."));
    }
    if !rwx.is_empty() {
        out.push(Finding::new(Level::Medium, "Section à la fois modifiable et exécutable", format!("{} : le programme peut écrire du code puis l'exécuter, ce qui est typique de l'auto-modification.", rwx.join(", ")), "Vérifiez l'éditeur."));
    }
    if !empty_raw.is_empty() {
        out.push(Finding::new(Level::Medium, "Section vide sur le disque mais grande en mémoire", format!("{} : le code sera décompressé dans cet espace au lancement.", empty_raw.join(", ")), "Typique des programmes compressés."));
    }
    // « Overlay » : octets après la dernière section. Signalé s'il dépasse 4 Kio et 30 % du fichier (installateurs, mais aussi charges cachées).
    let overlay = bytes.len().saturating_sub(raw_end);
    if raw_end > 0 && overlay > 4096 && overlay * 100 / bytes.len().max(1) > 30 {
        out.push(Finding::new(Level::Low, "Données ajoutées après la fin du programme", format!("{} Ko ({} % du fichier) à la suite du programme : fréquent pour les installateurs, mais aussi pour cacher une charge utile.", overlay / 1024, overlay * 100 / bytes.len()), "Vérifiez la signature et l'éditeur."));
    }
    // Point d'entrée hors de la section de code.
    let entry = pe.entry as u32;
    if entry != 0 && !pe.is_lib {
        let in_code = pe.sections.iter().any(|s| {
            s.characteristics & 0x2000_0000 != 0 && entry >= s.virtual_address && entry < s.virtual_address + s.virtual_size.max(s.size_of_raw_data)
        });
        if !in_code {
            out.push(Finding::new(Level::High, "Point d'entrée hors du code", "Le programme démarre dans une zone qui n'est pas prévue pour du code : technique des programmes compressés ou infectés.", "Ne l'exécutez pas."));
        }
    }
    if pe.header.coff_header.time_date_stamp == 0 {
        out.push(Finding::info("Date de compilation effacée", "La date de fabrication est à zéro : certains compilateurs le font, mais c'est aussi un moyen de masquer l'origine."));
    // 4 102 444 800 = 1er janvier 2100 en secondes Unix : au-delà, l'horodatage est forcément falsifié.
    } else if pe.header.coff_header.time_date_stamp > 4_102_444_800 {
        out.push(Finding::new(Level::Low, "Date de compilation impossible", "La date de fabrication est dans un futur lointain : valeur falsifiée.", "Vérifiez l'éditeur."));
    }
    let signed = pe.header.optional_header.as_ref().and_then(|o| o.data_directories.get_certificate_table().copied()).is_some_and(|d| d.size > 0);
    out.push(Finding::info("Signature numérique intégrée", if signed { "Le fichier contient une signature (sa validité est vérifiée séparément sous Windows)." } else { "Aucune signature numérique : on ne peut pas vérifier l'éditeur." }));
    if !signed {
        out.push(Finding::new(Level::Low, "Programme non signé", "Un logiciel d'un éditeur sérieux est presque toujours signé. L'absence de signature ne prouve rien, mais empêche de vérifier l'auteur.", "Téléchargez-le seulement depuis le site officiel de l'éditeur."));
    }

    let imports: Vec<String> = pe.imports.iter().map(|i| i.name.to_string()).collect();
    if imports.len() < 8 && !pe.is_lib {
        out.push(Finding::new(Level::Medium, "Presque aucune fonction importée", format!("Seulement {} fonction(s) déclarée(s) : le programme charge le reste dynamiquement pour ne pas être lu facilement.", imports.len()), "Typique des programmes compressés."));
    }
    // Un programme qui n'importe presque que `LoadLibrary`/`GetProcAddress` résout ses fonctions à l'exécution pour masquer ce qu'il fait.
    let dyn_loaders = ["LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LoadLibraryExA", "LoadLibraryExW"];
    let dyn_count = imports.iter().filter(|n| dyn_loaders.contains(&n.as_str())).count();
    if dyn_count >= 2 && imports.len() < 25 {
        out.push(Finding::new(Level::Low, "Imports chargés dynamiquement", "LoadLibrary et GetProcAddress dominent les imports : le programme cache les fonctions qu'il utilise.", "À considérer avec les autres signes."));
    }
    for g in GROUPS {
        let hit: Vec<&str> = g.names.iter().copied().filter(|n| imports.iter().any(|i| i == n)).collect();
        if hit.len() >= g.min {
            out.push(Finding::new(g.level, g.title, format!("{} Fonctions repérées : {}.", g.detail, hit.join(", ")), if g.level <= Level::Medium { "Vérifiez que l'éditeur est connu avant de l'exécuter." } else { "" }));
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
            out.push(Finding::info("Type de programme", format!("Exécutable Linux {}.", if elf.is_64 { "64 bits" } else { "32 bits" })));
            if elf.section_headers.is_empty() {
                out.push(Finding::new(Level::Medium, "Aucune table de sections", "Le programme a été dépouillé de sa table de sections, ce que font les compresseurs (UPX) et certains logiciels malveillants.", "Vérifiez la provenance."));
            }
            // `p_flags` : bit 1 = exécutable, 2 = inscriptible, 4 = lisible ; 7 = les trois à la fois, sur un segment chargé en mémoire.
            let rwx = elf.program_headers.iter().any(|p| p.p_type == goblin::elf::program_header::PT_LOAD && p.p_flags & 7 == 7);
            if rwx {
                out.push(Finding::new(Level::Medium, "Segment modifiable et exécutable", "Une zone mémoire est à la fois inscriptible et exécutable : auto-modification ou code injecté.", "Vérifiez la provenance."));
            }
            let libs = elf.libraries.len();
            if libs == 0 && !elf.section_headers.is_empty() {
                out.push(Finding::info("Programme autonome", "Aucune bibliothèque externe (compilation statique)."));
            }
            let sus = ["ptrace", "fork", "execve", "dlopen", "mprotect", "setuid", "prctl"];
            let found: Vec<&str> = sus.iter().copied().filter(|s| elf.dynsyms.iter().any(|d| elf.dynstrtab.get_at(d.st_name) == Some(s))).collect();
            if found.len() >= 4 {
                out.push(Finding::new(Level::Low, "Appels système sensibles", format!("Fonctions repérées : {}.", found.join(", ")), "Vérifiez la provenance."));
            }
        }
        Err(e) => out.push(Finding::new(Level::High, "Programme Linux illisible", format!("L'en-tête annonce un exécutable Linux mais sa structure est incorrecte ({e})."), "Ne l'exécutez pas.")),
    }
    // Marque laissée par UPX dans les binaires qu'il compresse.
    if bytes.windows(4).take(4096).any(|w| w == b"UPX!") || bytes.windows(4).any(|w| w == b"UPX!") {
        out.push(Finding::new(Level::Medium, "Programme compressé avec UPX", "La marque UPX est présente : le vrai code est compressé.", "Redoublez de prudence si l'éditeur n'est pas connu."));
    }
    if entropy(&bytes[..bytes.len().min(4 * 1024 * 1024)]) > 7.4 {
        out.push(Finding::new(Level::Medium, "Contenu presque aléatoire", "Le fichier est chiffré ou compressé : son contenu réel est caché.", "À éviter si l'origine est inconnue."));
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
