//! Accès à libpcap (Linux, macOS) ou Npcap (Windows), **chargé à l'exécution** : Multitool se compile
//! et se lance sans eux, et l'outil explique quoi installer s'ils manquent. Aucune bibliothèque n'est
//! embarquée (la licence de Npcap l'interdit).

use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use libloading::Library;

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: c_uint,
}

#[repr(C)]
struct Timeval {
    sec: c_long,
    #[cfg(target_os = "macos")]
    usec: i32,
    #[cfg(not(target_os = "macos"))]
    usec: c_long,
}

/// Début de `struct pcap_pkthdr` (certaines versions ajoutent des champs à la suite : sans importance).
#[repr(C)]
struct PktHdr {
    ts: Timeval,
    caplen: c_uint,
    len: c_uint,
}

#[repr(C)]
struct BpfProgram {
    len: c_uint,
    insns: *mut c_void,
}

type FindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type OpenLive = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
type Close = unsafe extern "C" fn(*mut c_void);
type NextEx = unsafe extern "C" fn(*mut c_void, *mut *mut PktHdr, *mut *const u8) -> c_int;
type DataLink = unsafe extern "C" fn(*mut c_void) -> c_int;
type GetErr = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type Compile = unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, c_uint) -> c_int;
type SetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
type FreeCode = unsafe extern "C" fn(*mut BpfProgram);
type Stats = unsafe extern "C" fn(*mut c_void, *mut c_uint) -> c_int;

struct Lib {
    _library: Library,
    findalldevs: FindAllDevs,
    freealldevs: FreeAllDevs,
    open_live: OpenLive,
    close: Close,
    next_ex: NextEx,
    setnonblock: unsafe extern "C" fn(*mut c_void, c_int, *mut c_char) -> c_int,
    datalink: DataLink,
    geterr: GetErr,
    compile: Compile,
    setfilter: SetFilter,
    freecode: FreeCode,
    stats: Stats,
}

unsafe impl Send for Lib {}
unsafe impl Sync for Lib {}

/// Ce qu'il faut installer, selon le système.
pub fn install_hint() -> &'static str {
    if cfg!(windows) {
        "Installez Npcap (gratuit pour un usage personnel) : https://npcap.com, en laissant cochée l'option « Support raw 802.11 » désactivée et « Restrict access to Administrators » décochée si vous voulez capturer sans droits administrateur, puis relancez Multitool."
    } else if cfg!(target_os = "macos") {
        "libpcap est normalement fourni avec macOS. La capture demande l'accès aux interfaces : lancez Multitool avec les droits administrateur, ou installez les « ChmodBPF » fournis avec Wireshark."
    } else {
        "Installez libpcap (Debian/Ubuntu : sudo apt install libpcap0.8 ; Fedora : sudo dnf install libpcap), puis donnez le droit de capturer : lancez Multitool avec sudo, ou une seule fois sudo setcap cap_net_raw,cap_net_admin=eip sur l'exécutable."
    }
}

fn candidates() -> Vec<String> {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        vec![format!(r"{root}\System32\Npcap\wpcap.dll"), "wpcap.dll".into()]
    } else if cfg!(target_os = "macos") {
        vec!["/usr/lib/libpcap.A.dylib".into(), "libpcap.A.dylib".into(), "libpcap.dylib".into()]
    } else {
        vec!["libpcap.so.1".into(), "libpcap.so.0.8".into(), "libpcap.so".into()]
    }
}

fn open_library(path: &str) -> Result<Library, libloading::Error> {
    #[cfg(windows)]
    {
        use libloading::os::windows::{Library as WinLibrary, LOAD_WITH_ALTERED_SEARCH_PATH};
        // Npcap range ses DLL (Packet.dll…) à côté de wpcap.dll : on cherche aussi dans ce dossier.
        unsafe { WinLibrary::load_with_flags(path, LOAD_WITH_ALTERED_SEARCH_PATH) }.map(Into::into)
    }
    #[cfg(not(windows))]
    {
        unsafe { Library::new(path) }
    }
}

fn load() -> Result<Lib, String> {
    let mut last = String::new();
    for path in candidates() {
        match open_library(&path) {
            Ok(library) => return bind(library),
            Err(error) => last = error.to_string(),
        }
    }
    Err(format!("libpcap / Npcap est introuvable ({last}). {}", install_hint()))
}

fn bind(library: Library) -> Result<Lib, String> {
    macro_rules! sym {
        ($name:literal) => {
            *unsafe { library.get($name) }
                .map_err(|e| format!("Fonction {} absente de libpcap : {e}", String::from_utf8_lossy(&$name[..$name.len() - 1])))?
        };
    }
    Ok(Lib {
        findalldevs: sym!(b"pcap_findalldevs\0"),
        freealldevs: sym!(b"pcap_freealldevs\0"),
        open_live: sym!(b"pcap_open_live\0"),
        close: sym!(b"pcap_close\0"),
        next_ex: sym!(b"pcap_next_ex\0"),
        setnonblock: sym!(b"pcap_setnonblock\0"),
        datalink: sym!(b"pcap_datalink\0"),
        geterr: sym!(b"pcap_geterr\0"),
        compile: sym!(b"pcap_compile\0"),
        setfilter: sym!(b"pcap_setfilter\0"),
        freecode: sym!(b"pcap_freecode\0"),
        stats: sym!(b"pcap_stats\0"),
        _library: library,
    })
}

fn lib() -> Result<Arc<Lib>, String> {
    static LIB: OnceLock<Result<Arc<Lib>, String>> = OnceLock::new();
    LIB.get_or_init(|| load().map(Arc::new)).clone()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub description: String,
    pub loopback: bool,
}

impl Interface {
    pub fn label(&self) -> String {
        let kind = if self.loopback { " (boucle locale)" } else { "" };
        if self.description.is_empty() || self.description == self.name {
            format!("{}{kind}", self.name)
        } else {
            format!("{}{kind} : {}", self.description, short(&self.name))
        }
    }
}

/// Sous Windows les noms sont `\Device\NPF_{GUID}` : on n'en garde que la fin.
fn short(name: &str) -> String {
    name.rsplit('\\').next().unwrap_or(name).to_string()
}

fn c_text(ptr: *const c_char) -> String {
    if ptr.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
    }
}

pub fn list_interfaces() -> Result<Vec<Interface>, String> {
    let lib = lib()?;
    let mut errbuf = vec![0 as c_char; 256];
    let mut head: *mut PcapIf = std::ptr::null_mut();
    if unsafe { (lib.findalldevs)(&mut head, errbuf.as_mut_ptr()) } != 0 {
        return Err(format!("Liste des interfaces impossible : {}", c_text(errbuf.as_ptr())));
    }
    let mut found = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        let item = unsafe { &*cursor };
        found.push(Interface {
            name: c_text(item.name),
            description: c_text(item.description),
            loopback: item.flags & 1 != 0,
        });
        cursor = item.next;
    }
    if !head.is_null() {
        unsafe { (lib.freealldevs)(head) };
    }
    Ok(found)
}

/// Un paquet lu sur l'interface.
#[derive(Debug, Clone)]
pub struct RawPacket {
    pub ts_sec: i64,
    pub ts_usec: u32,
    /// Longueur réelle sur le câble (peut dépasser `data.len()` si la capture est tronquée).
    pub wire_len: u32,
    pub data: Vec<u8>,
}

pub enum Next {
    Packet(RawPacket),
    Timeout,
    End,
    Failed(String),
}

pub struct Capture {
    lib: Arc<Lib>,
    handle: *mut c_void,
    pub link_type: i32,
}

unsafe impl Send for Capture {}

impl Capture {
    /// Ouvre l'interface. `bpf` est un filtre de capture (syntaxe tcpdump), vide = tout.
    pub fn open(interface: &str, promiscuous: bool, bpf: &str) -> Result<Self, String> {
        let lib = lib()?;
        let name = CString::new(interface).map_err(|_| "Nom d'interface invalide".to_string())?;
        let mut errbuf = vec![0 as c_char; 256];
        let handle = unsafe { (lib.open_live)(name.as_ptr(), 65_535, promiscuous as c_int, 100, errbuf.as_mut_ptr()) };
        if handle.is_null() {
            let message = c_text(errbuf.as_ptr());
            let denied = message.to_lowercase().contains("permission") || message.to_lowercase().contains("operation not permitted");
            return Err(if denied {
                format!("Accès refusé à l'interface « {interface} » : {message}. {}", install_hint())
            } else {
                format!("Ouverture de « {interface} » impossible : {message}")
            });
        }
        // Lecture non bloquante : sinon certains pilotes ne rendent jamais la main quand le réseau est calme.
        unsafe { (lib.setnonblock)(handle, 1, errbuf.as_mut_ptr()) };
        let mut capture = Capture { link_type: unsafe { (lib.datalink)(handle) }, lib, handle };
        if !bpf.trim().is_empty() {
            capture.set_filter(bpf.trim())?;
        }
        Ok(capture)
    }

    fn set_filter(&mut self, bpf: &str) -> Result<(), String> {
        let text = CString::new(bpf).map_err(|_| "Filtre de capture invalide".to_string())?;
        let mut program = BpfProgram { len: 0, insns: std::ptr::null_mut() };
        if unsafe { (self.lib.compile)(self.handle, &mut program, text.as_ptr(), 1, 0xffff_ffff) } != 0 {
            return Err(format!("Filtre de capture « {bpf} » invalide : {}", self.error()));
        }
        let status = unsafe { (self.lib.setfilter)(self.handle, &mut program) };
        unsafe { (self.lib.freecode)(&mut program) };
        if status != 0 {
            return Err(format!("Filtre de capture refusé : {}", self.error()));
        }
        Ok(())
    }

    fn error(&self) -> String {
        c_text(unsafe { (self.lib.geterr)(self.handle) })
    }

    pub fn next(&mut self) -> Next {
        let mut header: *mut PktHdr = std::ptr::null_mut();
        let mut data: *const u8 = std::ptr::null();
        match unsafe { (self.lib.next_ex)(self.handle, &mut header, &mut data) } {
            1 if !header.is_null() && !data.is_null() => {
                let h = unsafe { &*header };
                let bytes = unsafe { std::slice::from_raw_parts(data, h.caplen as usize) }.to_vec();
                let usec = if (0..1_000_000).contains(&(h.ts.usec as i64)) { h.ts.usec as u32 } else { 0 };
                Next::Packet(RawPacket { ts_sec: h.ts.sec as i64, ts_usec: usec, wire_len: h.len, data: bytes })
            }
            0 => Next::Timeout,
            -2 => Next::End,
            _ => Next::Failed(self.error()),
        }
    }

    /// Paquets perdus par le système faute de temps (0 si l'information n'existe pas).
    pub fn kernel_drops(&self) -> u64 {
        // La structure de Windows est plus grande que celle d'Unix : on réserve de la place.
        let mut stats = [0 as c_uint; 16];
        if unsafe { (self.lib.stats)(self.handle, stats.as_mut_ptr()) } == 0 {
            u64::from(stats[1]) + u64::from(stats[2])
        } else {
            0
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        unsafe { (self.lib.close)(self.handle) };
    }
}

/// Écrit un fichier `.pcap` classique, lisible par Wireshark et tcpdump.
pub fn write_pcap<'a>(
    path: &Path,
    link_type: i32,
    packets: impl Iterator<Item = (i64, u32, u32, &'a [u8])>,
) -> std::io::Result<usize> {
    let mut out = BufWriter::new(File::create(path)?);
    out.write_all(&0xa1b2_c3d4u32.to_le_bytes())?;
    out.write_all(&2u16.to_le_bytes())?;
    out.write_all(&4u16.to_le_bytes())?;
    out.write_all(&0i32.to_le_bytes())?;
    out.write_all(&0u32.to_le_bytes())?;
    out.write_all(&65_535u32.to_le_bytes())?;
    out.write_all(&(link_type as u32).to_le_bytes())?;
    let mut count = 0;
    for (sec, usec, wire_len, data) in packets {
        out.write_all(&(sec as u32).to_le_bytes())?;
        out.write_all(&usec.to_le_bytes())?;
        out.write_all(&(data.len() as u32).to_le_bytes())?;
        out.write_all(&wire_len.max(data.len() as u32).to_le_bytes())?;
        out.write_all(data)?;
        count += 1;
    }
    out.flush()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcap_file_has_the_classic_layout() {
        let path = std::env::temp_dir().join(format!("mt-pcap-{}.pcap", std::process::id()));
        let data = [1u8, 2, 3, 4];
        let n = write_pcap(&path, 1, [(1_700_000_000i64, 250_000u32, 60u32, &data[..])].into_iter()).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(n, 1);
        assert_eq!(bytes.len(), 24 + 16 + 4);
        assert_eq!(&bytes[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(bytes[36..40].try_into().unwrap()), 60);
        assert_eq!(&bytes[40..], &data);
    }

    #[test]
    fn interface_labels_hide_windows_guids_behind_the_description() {
        let wifi = Interface { name: r"\Device\NPF_{ABC}".into(), description: "Intel Wi-Fi 6".into(), loopback: false };
        assert_eq!(wifi.label(), "Intel Wi-Fi 6 : NPF_{ABC}");
        let lo = Interface { name: "lo".into(), description: String::new(), loopback: true };
        assert_eq!(lo.label(), "lo (boucle locale)");
    }
}
