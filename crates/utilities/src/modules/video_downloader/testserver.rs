//! Faux serveur de vidéos pour les essais de reprise : prend en charge `Range` / `If-Range`, les
//! validateurs (`ETag`, `Last-Modified`) et coupe volontairement certaines connexions.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

/// Taille des vidéos servies.
pub const SIZE: usize = 600 * 1024;
const LAST_MODIFIED: &str = "Wed, 01 Jan 2031 00:00:00 GMT";

/// Contenu reconnaissable de la version `version` d'une vidéo.
pub fn clip(version: u8) -> Vec<u8> {
    (0..SIZE).map(|i| ((i + version as usize * 7) % 251) as u8).collect()
}

/// Serveur lancé : son adresse et le journal des requêtes (`chemin|Range|If-Range`).
pub struct Server {
    pub url: String,
    pub log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// Requêtes reçues pour ce chemin, dans l'ordre.
    pub fn requests(&self, path: &str) -> Vec<String> {
        let prefix = format!("{path}|");
        self.log.lock().unwrap().iter().filter(|l| l.starts_with(&prefix)).cloned().collect()
    }
}

struct Route {
    etag: Option<&'static str>,
    last_modified: bool,
    honors_range: bool,
    /// Les `cut_first` premières requêtes sont coupées après `cut_after` octets de corps.
    cut_first: u32,
    cut_after: usize,
}

const PLAIN: Route = Route { etag: Some("\"a1\""), last_modified: true, honors_range: true, cut_first: 0, cut_after: 0 };

/// Comportement du chemin demandé ; `None` pour un 404.
fn route(path: &str) -> Option<Route> {
    Some(match path {
        "/ok.mp4" | "/second.mp4" | "/late.mp4" => PLAIN,
        // Coupée une fois après 200 Ko, puis servie normalement.
        "/flaky.mp4" => Route { cut_first: 1, cut_after: 200 * 1024, ..PLAIN },
        // Coupée deux fois après 100 Ko : 2 tentatives ne suffisent pas, une 3e (autre exécution) oui.
        "/flaky2.mp4" => Route { cut_first: 2, cut_after: 100 * 1024, ..PLAIN },
        // Fichier modifié entre deux requêtes (voir `handle`).
        "/changes.mp4" => Route { etag: Some("\"c1\""), last_modified: false, cut_first: 1, cut_after: 200 * 1024, ..PLAIN },
        // Valide un `If-Range` mais ignore toujours `Range`.
        "/norange.mp4" => Route { honors_range: false, cut_first: 1, cut_after: 200 * 1024, ..PLAIN },
        // Seulement un ETag faible : reprise interdite.
        "/weak.mp4" => Route { etag: Some("W/\"w\""), last_modified: false, cut_first: 1, cut_after: 200 * 1024, ..PLAIN },
        // Aucun validateur : reprise impossible.
        "/noetag.mp4" => Route { etag: None, last_modified: false, cut_first: 1, cut_after: 200 * 1024, ..PLAIN },
        "/page" => PLAIN,
        _ => return None,
    })
}

/// Lance le serveur sur un port libre de la boucle locale.
pub fn start() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    let hits: Arc<Mutex<HashMap<String, u32>>> = Arc::default();
    let shared = log.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (log, hits) = (shared.clone(), hits.clone());
            thread::spawn(move || handle(stream, &log, &hits));
        }
    });
    Server { url, log }
}

fn handle(mut stream: TcpStream, log: &Mutex<Vec<String>>, hits: &Mutex<HashMap<String, u32>>) {
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            return;
        }
        request.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&request).to_string();
    let path = text.lines().next().unwrap_or_default().split(' ').nth(1).unwrap_or("/").to_string();
    let header = |name: &str| {
        text.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
        })
    };
    let (range, if_range) = (header("range"), header("if-range"));
    log.lock().unwrap().push(format!("{path}|{}|{}", range.as_deref().unwrap_or("-"), if_range.as_deref().unwrap_or("-")));
    let hit = {
        let mut hits = hits.lock().unwrap();
        let n = hits.entry(path.clone()).or_insert(0);
        *n += 1;
        *n
    };

    let Some(config) = route(&path) else {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    };
    // `/late.mp4` n'existe pas encore à la première requête.
    if path == "/late.mp4" && hit == 1 {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    if path == "/page" {
        let html = "<html><body>Une page</body></html>";
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}", html.len());
        return;
    }
    // Le fichier change dès la deuxième requête : autre contenu, autre ETag.
    let (version, etag) = if path == "/changes.mp4" && hit > 1 { (2, Some("\"c2\"")) } else { (1, config.etag) };
    let body = clip(version);
    let last_modified = config.last_modified.then_some(LAST_MODIFIED);
    let validator_matches = |value: &str| Some(value) == etag || Some(value) == last_modified;

    let start = range
        .as_deref()
        .filter(|_| config.honors_range)
        .and_then(|r| r.strip_prefix("bytes="))
        .and_then(|r| r.strip_suffix('-'))
        .and_then(|r| r.parse::<usize>().ok())
        .filter(|_| if_range.as_deref().is_none_or(validator_matches));
    if start.is_some_and(|s| s >= body.len()) {
        let _ = write!(stream, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", body.len());
        return;
    }
    let (status, from) = match start {
        Some(start) => ("206 Partial Content", start),
        None => ("200 OK", 0),
    };
    let slice = &body[from..];
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Type: video/mp4\r\nContent-Length: {}\r\nConnection: close\r\n", slice.len());
    if config.honors_range {
        head.push_str("Accept-Ranges: bytes\r\n");
    }
    if let Some(etag) = etag {
        head.push_str(&format!("ETag: {etag}\r\n"));
    }
    if let Some(date) = last_modified {
        head.push_str(&format!("Last-Modified: {date}\r\n"));
    }
    if from > 0 {
        head.push_str(&format!("Content-Range: bytes {from}-{}/{}\r\n", body.len() - 1, body.len()));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let cut = hit <= config.cut_first;
    let sendable = if cut { config.cut_after.min(slice.len()) } else { slice.len() };
    for chunk in slice[..sendable].chunks(32 * 1024) {
        if stream.write_all(chunk).is_err() {
            return;
        }
    }
    let _ = stream.flush();
    // En cas de coupure, la connexion se ferme ici, avant la fin annoncée par `Content-Length`.
}
