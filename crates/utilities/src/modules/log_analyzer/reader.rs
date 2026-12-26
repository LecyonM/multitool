//! Lecture d'un journal ligne par ligne : fichier brut ou compressé en gzip (les journaux « tournés » : `access.log.2.gz`), lignes de
//! longueur bornée, avancement d'après les octets lus dans le fichier lui-même.

use std::cell::Cell;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::rc::Rc;

use flate2::read::MultiGzDecoder;

/// Une ligne plus longue que cela est tronquée et comptée à part (une « ligne » de plusieurs mégaoctets n'est pas un journal).
pub const MAX_LINE: usize = 64 * 1024;

/// Compte les octets lus dans le fichier (compressé ou non) pour l'avancement.
struct Counting<R> {
    inner: R,
    read: Rc<Cell<u64>>,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read.set(self.read.get() + n as u64);
        Ok(n)
    }
}

pub struct Lines {
    inner: Box<dyn BufRead>,
    buffer: Vec<u8>,
    read: Rc<Cell<u64>>,
    size: u64,
    pub compressed: bool,
    pub too_long: u64,
}

impl Lines {
    pub fn open(path: &Path) -> io::Result<Lines> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let mut magic = [0u8; 2];
        let got = file.read(&mut magic)?;
        let compressed = got == 2 && magic == [0x1f, 0x8b];
        drop(file);
        let read = Rc::new(Cell::new(0));
        let counted = Counting { inner: File::open(path)?, read: read.clone() };
        let inner: Box<dyn BufRead> = if compressed { Box::new(BufReader::with_capacity(256 * 1024, MultiGzDecoder::new(counted))) } else { Box::new(BufReader::with_capacity(256 * 1024, counted)) };
        Ok(Lines { inner, buffer: Vec::with_capacity(512), read, size, compressed, too_long: 0 })
    }

    /// Part du fichier lue, entre 0 et 1.
    pub fn fraction(&self) -> f64 {
        if self.size == 0 {
            1.0
        } else {
            (self.read.get() as f64 / self.size as f64).min(1.0)
        }
    }

    /// Ligne suivante sans son retour à la ligne ; `None` à la fin. Une ligne trop longue est tronquée à `MAX_LINE` octets et le reste jeté.
    pub fn next_line(&mut self) -> io::Result<Option<&[u8]>> {
        self.buffer.clear();
        let mut truncated = false;
        let mut any = false;
        loop {
            let chunk = self.inner.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            any = true;
            let (take, found) = match chunk.iter().position(|&b| b == b'\n') {
                Some(i) => (i + 1, true),
                None => (chunk.len(), false),
            };
            let room = MAX_LINE.saturating_sub(self.buffer.len());
            let keep = (take - usize::from(found)).min(room);
            if keep < take - usize::from(found) {
                truncated = true;
            }
            self.buffer.extend_from_slice(&chunk[..keep]);
            self.inner.consume(take);
            if found {
                break;
            }
        }
        if !any {
            return Ok(None);
        }
        if truncated {
            self.too_long += 1;
        }
        while self.buffer.last() == Some(&b'\r') {
            self.buffer.pop();
        }
        Ok(Some(&self.buffer))
    }
}
