use crate::{Check, INPUT, tar};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, symlink_metadata};
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

struct Location {
    at: usize,
    size: usize,
    used: bool,
}

pub struct Store {
    directory: Option<File>,
    archive: Option<Source>,
    index: BTreeMap<String, Location>,
}

fn open(name: &str) -> io::Result<File> {
    // Refuse links and avoid blocking on a FIFO before checking file type.
    OpenOptions::new().read(true).custom_flags(0o400000 | 0o4000).open(name)
}

// A slice of one regular file or a private, segmented stdin spool.
// Positional reads let the index and each selected blob share descriptors.
const PART: usize = 128 * crate::MIB;
pub struct Source {
    files: std::rc::Rc<Vec<File>>,
    stamp: Option<(u64, i64, i64)>,
    pos: usize,
    end: usize,
}

fn stamp(file: &File) -> Check<(u64, i64, i64)> {
    let m = file.metadata().map_err(|_| "file metadata")?;
    if !m.is_file() { return Err("file type"); }
    Ok((m.len(), m.ctime(), m.ctime_nsec()))
}

fn temporary() -> Check<File> {
    let directory = std::env::temp_dir();
    // Some overlay filesystems lack Linux O_TMPFILE. A fallback name
    // may exist only while the file is empty. Never follow or reuse it.
    if let Ok(file) = OpenOptions::new().read(true).write(true).mode(0o600)
        .custom_flags(0o20200200).open(&directory) {
        return Ok(file);
    }
    for attempt in 0..64 {
        let path = directory.join(format!(".layertrail-{}-{}", std::process::id(), attempt));
        match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path) {
            Ok(file) => {
                std::fs::remove_file(&path).map_err(|_| "cannot unlink stdin copy")?;
                if file.metadata().map_err(|_| "stdin copy metadata")?.nlink() != 0 {
                    return Err("stdin copy has a name");
                }
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => break,
        }
    }
    Err("cannot create stdin copy in TMPDIR")
}

impl Source {
    fn file(file: File, limit: usize) -> Check<Self> {
        let info = stamp(&file)?;
        if info.0 > limit as u64 { return Err("file size limit"); }
        Ok(Self { files: std::rc::Rc::new(vec![file]), stamp: Some(info), pos: 0, end: info.0 as usize })
    }

    fn spool() -> Check<Self> {
        let mut files = Vec::new();
        let mut end = 0;
        let mut buf = vec![0; 262144];
        let stdin = io::stdin();
        let mut input = stdin.lock();
        loop {
            let n = input.read(&mut buf).map_err(|_| "stdin read")?;
            if n == 0 { break; }
            if n > INPUT - end { return Err("archive limit"); }
            let mut rest = &buf[..n];
            while !rest.is_empty() {
                if end % PART == 0 {
                    files.push(temporary()?);
                }
                let count = rest.len().min(PART - end % PART);
                files.last_mut().ok_or("stdin spool")?.write_all(&rest[..count])
                    .map_err(|_| "cannot write stdin copy in TMPDIR")?;
                rest = &rest[count..];
                end += count;
            }
        }
        Ok(Self { files: std::rc::Rc::new(files), stamp: None, pos: 0, end })
    }

    fn slice(&self, at: usize, size: usize) -> Check<Self> {
        if at > self.end || size > self.end - at { return Err("archive slice"); }
        Ok(Self { files: self.files.clone(), stamp: self.stamp, pos: at, end: at + size })
    }

    pub fn len(&self) -> usize { self.end - self.pos }

    pub fn read(&mut self, buf: &mut [u8]) -> Check<usize> {
        let count = self.len().min(buf.len());
        let mut done = 0;
        while done < count {
            let (index, offset, n) = if self.stamp.is_some() {
                (0, self.pos, count - done)
            } else {
                (self.pos / PART, self.pos % PART, (count - done).min(PART - self.pos % PART))
            };
            self.files[index].read_exact_at(&mut buf[done..done + n], offset as u64)
                .map_err(|_| "short file")?;
            self.pos += n;
            done += n;
        }
        if self.pos == self.end { self.check()?; }
        Ok(count)
    }

    fn check(&self) -> Check<()> {
        if let Some(before) = self.stamp {
            let f = &self.files[0];
            if stamp(f)? != before || f.read_at(&mut [0], before.0).map_err(|_| "EOF check")? != 0 {
                return Err("file changed during scan");
            }
        }
        Ok(())
    }
}

fn child(parent: &File, part: &str) -> String {
    format!("/proc/self/fd/{}/{}", parent.as_raw_fd(), part)
}

// Skopeo writes an extra legacy name for each regular Docker layer.
// Recognize only a back-reference. Never index or open a link as a blob.
fn legacy_alias(member: &tar::Member, index: &BTreeMap<String, Location>) -> bool {
    let Some(dir) = member.path.strip_suffix("/layer.tar") else { return false; };
    let Some(target) = member.target.strip_prefix("../") else { return false; };
    let Some(stem) = target.strip_suffix(".tar") else { return false; };
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    hex(dir) && hex(stem) && index.contains_key(target)
}

impl Store {
    pub fn input(path: &str, budget: &mut tar::Budget) -> Check<Self> {
        let mut index = BTreeMap::new();
        let raw = if path == "-" {
            if io::stdin().is_terminal() { return Err("no image, try docker save IMAGE | layertrail or see --help"); }
            Source::spool()?
        } else {
            let file = open(path).map_err(|_| "cannot open the archive or folder, check the path. A link is refused")?;
            if file.metadata().map_err(|_| "input metadata")?.is_dir() {
                return Ok(Self { directory: Some(file), archive: None, index });
            }
            Source::file(file, INPUT)?
        };

        if raw.len() == 0 { return Err(if path == "-" { "stdin is empty" } else { "the file is empty" }); }
        let mut head = [0; 4];
        raw.slice(0, raw.len().min(4))?.read(&mut head)?;
        if crate::compression::format(&head) != "tar" { return Err("compressed archive, decompress it first"); }

        let mut archive = tar::Tar::new(crate::reader::Reader::new(raw.slice(0, raw.len())?, None, INPUT)?);
        let mut sent = Vec::new();
        while let Some(member) = archive.next(budget, true)? {
            if sent.len() >= 8192 { return Err("outer member limit"); }
            sent.push((member.header as u64, ()));
            if member.kind == tar::DIR { continue; }
            if member.kind == tar::SYM && legacy_alias(&member, &index) { continue; }
            if member.kind != tar::FILE { return Err("outer archive link"); }
            index.insert(member.path, Location { at: member.offset, size: member.size, used: false });
        }
        archive.extend(Vec::new(), sent)?;
        Ok(Self { directory: None, archive: Some(raw), index })
    }

    pub fn has(&self, name: &str) -> Check<bool> {
        let Some(root) = &self.directory else { return Ok(self.index.contains_key(name)); };
        match symlink_metadata(child(root, name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err("layout metadata"),
        }
    }

    pub fn load(&mut self, path: &str, limit: usize) -> Check<Vec<u8>> {
        let mut file = self.source(path, limit)?;
        let mut bytes = vec![0; file.len()];
        file.read(&mut bytes)?;
        Ok(bytes)
    }

    pub fn source(&mut self, path: &str, limit: usize) -> Check<Source> {
        if let Some(root) = &self.directory {
            let mut parts = path.split('/');
            let mut part = parts.next().ok_or("empty layout path")?;
            let mut parent = None;
            loop {
                if part.is_empty() || part == "." || part == ".." || part.contains('\0') {
                    return Err("unsafe layout path");
                }
                let file = open(&child(parent.as_ref().unwrap_or(root), part))
                    .map_err(|_| "a part of the OCI layout is missing, unreadable or a link")?;
                let Some(next) = parts.next() else { return Source::file(file, limit); };
                if !file.metadata().map_err(|_| "layout metadata")?.is_dir() {
                    return Err("layout parent type");
                }
                parent = Some(file);
                part = next;
            }
        }
        let item = self.index.get_mut(path).ok_or("missing archive member")?;
        if item.size > limit { return Err("member size limit"); }
        item.used = true;
        self.archive.as_ref().ok_or("missing input")?.slice(item.at, item.size)
    }

    pub fn outside(&self) -> Check<Option<(usize, usize)>> {
        let Some(source) = &self.archive else { return Ok(None); };
        source.check()?;
        let (mut count, mut bytes) = (0, 0);
        for entry in self.index.values() {
            if !entry.used {
                count += 1;
                bytes += entry.size;
            }
        }
        Ok(Some((count, bytes)))
    }
}
