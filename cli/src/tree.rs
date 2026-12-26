use crate::{Check, MIB, image::hash, tar::{self, FILE, DIR, HARD, SYM}};
use std::collections::{BTreeMap, BTreeSet};

pub const WHITE: &str = "whiteout";
pub const OPAQUE: &str = "opaque";
pub const MARKER: &str = "marker";
pub const DELETED: &str = "deleted";
pub const REPLACED: &str = "replaced";

pub struct Row {
    pub path: String,
    pub target: String,
    pub kind: &'static str,
    pub layer: usize,
    pub size: usize,
    pub digest: Option<String>,
    pub mode: Option<usize>,
    pub origin: Option<usize>,
    pub offset: Option<usize>,
    pub header: Option<u64>,
    pub reason: Option<&'static str>,
    pub lost: Option<usize>,
}

impl Row {
    fn directory(path: String, layer: usize) -> Self {
        Self { path, layer, target: String::new(), kind: DIR, size: 0, digest: None,
            mode: None, origin: None, offset: None, header: None, reason: None, lost: None }
    }

    fn read(member: tar::Member, layer: usize) -> Check<Self> {
        let mut row = Self::directory(member.path, layer);
        row.kind = member.kind;
        row.mode = Some(member.mode);
        row.offset = Some(member.offset);
        row.header = Some(member.header as u64);
        row.target = member.target;
        let (folder, name) = row.path.rsplit_once('/').unwrap_or(("", &row.path));
        if let Some(victim) = name.strip_prefix(".wh.") {
            if member.kind != FILE || member.size != 0 || member.sparse {
                return Err("invalid whiteout");
            }
            row.reason = Some(MARKER);
            if name == ".wh..wh..opq" {
                row.kind = OPAQUE;
                row.target = if folder.is_empty() { ".".to_string() } else { folder.to_string() };
            } else {
                if matches!(victim, "" | "." | "..") || victim.starts_with(".wh.") {
                    return Err("invalid whiteout name");
                }
                row.kind = WHITE;
                row.target = if folder.is_empty() { victim.to_string() } else { format!("{}/{}", folder, victim) };
            }
        } else if member.kind == FILE {
            row.digest = member.digest;
            row.size = member.size;
        } else if member.kind == SYM {
            row.digest = Some(hash(row.target.as_bytes()));
            row.size = row.target.len();
        }
        Ok(row)
    }
}

#[derive(Default)]
struct Node {
    versions: BTreeMap<usize, usize>,
    needs: BTreeSet<usize>,
    white: BTreeSet<usize>,
    opaque: BTreeSet<usize>,
    leaves: BTreeSet<usize>,
}

pub struct Tree {
    rows: Vec<Row>,
    nodes: BTreeMap<String, Node>,
    names: usize,
    work: usize,
}

fn parent(path: &str) -> Option<&str> {
    if path == "." { return None; }
    Some(path.rsplit_once('/').map(|(folder, _)| folder).unwrap_or("."))
}

impl Tree {
    pub fn new() -> Self {
        Self { rows: Vec::new(), nodes: BTreeMap::new(), names: 256 * MIB, work: 20000000 }
    }

    pub fn layer(&mut self, raw: crate::reader::Reader, layer: usize, budget: &mut tar::Budget,
                 blob: &crate::image::Blob, id: &str) -> Check<usize> {
        let mut archive = tar::Tar::new(raw);
        let mut rows = Vec::new();
        while let Some(member) = archive.next(budget, false)? {
            let offset = member.header as u64;
            let row = Row::read(member, layer)?;
            if row.header != Some(offset) { return Err("member origin mismatch"); }
            rows.push((offset, row));
        }
        archive.input.verify(blob, id)?;
        let size = archive.input.position();
        let start = self.rows.len();
        let mut input = archive.extend(std::mem::take(&mut self.rows), rows)?;
        for id in start..input.len() {
            let (earlier, rest) = input.split_at_mut(id);
            self.add(earlier, &mut rest[0])?;
        }
        self.rows = input;
        Ok(size)
    }

    fn node(&mut self, path: &str) -> Check<&mut Node> {
        if !self.nodes.contains_key(path) {
            if self.nodes.len() >= 1000000 { return Err("path count limit"); }
            self.names = self.names.checked_sub(path.len()).ok_or("path memory limit")?;
            self.nodes.insert(path.to_string(), Node::default());
        }
        self.nodes.get_mut(path).ok_or("missing node")
    }

    fn add(&mut self, earlier: &[Row], row: &mut Row) -> Check<()> {
        let layer = row.layer;
        let id = earlier.len();
        let mut above = parent(&row.path);
        while let Some(folder) = above {
            self.work = self.work.checked_sub(1).ok_or("parent work limit")?;
            if folder.rsplit('/').next().unwrap_or("").starts_with(".wh.") {
                return Err("marker ancestor");
            }
            let node = self.node(folder)?;
            if node.leaves.contains(&layer) { return Err("non-directory parent"); }
            node.needs.insert(layer);
            above = parent(folder);
        }

        match row.kind {
            WHITE => {
                let target = self.node(&row.target)?;
                if target.versions.contains_key(&layer) || target.needs.contains(&layer) {
                    return Err("late explicit whiteout");
                }
                target.white.insert(layer);
            }
            OPAQUE => { self.node(&row.target)?.opaque.insert(layer); }
            _ => {
                let node = self.node(&row.path)?;
                if node.versions.insert(layer, id).is_some() { return Err("duplicate definition"); }
                if row.kind != DIR {
                    if node.needs.contains(&layer) { return Err("non-directory parent"); }
                    node.leaves.insert(layer);
                }
                if row.kind == FILE {
                    row.origin = Some(id);
                } else if row.kind == HARD {
                    let old = self.nodes.get(&row.target).and_then(|n| n.versions.get(&layer))
                        .ok_or("forward or nonlocal hard link")?;
                    let source = earlier.get(*old).ok_or("self hard link")?;
                    if source.origin.is_none() { return Err("non-file hard link"); }
                    row.origin = source.origin;
                    row.size = source.size;
                    row.digest = source.digest.clone();
                }
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Check<Vec<Row>> {
        let mut plan = Vec::new();
        let mut slots = vec![(usize::MAX, 0); self.rows.len()];
        for (id, row) in self.rows.iter().enumerate() {
            if row.reason == Some(MARKER) {
                slots[id] = (plan.len(), 0);
                plan.push((3, id as u32));
            }
        }

        let mut visits = 100000000usize;
        for (path, node) in &self.nodes {
            if node.versions.is_empty() && node.needs.is_empty() { continue; }
            let mut erase = node.white.clone();
            let mut above = parent(path);
            while let Some(folder) = above {
                let upper = self.nodes.get(folder).ok_or("missing ancestor")?;
                for set in [&upper.white, &upper.opaque, &upper.leaves] {
                    visits = visits.checked_sub(set.len() + 1).ok_or("projection work limit")?;
                    for &layer in set { erase.insert(layer); }
                }
                above = parent(folder);
            }

            let mut definitions = node.versions.clone();
            let mut changes = erase.clone();
            for &layer in definitions.keys() { changes.insert(layer); }
            if !node.needs.is_empty() {
                let mut events = changes.clone();
                for &layer in &node.needs { events.insert(layer); }
                let mut live = None;
                for layer in events {
                    if erase.contains(&layer) { live = None; }
                    if let Some(&id) = definitions.get(&layer) {
                        live = Some(self.rows[id].kind);
                    } else if node.needs.contains(&layer) {
                        if live.is_some() && live != Some(DIR) { return Err("traversal through leaf"); }
                        if live.is_none() && path != "." {
                            if self.rows.len() >= 2000000 { return Err("implicit directory count"); }
                            self.names = self.names.checked_sub(path.len()).ok_or("implicit path memory")?;
                            definitions.insert(layer, self.rows.len());
                            changes.insert(layer);
                            self.rows.push(Row::directory(path.clone(), layer));
                            slots.push((usize::MAX, 0));
                            live = Some(DIR);
                        }
                    }
                }
            }

            plan.push((0, 0));
            let mut later = None;
            for layer in changes.iter().rev() {
                if let Some(&id) = definitions.get(layer) {
                    if let Some(by) = later {
                        self.rows[id].lost = Some(by);
                        self.rows[id].reason = Some(if definitions.contains_key(&by) { REPLACED } else { DELETED });
                    }
                    slots[id] = (plan.len(), self.rows[id].reason.is_none() as u8);
                    plan.push((1, id as u32));
                } else {
                    plan.push((2, 0));
                }
                later = Some(*layer);
            }
        }

        layercheck::decide(self.rows, &plan, &slots).ok_or("incomplete inventory or visibility mismatch")
    }
}
