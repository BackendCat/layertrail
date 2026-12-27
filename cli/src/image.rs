use crate::{Check, MIB, json::{self, Json}, store::Store};
use std::collections::BTreeSet;

pub struct Blob {
    pub path: String,
    pub digest: Option<String>,
    pub size: Option<usize>,
    pub inline: Option<String>,
}

// A name of a variable. The value itself is dropped here.
pub struct Variable {
    pub name: String,
    pub filled: bool,
}

pub struct Step {
    pub command: &'static str,
    pub args: Vec<Variable>,
    pub ambiguous: bool,
}

pub struct Image {
    pub manifest: Option<String>,
    pub config: String,
    pub layers: Vec<Blob>,
    pub ids: Vec<String>,
    pub steps: Vec<Option<usize>>,
    pub history: Vec<Step>,
    pub env: Vec<Variable>,
    pub repeats: usize,
}

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER: &str = "application/vnd.docker.distribution.manifest.v2+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const LIMIT: usize = 8 * MIB;
const ONE: &str = "expected one image, save a single image and platform";
const DISAGREE: &str = "Docker and OCI manifests disagree";

pub fn hash(bytes: &[u8]) -> String {
    hex_digest(sha256::sha256(bytes))
}

pub fn hex_digest(digest: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn hex(value: &str) -> Check<String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err("invalid SHA-256");
    }
    Ok(value.to_string())
}

fn sha(value: &Json) -> Check<String> {
    hex(value.text()?.strip_prefix("sha256:").ok_or("expected SHA-256")?)
}

// The type only shows that this is a layer. Public images call Zstandard layers gzip, and engines go by
// the first bytes, as the reader does.
fn known(media: &str) -> Check<()> {
    match media {
        "application/vnd.oci.image.layer.v1.tar" |
        "application/vnd.oci.image.layer.nondistributable.v1.tar" |
        "application/vnd.docker.image.rootfs.diff.tar" |
        "application/vnd.oci.image.layer.v1.tar+gzip" |
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip" |
        "application/vnd.docker.image.rootfs.diff.tar.gzip" |
        "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip" |
        "application/vnd.oci.image.layer.v1.tar+zstd" |
        "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd" => Ok(()),
        _ if media.contains("encrypted") => Err("encrypted layer"),
        _ => Err("unsupported layer media type"),
    }
}

impl Blob {
    fn descriptor(desc: &Json) -> Check<Self> {
        let inline = match desc.field("data")? {
            Some(data) => Some(data.text()?.to_string()),
            None => None,
        };
        let digest = sha(desc.get("digest")?)?;
        let path = format!("blobs/sha256/{}", digest);
        let size = desc.get("size")?.number()?;
        Ok(Self { path, digest: Some(digest), size: Some(size), inline })
    }

    pub fn bytes(&self, store: &mut Store, limit: usize) -> Check<Vec<u8>> {
        let raw = store.load(&self.path, limit)?;
        if self.size.is_some_and(|n| n != raw.len()) { return Err("descriptor size mismatch"); }
        if let Some(expected) = &self.digest {
            if hash(&raw) != *expected { return Err("descriptor digest mismatch"); }
        }
        if let Some(data) = &self.inline {
            if !same_data(&raw, data) { return Err("inline descriptor mismatch"); }
        }
        Ok(raw)
    }
}

// OCI descriptor data is a second representation of the same bytes.
// Compare canonical RFC 4648 groups without allocating an extra blob.
pub fn same_data(raw: &[u8], encoded: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if encoded.len() != (raw.len() + 2) / 3 * 4 { return false; }
    for (bytes, group) in raw.chunks(3).zip(encoded.as_bytes().chunks(4)) {
        let a = bytes[0] as usize;
        let b = bytes.get(1).copied().unwrap_or(0) as usize;
        let c = bytes.get(2).copied().unwrap_or(0) as usize;
        if group[0] != ALPHABET[a >> 2] || group[1] != ALPHABET[(a & 3) << 4 | b >> 4]
            || group[2] != (if bytes.len() > 1 { ALPHABET[(b & 15) << 2 | c >> 6] } else { b'=' })
            || group[3] != (if bytes.len() > 2 { ALPHABET[c & 63] } else { b'=' }) {
            return false;
        }
    }
    true
}

fn one(value: &Json) -> Check<&Json> {
    let list = value.list()?;
    if list.len() != 1 { return Err(ONE); }
    Ok(&list[0])
}

fn document(store: &mut Store, name: &str) -> Check<Json> {
    json::parse(&store.load(name, LIMIT)?)
}

fn manifest(store: &mut Store, docker: Option<&Json>) -> Check<(Option<String>, Blob, Vec<Blob>)> {
    let mut legacy = Vec::new();
    let mut config = "";
    if let Some(saved) = docker {
        let item = one(saved)?;
        config = item.get("Config")?.text()?;
        let layers = item.get("Layers")?.list()?;
        if layers.len() > 512 { return Err("Docker layer limit"); }
        for layer in layers {
            let name = layer.text()?;
            if crate::tar::canonical(name, false)? != name { return Err("Docker layer path"); }
            legacy.push(name);
        }
    }

    if !store.has("index.json")? {
        if docker.is_none() || store.has("oci-layout")? { return Err("missing image index"); }
        let digest = hex(config.strip_prefix("blobs/sha256/").or_else(|| config.strip_suffix(".json"))
            .ok_or("Docker config name")?)?;
        let meta = Blob { path: config.to_string(), digest: Some(digest), size: None, inline: None };
        let mut layers = Vec::new();
        for name in legacy {
            let digest = match name.strip_prefix("blobs/sha256/") {
                Some(value) => Some(hex(value)?),
                None => None,
            };
            layers.push(Blob { path: name.to_string(), digest, size: None, inline: None });
        }
        return Ok((None, meta, layers));
    }

    if document(store, "oci-layout")?.get("imageLayoutVersion")?.text()? != "1.0.0" {
        return Err("OCI layout version");
    }
    let index = document(store, "index.json")?;
    if let Some(media) = index.field("mediaType")? {
        if !matches!(media.text()?, INDEX | LIST) { return Err("index media type"); }
    }
    let mut found = None;
    let mut seen = BTreeSet::new();
    let mut waiting = vec![(index, 1)];
    while let Some((index, depth)) = waiting.pop() {
        if index.get("schemaVersion")?.number()? != 2 { return Err("index version"); }
        for desc in index.get("manifests")?.list()? {
            if attestation(desc)? { continue; }
            let blob = Blob::descriptor(desc)?;
            // One image can have several tags.
            if !seen.insert(blob.path.clone()) { continue; }
            if seen.len() > 512 { return Err("image index limit"); }
            // The index keeps naming platforms that were never pulled.
            // Skip those only if manifest.json tells which image was saved.
            if docker.is_some() && !store.has(&blob.path)? { continue; }
            let media = desc.get("mediaType")?.text()?;
            let item = json::parse(&blob.bytes(store, LIMIT)?)?;
            if item.get("schemaVersion")?.number()? != 2 { return Err("manifest version"); }
            if let Some(declared) = item.field("mediaType")? {
                if declared.text()? != media { return Err("manifest media type mismatch"); }
            }
            if media == INDEX || media == LIST {
                if depth == 5 { return Err("index depth limit"); }
                waiting.push((item, depth + 1));
                continue;
            }
            if media != MANIFEST && media != DOCKER { return Err("unknown manifest type"); }
            let settings = item.get("config")?;
            let meta = Blob::descriptor(settings)?;
            if docker.is_some() && config != meta.path { continue; }
            if found.is_some() { return Err(ONE); }
            if !matches!(settings.get("mediaType")?.text()?, "application/vnd.oci.image.config.v1+json"
                | "application/vnd.docker.container.image.v1+json") { return Err("config media type"); }
            let list = item.get("layers")?.list()?;
            if list.len() > 512 { return Err("layer limit"); }
            if docker.is_some() && legacy.len() != list.len() { return Err(DISAGREE); }
            let mut layers = Vec::new();
            for entry in list {
                known(entry.get("mediaType")?.text()?)?;
                let layer = Blob::descriptor(entry)?;
                if docker.is_some() && legacy[layers.len()] != layer.path { return Err(DISAGREE); }
                layers.push(layer);
            }
            found = Some((blob.digest, meta, layers));
        }
    }
    found.ok_or(if docker.is_some() { DISAGREE } else { ONE })
}

// BuildKit lists the provenance of an image beside it, as if it were a platform.
fn attestation(desc: &Json) -> Check<bool> {
    let Some(notes) = desc.field("annotations")? else { return Ok(false); };
    Ok(match notes.field("vnd.docker.reference.type")? {
        Some(kind) => kind.text()? == "attestation-manifest",
        None => false,
    })
}

// Docker can attach a distribution descriptor keyed by the decoded DiffID.
// Never dereference a URL. Require the named local blob to satisfy it.
fn bind_source(layers: &mut [Blob], ids: &[String], key: &str, desc: &Json) -> Check<()> {
    let id = hex(key.strip_prefix("sha256:").ok_or("Docker source DiffID")?)?;
    known(desc.get("mediaType")?.text()?)?;
    let source = Blob::descriptor(desc)?;
    if source.inline.is_some() { return Err("inline Docker source"); }
    let mut found = false;
    for (i, layer) in layers.iter_mut().enumerate() {
        if ids[i] != id { continue; }
        if (layer.digest.is_some() && layer.digest != source.digest)
            || (layer.size.is_some() && layer.size != source.size) {
            return Err("conflicting Docker layer source");
        }
        found = true;
        layer.digest = source.digest.clone();
        layer.size = source.size;
    }
    if !found { return Err("unmatched Docker layer source"); }
    Ok(())
}

pub fn select(store: &mut Store) -> Check<Image> {
    let docker = if store.has("manifest.json")? {
        Some(document(store, "manifest.json")?)
    } else { None };
    let (manifest, meta, mut layers) = manifest(store, docker.as_ref())?;
    let config = json::parse(&meta.bytes(store, LIMIT)?)?;
    let root = config.get("rootfs")?;
    if config.get("os")?.text()? != "linux" || root.get("type")?.text()? != "layers" {
        return Err("expected Linux layers");
    }
    let diffs = root.get("diff_ids")?.list()?;
    if diffs.len() != layers.len() { return Err("diff_id count"); }
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    let mut repeats = 0;
    for (i, diff) in diffs.iter().enumerate() {
        ids.push(sha(diff)?);
        if !seen.insert(layers[i].path.clone()) { repeats += 1; }
    }

    if let Some(saved) = &docker {
        if let Some(sources) = one(saved)?.field("LayerSources")? {
            match sources {
                Json::Null => {}
                Json::Object(map) => {
                    if map.len() > layers.len() { return Err("unmatched Docker layer source"); }
                    for (key, desc) in map {
                        bind_source(&mut layers, &ids, key, desc)?;
                    }
                }
                _ => return Err("invalid Docker layer sources"),
            }
        }
    }

    let mut env = Vec::new();
    if let Some(settings) = config.field("config")? {
        if !matches!(settings, Json::Null) {
            if let Some(values) = settings.field("Env")? {
                if !matches!(values, Json::Null) {
                    for value in values.list()? {
                        env.push(variable(value.text()?));
                    }
                }
            }
        }
    }
    let mut steps = Vec::new();
    let mut history = Vec::new();
    if let Some(items) = config.field("history")? {
        for item in items.list()? {
            match item.field("empty_layer")? {
                Some(Json::Bool(true)) => {}
                None | Some(Json::Bool(false)) => steps.push(Some(history.len() + 1)),
                _ => return Err("history empty_layer"),
            }
            let command = match item.field("created_by")? {
                Some(text) => text.text()?,
                None => "",
            };
            history.push(instruction(command));
        }
    }
    if history.is_empty() { steps.resize(layers.len(), None); }
    if steps.len() != layers.len() { return Err("history alignment"); }
    Ok(Image { manifest, config: meta.digest.ok_or("config digest")?, layers, ids, steps, history, env, repeats })
}

fn variable(text: &str) -> Variable {
    let (name, value) = text.split_once('=').unwrap_or((text, ""));
    Variable { name: identifier(name), filled: !value.is_empty() }
}

fn identifier(name: &str) -> String {
    if name.is_empty() || name.len() > 128 || name.as_bytes()[0].is_ascii_digit()
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == 95) {
        return "?".to_string();
    }
    name.to_string()
}

// Shell words can be values. Render a fixed vocabulary and ARG declarations.
fn instruction(raw: &str) -> Step {
    let text = raw.trim_start();
    let shell = text.strip_prefix("/bin/sh -c ");
    let text = shell.unwrap_or(text).trim_start();
    let nop = text.strip_prefix("#(nop)");
    let mut words = nop.unwrap_or(text).split_ascii_whitespace();
    let word = words.next().unwrap_or("");
    let mut args = Vec::new();
    let command = match word {
        "ARG" => {
            if let Some(arg) = words.next() {
                args.push(variable(arg));
            }
            "ARG"
        }
        "ADD" => "ADD",
        "COPY" => "COPY",
        "ENV" => "ENV",
        "WORKDIR" => "WORKDIR",
        "RUN" => "RUN",
        // The older Docker builder and Buildah start with the build arguments.
        _ if nop.is_none() && (shell.is_some() || word.starts_with('|')) => "RUN",
        _ => "unknown",
    };
    let mut ambiguous = false;
    if command == "RUN" {
        let lead = if word == "RUN" { words.next().unwrap_or("") } else { word };
        if let Some(count) = lead.strip_prefix('|') {
            let n = count.parse::<usize>().unwrap_or(0);
            // Builders join arguments with spaces. A later assignment can be
            // part of a value, even when it looks like a valid name. Count
            // candidates through the command since it has no reliable delimiter.
            ambiguous = n > 1 && words.clone().filter(|w| w.contains('=')).count() != n;
            for (i, token) in words.take(n.min(256)).enumerate() {
                if !token.contains('=') {
                    ambiguous = true;
                    args.push(variable("?"));
                    break;
                }
                if ambiguous && i > 0 {
                    args.push(variable("?"));
                } else {
                    args.push(variable(token));
                }
            }
        }
    }
    Step { command, args, ambiguous }
}
