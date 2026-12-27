use crate::{Check, Inventory, image::Variable, tree::{Row, DELETED, MARKER}, tar::SYM};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

#[derive(Default)]
pub struct Options {
    pub json: bool,
    pub list: bool,
    pub history: bool,
    pub patterns: Vec<String>,
}

// Backtrack to the most recent star. Limit total work across all names.
fn glob(pattern: &str, path: &str, work: &mut usize) -> Check<bool> {
    let (mut p, mut s) = (pattern, path);
    let mut retry = None;
    while !s.is_empty() {
        *work = work.checked_sub(1).ok_or("pattern work limit")?;
        if let Some(tail) = p.strip_prefix('*') {
            p = tail;
            retry = Some((p, s));
        } else if let Some(tail) = p.strip_prefix('?') {
            p = tail;
            s = &s[s.chars().next().unwrap().len_utf8()..];
        } else if let Some(c) = p.chars().next().filter(|c| s.starts_with(*c)) {
            p = &p[c.len_utf8()..];
            s = &s[c.len_utf8()..];
        } else if let Some((rest, prior)) = retry {
            p = rest;
            s = &prior[prior.chars().next().unwrap().len_utf8()..];
            retry = Some((p, s));
        } else {
            return Ok(false);
        }
    }
    Ok(p.trim_matches('*').is_empty())
}

fn quoted(value: &str) -> String {
    let mut result = String::from("\"");
    for code in value.encode_utf16() {
        match code {
            34 => result.push_str("\\\""),
            92 => result.push_str("\\\\"),
            10 => result.push_str("\\n"),
            13 => result.push_str("\\r"),
            9 => result.push_str("\\t"),
            32..=126 => result.push(code as u8 as char),
            _ => result.push_str(&format!("\\u{:04x}", code)),
        }
    }
    result.push('"');
    result
}

fn string(value: Option<&str>) -> String {
    value.map(quoted).unwrap_or_else(|| "null".to_string())
}

fn number<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string())
}

fn hint(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut parts = lower.rsplit('/');
    let name = parts.next().unwrap_or("");
    if parts.any(|p| matches!(p, "doc" | "docs" | "documentation" | "man" | "examples" |
        "test" | "tests" | "testing" | "__tests__" | "testdata" | "fixtures")) {
        return false;
    }
    // A list of modules on each Debian system.
    if lower == "var/lib/pam/password" { return false; }
    if matches!(name, ".env.example" | ".env.sample" | ".env.template" | ".env.dist") {
        return false;
    }
    if name.ends_with(".pem") {
        return !lower.split('/').any(|p| matches!(p, "certs" | "ca-certificates" | "ca-trust" | "certifi"))
            && !matches!(name, "cacert.pem" | "cert.pem" | "ca-bundle.pem" | "ca.pem" | "ca-certificates.pem");
    }
    for end in [".git/config", ".docker/config.json", ".kube/config"] {
        if lower == end || lower.ends_with(&format!("/{}", end)) { return true; }
    }
    matches!(name, "id_rsa" | "id_dsa" | "id_ed25519" | "id_ecdsa" | ".env" | ".netrc" |
        ".npmrc" | ".pgpass" | ".pypirc" | ".git-credentials" | ".dockercfg" | ".vault-token" | "terraform.tfstate" |
        ".bash_history" | "credentials" | "credentials.json" | "password" | "passwords" |
        "secret" | "secrets" | "secrets.json" | "secrets.yaml" | "secrets.yml" | "token" | "access_token")
        || name.starts_with(".env.") || name.ends_with(".key") || name.ends_with(".p12")
        || name.ends_with(".pfx") || name.ends_with(".token") || name.ends_with(".secret")
}

// Names only. Settings that point at a file or allow an empty value are common in public images.
fn sensitive(variable: &Variable) -> bool {
    let name = variable.name.to_ascii_uppercase();
    variable.filled && !name.ends_with("_FILE") && !name.contains("ALLOW_EMPTY")
        && (["PASSWORD", "PASSWD", "SECRET", "CREDENTIAL", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY"]
            .iter().any(|word| name.contains(word)) || name.split('_').any(|word| word == "TOKEN"))
}

// Each step that installs a package rewrites these.
const PACKAGES: [&str; 14] = ["var/lib/dpkg/", "var/lib/apt/", "var/cache/apt/", "var/cache/debconf/config.dat",
    "var/cache/debconf/templates.dat", "var/cache/ldconfig/", "var/log/apt/", "var/log/dpkg.log",
    "var/log/alternatives.log", "etc/ld.so.cache", "lib/apk/db/", "etc/apk/world", "var/lib/rpm/", "usr/lib/sysimage/rpm/"];

// The first two folders of a path, or none for a file of the package manager.
// More than FEW losses in one area make one line.
const FEW: usize = 3;
fn area(path: &str) -> Option<&str> {
    if PACKAGES.iter().any(|start| path.starts_with(start)) { return None; }
    let folder = path.rsplit_once('/').map(|(folder, _)| folder).unwrap_or(".");
    Some(match folder.match_indices('/').nth(1) {
        Some((end, _)) => &folder[..end],
        None => folder,
    })
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

// For people. --json has the exact numbers.
fn amount(n: usize) -> String {
    if n < 1000 { return format!("{} byte{}", n, plural(n)); }
    let (unit, name) = if n < 1000000 { (1000, "kB") } else if n < 1000000000 { (1000000, "MB") } else { (1000000000, "GB") };
    format!("{}.{} {}", n / unit, n % unit * 10 / unit, name)
}

fn command(inv: &Inventory, layer: usize) -> String {
    match inv.image.steps[layer - 1] {
        Some(step) => format!("layer {} step {} {}", layer, step, inv.image.history[step - 1].command),
        None => format!("layer {} (no history)", layer),
    }
}

fn names(items: &[Variable]) -> Vec<&str> {
    items.iter().map(|item| item.name.as_str()).collect()
}

fn file(row: &Row) -> bool {
    row.origin.is_some() || row.kind == SYM
}

impl Options {
    // Identities of the hidden versions that a pattern names.
    pub fn matches(&self, rows: &[Row]) -> Check<BTreeSet<usize>> {
        let mut work = 100000000;
        let mut found = BTreeSet::new();
        for (id, row) in rows.iter().enumerate() {
            if row.reason.is_none() || row.reason == Some(MARKER) { continue; }
            let base = row.path.rsplit('/').next().unwrap_or("");
            for pattern in &self.patterns {
                let named = match pattern.strip_prefix('/') {
                    Some(rooted) => glob(rooted, &row.path, &mut work)?,
                    None => glob(pattern, &row.path, &mut work)? || glob(pattern, base, &mut work)?,
                };
                if named {
                    found.insert(id);
                    break;
                }
            }
        }
        Ok(found)
    }

    pub fn render(&self, inv: &Inventory, matches: &BTreeSet<usize>, out: &mut impl Write) -> io::Result<()> {
        if self.json { return self.inventory(inv, matches.len(), out); }
        if self.list {
            for (id, r) in inv.rows.iter().enumerate() {
                writeln!(out, "{} {} {} {} {} {} {}", id, r.reason.unwrap_or("visible"),
                    r.kind, quoted(&r.path), r.size, command(inv, r.layer),
                    r.digest.as_deref().unwrap_or("-"))?;
            }
        } else {
            self.summary(inv, matches, out)?;
        }
        let (mut deleted, mut replaced) = (0, 0);
        for r in inv.rows.iter().filter(|r| file(r)) {
            match r.reason {
                None | Some(MARKER) => {}
                Some(DELETED) => deleted += 1,
                _ => replaced += 1,
            }
        }
        writeln!(out, "{} hidden file version{} ({} deleted, {} replaced) in {} layer{}", deleted + replaced,
            plural(deleted + replaced), deleted, replaced, inv.lengths.len(), plural(inv.lengths.len()))?;
        if inv.image.repeats > 0 { writeln!(out, "{} repeated layer reference{}", inv.image.repeats, plural(inv.image.repeats))?; }
        match inv.outside {
            Some((n, bytes)) if n > 0 => writeln!(out, "not scanned: {} file{} of the archive outside this image, {} bytes", n, plural(n), bytes)?,
            None => writeln!(out, "not scanned: files of the folder outside this image")?,
            _ => {}
        }
        if self.history {
            for item in &inv.image.env { writeln!(out, "ENV {}", item.name)?; }
            for (i, step) in inv.image.history.iter().enumerate() {
                write!(out, "step {} {}", i + 1, step.command)?;
                for item in &step.args { write!(out, " {}", item.name)?; }
                writeln!(out)?;
            }
        }
        if !self.patterns.is_empty() { writeln!(out, "{} matching hidden version{}", matches.len(), plural(matches.len()))?; }
        Ok(())
    }

    // First what somebody should look at by name, then the rest by layer and folder.
    fn summary(&self, inv: &Inventory, matches: &BTreeSet<usize>, out: &mut impl Write) -> io::Result<()> {
        let mut named = BTreeSet::new();
        for item in inv.image.env.iter().filter(|item| sensitive(item)) {
            if named.insert(&item.name) {
                writeln!(out, "environment variable {} has a value in the image configuration - look here", quoted(&item.name))?;
            }
        }
        named.clear();
        for (i, step) in inv.image.history.iter().enumerate() {
            if step.ambiguous {
                writeln!(out, "unclear build arguments in the image history, step {} - look here", i + 1)?;
            }
            for item in step.args.iter().filter(|item| sensitive(item)) {
                if named.insert(&item.name) {
                    writeln!(out, "build argument {} has a value in the image history, step {} - look here", quoted(&item.name), i + 1)?;
                }
            }
        }

        let line = |r: &Row, note: &str| format!("{} {} from {} by {}{}", r.reason.unwrap_or(""), quoted(&r.path),
            command(inv, r.layer), command(inv, r.lost.unwrap_or(r.layer)), note);
        let mut groups: BTreeMap<_, Vec<&Row>> = BTreeMap::new();
        for (id, r) in inv.rows.iter().enumerate() {
            let look = file(r) && r.lost.is_some() && hint(&r.path);
            match (look, matches.contains(&id)) {
                (true, true) => writeln!(out, "{}", line(r, " - look here, matches"))?,
                (true, false) => writeln!(out, "{}", line(r, " - look here"))?,
                (false, true) => writeln!(out, "{}", line(r, " - matches"))?,
                (false, false) if file(r) && r.lost.is_some() => {
                    groups.entry((r.lost, r.reason, area(&r.path))).or_default().push(r);
                }
                _ => {}
            }
        }
        let mut shortened = false;
        for ((lost, reason, folder), rows) in &groups {
            if folder.is_some() && rows.len() <= FEW {
                for r in rows { writeln!(out, "{}", line(r, ""))?; }
                continue;
            }
            shortened = true;
            let low = rows.iter().map(|r| r.layer).min().unwrap_or(0);
            let high = rows.iter().map(|r| r.layer).max().unwrap_or(0);
            let from = if low == high { command(inv, low) } else { format!("layers {} to {}", low, high) };
            let what = match folder {
                Some(folder) => format!("files under {}", quoted(folder)),
                None => format!("package manager file{}", plural(rows.len())),
            };
            writeln!(out, "{} {} {} from {} by {}", reason.unwrap_or(""), rows.len(), what, from,
                command(inv, lost.unwrap_or(high)))?;
        }
        if shortened { writeln!(out, "--list names every file")?; }

        // Only a regular file owns data. A visible hard link keeps its origin live.
        let mut live = vec![false; inv.rows.len()];
        for row in &inv.rows {
            if row.reason.is_none() {
                if let Some(id) = row.origin { live[id] = true; }
            }
        }
        let mut bytes = 0usize;
        let mut largest: Option<&Row> = None;
        for (id, row) in inv.rows.iter().enumerate() {
            if row.origin != Some(id) || live[id] || row.size == 0 { continue; }
            bytes += row.size;
            if largest.map_or(true, |prior| row.size > prior.size) { largest = Some(row); }
        }
        if let Some(row) = largest {
            writeln!(out, "hidden file data: {} before compression, largest {} ({}) from layer {}",
                amount(bytes), quoted(&row.path), amount(row.size), row.layer)?;
        }
        Ok(())
    }

    fn inventory(&self, inv: &Inventory, count: usize, out: &mut impl Write) -> io::Result<()> {
        let image = &inv.image;
        write!(out, r#"{{"schema":2,"secret_detection":false,"matches":{},"manifest_sha256":{},"config_sha256":{},"repeated_layers":{},"outside_image":"#,
            count, string(image.manifest.as_deref()), quoted(&image.config), image.repeats)?;
        match inv.outside {
            Some((n, bytes)) => write!(out, r#"{{"files":{},"bytes":{}}}"#, n, bytes)?,
            None => write!(out, "null")?,
        }
        if self.history {
            write!(out, r#","env":{:?},"history":["#, names(&image.env))?;
            for (i, step) in image.history.iter().enumerate() {
                if i != 0 { write!(out, ",")?; }
                write!(out, r#"{{"step":{},"command":{},"args":{:?}}}"#, i + 1, quoted(step.command), names(&step.args))?;
            }
            write!(out, "]")?;
        }
        write!(out, r#","layers":["#)?;
        for (i, layer) in image.layers.iter().enumerate() {
            if i != 0 { write!(out, ",")?; }
            write!(out, r#"{{"layer":{},"step":{},"bytes":{},"sha256":{},"diff_id":{}}}"#,
                i + 1, number(image.steps[i]), inv.lengths[i], string(layer.digest.as_deref()), quoted(&image.ids[i]))?;
        }
        for group in ["visible", "hidden"] {
            write!(out, r#"],"{}":["#, group)?;
            let mut comma = "";
            for (id, row) in inv.rows.iter().enumerate() {
                let visible = row.reason.is_none();
                if visible != (group == "visible") { continue; }
                write!(out, r#"{}{{"id":{},"layer":{},"step":{},"path":{},"kind":{},"visible":{},"synthetic":{},"size":{},"mode":{},"sha256":{},"origin":{},"offset":{},"header":{},"hidden_by":{},"reason":{},"look_here":{}}}"#,
                    comma, id, row.layer, number(image.steps[row.layer - 1]), quoted(&row.path),
                    quoted(row.kind), visible, row.header.is_none(), row.size, number(row.mode),
                    string(row.digest.as_deref()), number(row.origin), number(row.offset), number(row.header),
                    number(row.lost), string(row.reason), file(row) && hint(&row.path))?;
                comma = ",";
            }
        }
        writeln!(out, "]}}")
    }
}
