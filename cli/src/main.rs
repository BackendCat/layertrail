mod compression;
mod deflate;
mod example;
mod image;
mod json;
mod output;
mod reader;
mod store;
mod tar;
mod tree;

use std::io::{self, IsTerminal, Write};
use std::time::Instant;

type Check<T> = Result<T, &'static str>;
const VERSION: &str = "0.2.4";
const MIB: usize = 1048576;
const INPUT: usize = 16384 * MIB;
const DECODED: usize = 16384 * MIB;
// All layers may unpack to ROOM and GROWTH times what is stored. DEFLATE can't grow
// more, so this stops Zstandard of zeros and one small layer that is named many times.
const ROOM: usize = 512 * MIB;
const GROWTH: usize = 1032;

struct Inventory {
    image: image::Image,
    rows: Vec<tree::Row>,
    lengths: Vec<usize>,
    outside: Option<(usize, usize)>,
}

// Stored bytes of the layers, a repeated one counted once.
fn distinct(image: &image::Image, store: &mut store::Store) -> Check<usize> {
    let mut seen = std::collections::BTreeSet::new();
    let mut bytes = 0;
    for layer in &image.layers {
        if seen.insert(&layer.path) { bytes += store.source(&layer.path, INPUT)?.len(); }
    }
    Ok(bytes)
}

fn scan(path: &str) -> Check<Inventory> {
    let mut budget = tar::Budget { headers: 2000000, names: 256 * MIB, sparse: 64 * MIB };
    let mut store = store::Store::input(path, &mut budget)?;
    let image = image::select(&mut store)?;
    let mut tree = tree::Tree::new();
    let mut lengths = Vec::new();
    let terminal = io::stderr().is_terminal();
    let mut last = Instant::now();
    let mut left = (32768 * MIB).min(ROOM + GROWTH * distinct(&image, &mut store)?);
    let mut stored = 32768 * MIB;
    for (i, layer) in image.layers.iter().enumerate() {
        let raw = store.source(&layer.path, INPUT.min(stored))?;
        stored -= raw.len();
        let reader = reader::Reader::new(raw, Some(layer), DECODED.min(left))?;
        let size = tree.layer(reader, i + 1, &mut budget, layer, &image.ids[i])?;
        left -= size;
        lengths.push(size);
        if terminal && last.elapsed().as_secs() >= 2 {
            let _ = writeln!(io::stderr(), "layertrail: checked layer {} of {}", i + 1, image.layers.len());
            last = Instant::now();
        }
    }
    Ok(Inventory { image, rows: tree.finish()?, lengths, outside: store.outside()? })
}

const HELP: &str = "Usage: docker save IMAGE | layertrail [OPTION]...
       layertrail [OPTION]... ARCHIVE | FOLDER

Names the files that a later layer of a Linux image deleted or replaced.
Reads what docker save and podman save write, and OCI archives or folders.

  --fail-if-hidden GLOB  exit 1 if a hidden file or folder has this name (* and ?),
                         or this path from the root if GLOB begins with /
  --list                 name every file, hidden or visible
  --json                 the same as JSON, schema 2
  --history              add the build steps and the names of variables
  --example              write a small made-up image to stdout, to try it:
                         layertrail --example | layertrail
  --version, --help

Exit status: 0 the image was read, 1 a pattern matched, 2 no result.
File contents and values of variables are never printed.";

// Can this part match one name? Give each ? an ordinary ASCII letter.
// Stars can disappear, or supply a letter to avoid a reserved name.
fn fits(part: &str) -> bool {
    if matches!(part, "" | "." | "..") || part.starts_with(".wh.") { return false; }
    if part.len() <= tar::MAX_PART { return true; }
    let shortest = part.replace('*', "");
    shortest.len() < tar::MAX_PART || (shortest.len() == tar::MAX_PART && !shortest.starts_with(".wh."))
}

// Fewest complete names before each possible start. A ? can be a slash.
// A * can supply a slash and letters on both sides, so keep it in both parts.
fn possible(pattern: &str) -> bool {
    let path = pattern.strip_prefix('/').unwrap_or(pattern);
    let mut depth = vec![tar::MAX_PARTS + 1; path.len() + 1];
    depth[0] = 0;
    for start in 0..path.len() {
        if depth[start] >= tar::MAX_PARTS { continue; }
        let rest = &path[start..];
        if !rest.contains('/') && fits(rest) { return true; }
        for (i, c) in rest.char_indices() {
            if !matches!(c, '/' | '?' | '*') { continue; }
            let end = if c == '*' { i + 1 } else { i };
            let next = start + if c == '*' { i } else { i + 1 };
            if fits(&rest[..end]) {
                depth[next] = depth[next].min(depth[start] + 1);
            }
            if c == '/' { break; }
        }
    }
    false
}

fn run() -> Check<bool> {
    let mut args = std::env::args_os().skip(1);
    let mut options = output::Options::default();
    let mut path = None;
    let mut demo = false;
    let mut positional = false;
    while let Some(arg) = args.next() {
        let word = arg.into_string().map_err(|_| "argument encoding")?;
        match if positional { "" } else { word.as_str() } {
            "--version" | "-V" => {
                writeln!(io::stdout(), "layertrail {}", VERSION).map_err(|_| "stdout")?;
                return Ok(false);
            }
            "--help" | "-h" => {
                writeln!(io::stdout(), "{}", HELP).map_err(|_| "stdout")?;
                return Ok(false);
            }
            "--" => positional = true,
            "--example" => demo = true,
            "--json" => options.json = true,
            "--list" => options.list = true,
            "--history" => options.history = true,
            "--fail-if-hidden" => {
                let pattern = args.next().ok_or("missing pattern")?.into_string().map_err(|_| "pattern encoding")?;
                if options.patterns.len() >= 32 || pattern.is_empty() || pattern.len() > 512
                    || pattern.contains('[') || pattern.contains(']') {
                    return Err("patterns must use literals, * and ? within limits");
                }
                if !possible(&pattern) {
                    return Err("pattern cannot match an image path (try .env, *.key or /app/.env)");
                }
                options.patterns.push(pattern);
            }
            _ if !positional && word != "-" && word.starts_with('-') => return Err("unknown option, see --help"),
            _ if path.is_some() => return Err("give one image"),
            _ => path = Some(word),
        }
    }
    if demo {
        if path.is_some() || options.json || options.list || options.history || !options.patterns.is_empty() {
            return Err("use --example alone");
        }
        let mut stdout = io::stdout();
        stdout.write_all(&example::archive()).and_then(|_| stdout.flush()).map_err(|_| "stdout")?;
        return Ok(false);
    }
    if options.json && options.list { return Err("choose --list or --json"); }
    let inventory = scan(path.as_deref().unwrap_or("-"))?;
    let matches = options.matches(&inventory.rows)?;
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    options.render(&inventory, &matches, &mut out).and_then(|_| out.flush()).map_err(|error| {
        if error.kind() == io::ErrorKind::BrokenPipe { "closed pipe" } else { "stdout" }
    })?;
    Ok(!matches.is_empty())
}

fn main() {
    let status = match run() {
        Ok(false) => 0,
        Ok(true) => 1,
        Err("closed pipe") => 2,
        Err(why) => {
            let _ = writeln!(io::stderr(), "layertrail: refused: {}", why);
            2
        }
    };
    std::process::exit(status);
}
