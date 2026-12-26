"""Rebuild twenty-eight independent mutations in a temporary workspace."""
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = "src/lib.rt"
CHANGES = [
    ("accept a gap", LIB, "offset != pos", "offset < pos", "covers"),
    ("accept nonzero padding", LIB, "if byte != 0", "if byte == 255", "zeros"),
    ("misread octal", LIB, "n * 8 + (digit", "n * 7 + (digit", "magnitude"),
    ("double count a byte", LIB, "body.count += bytes.len() as u64;", "body.count += bytes.len() as u64 + 1;", "feed"),
    ("omit a tail byte", LIB, "s.tail += bytes.len() as u64;", "s.tail += bytes.len() as u64 / 2;", "trailer"),
    ("allow pending size", LIB, "s.pax != 0 || !covers", "s.pax == 1 || !covers", "seal"),
    ("skip base", "cli/src/main.rs", "layers.iter().enumerate()", "layers.iter().enumerate().skip(1)",
     "check.ImageTests.test_witness_identity"),
    ("ignore layer digest", "cli/src/reader.rs", "if actual != *expected", "if actual != *expected && actual.is_empty()",
     "check.ImageTests.test_descriptor_and_diff_id"),
    ("status zero on match", "cli/src/main.rs", "Ok(true) => 1", "Ok(true) => 0",
     "check.ImageTests.test_history_origins_and_privacy"),
    ("leak values", "cli/src/image.rs", "Variable { name: identifier(name)", "Variable { name: text.to_string()",
     "hostile.Hostile.test_controls_and_privacy"),
    ("hide a failed write", "cli/src/main.rs", "and_then(|_| out.flush())", "and_then(|_| Ok(()))",
     "hostile.Hostile.test_stdout_error"),
    ("call a cut report whole", "cli/src/main.rs", 'Err("closed pipe") => 2', 'Err("closed pipe") => 0',
     "hostile.Hostile.test_closed_reader"),
    ("miss a gzip checksum", "cli/src/deflate.rs", "as u32 != !self.crc", "as u32 != !self.crc && self.size == 0",
     "stream.Stream.test_gzip"),
    ("take the last of two images", "cli/src/image.rs", "if found.is_some() { return Err(ONE); }", "",
     "check.ImageTests.test_index_of_platforms"),
    ("repeat one byte for two", "cli/src/deflate.rs", "if distance == 1 {", "if distance <= 2 {",
     "stream.Stream.test_short_periods"),
    ("cut a list short", "cli/src/output.rs", "for r in rows { writeln!", "for r in rows.iter().take(1) { writeln!",
     "check.ImageTests.test_summary"),
    ("ignore the root of a pattern", "cli/src/output.rs", "pattern.strip_prefix('/')", "pattern.strip_prefix(' ')",
     "check.ImageTests.test_patterns"),
    ("report an empty variable", "cli/src/output.rs", "variable.filled && !name.ends_with", "!name.ends_with",
     "check.ImageTests.test_variables"),
    ("count hidden aliases", "cli/src/output.rs", "row.origin != Some(id)", "row.origin.is_none()",
     "check.ImageTests.test_hidden_bytes"),
    ("ignore live aliases", "cli/src/output.rs", " || live[id]", "",
     "check.ImageTests.test_hidden_bytes"),
    ("choose smallest", "cli/src/output.rs", "row.size > prior.size", "row.size < prior.size",
     "check.ImageTests.test_hidden_bytes"),
    ("forget earlier sizes", "cli/src/output.rs", "bytes += row.size;", "bytes = row.size;",
     "check.ImageTests.test_hidden_bytes"),
    ("change first tie", "cli/src/output.rs", "row.size > prior.size", "row.size >= prior.size",
     "check.ImageTests.test_hidden_bytes"),
    ("allow any growth", "cli/src/main.rs", "ROOM + GROWTH * distinct(&image, &mut store)?", "(ROOM + GROWTH * distinct(&image, &mut store)?) << 20",
     "hostile.Hostile.test_growth"),
    ("count a repeated layer each time", "cli/src/main.rs", "if seen.insert(&layer.path) {", "if seen.insert(&layer.path) || true {",
     "hostile.Hostile.test_growth"),
    ("forget what was unpacked before", "cli/src/main.rs", "        left -= size;\n", "",
     "hostile.Hostile.test_growth"),
    ("let only stored bytes unpack", "cli/src/main.rs", "ROOM: usize = 512 * MIB", "ROOM: usize = 64 * MIB",
     "hostile.Hostile.test_growth"),
    ("leave out the stored size", "cli/src/main.rs", "ROOM + GROWTH *", "ROOM + 0 *",
     "hostile.Hostile.test_growth"),
]


def attempt(work, case):
    label, file, before, after, judge = case
    path = work / file
    original = path.read_text()
    assert original.count(before) == 1, before
    path.write_text(original.replace(before, after))
    target = "//:layercheck" if file == LIB else "//cli:layertrail"
    cmd = shlex.split(os.environ.get("RATTLE_BUILD", "bazel build --noshow_progress"))
    try:
        run = subprocess.run(cmd + [target], cwd=work, capture_output=True, text=True, timeout=900)
    finally:
        path.write_text(original)
    log = run.stdout + run.stderr
    if file == LIB:
        if run.returncode == 1 and f"error: `{judge}` has goals" in log:
            return True
        print(log[-2500:])
        return False
    if run.returncode:
        print(log[-2500:])
        return False
    program = work / "bazel-bin/cli/layertrail"
    test = subprocess.run([sys.executable, "-B", "-m", "unittest", judge], cwd=ROOT / "tests",
                          env=dict(os.environ, LAYERTRAIL_BIN=str(program)), capture_output=True, timeout=90)
    return test.returncode == 1 and b"FAILED (" in test.stderr and b"AssertionError" in test.stderr


def main():
    failed = []
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        for name in [".bazelrc", ".bazelignore", "BUILD.bazel", "MODULE.bazel", ".bazelversion"]:
            shutil.copy(ROOT / name, work)
        for name in ["src", "specs", "proofs", "cli", "third_party"]:
            shutil.copytree(ROOT / name, work / name)
        (work / ".cache").symlink_to(ROOT / ".cache", target_is_directory=True)
        for index in map(int, sys.argv[1:] or range(1, len(CHANGES) + 1)):
            case = CHANGES[index - 1]
            caught = attempt(work, case)
            print(index, case[0], "caught" if caught else "inspect", flush=True)
            if not caught:
                failed.append(index)
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
