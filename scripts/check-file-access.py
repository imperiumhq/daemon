import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "crates/daemon-games/src"
LIST = ROOT / "scripts/file-access.json"
CALL = re.compile(
    r"\b(?:std::|tokio::)?fs::(?:File::(?:create|open|create_new|options)|OpenOptions::new|write|read|"
    r"read_to_string|copy|rename|remove_file|remove_dir_all|remove_dir|create_dir_all|create_dir|"
    r"set_permissions|hard_link|canonicalize|metadata|read_dir)\b"
    r"|\bFile::(?:create|open|create_new|options)\b|\bOpenOptions::new\b"
    r"|\bunix::fs::(?:symlink|chown|lchown)\b"
)
TESTS = re.compile(r"#\[cfg\(test\)\]\s*(?:pub(?:\(crate\))? )?mod tests\b")


def direct_calls():
    found = {}
    for path in sorted(SOURCE.rglob("*.rs")):
        text = path.read_text()
        tests = TESTS.search(text)
        if tests:
            text = text[: tests.start()]
        if count := len(CALL.findall(text)):
            found[path.relative_to(SOURCE).as_posix()] = count
    return found


def main():
    found = direct_calls()
    if "--update" in sys.argv:
        LIST.write_text(json.dumps(found, indent=2) + "\n")
        return 0
    known = json.loads(LIST.read_text())
    bad = {name: count for name, count in found.items() if count > known.get(name, 0)}
    for name, count in bad.items():
        print(f"{name}: {count} direct file calls, {known.get(name, 0)} are reviewed")
    if bad:
        print("Anything inside a server's folder has to go through within.rs.")
        print("If this call only touches the daemon's own files, run scripts/check-file-access.py --update and say why in the pull request.")
        return 1
    stale = {name: count for name, count in known.items() if found.get(name, 0) < count}
    if stale:
        print("Fewer direct file calls than listed. Run scripts/check-file-access.py --update:", ", ".join(stale))
        return 1
    print(f"file access ok, {sum(found.values())} reviewed direct calls")
    return 0


sys.exit(main())
