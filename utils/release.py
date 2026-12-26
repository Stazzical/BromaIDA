"""
Release helpers.

  release.py version                 print the version in metadata.py
  release.py check                   sanity checks used by CI
  release.py verify X.Y.Z[-pre]      tag-push check: stable tags must match metadata.py
  release.py bump X.Y.Z[-pre]        stable only: write metadata.py and roll [Unreleased]
  release.py notes X.Y.Z|Unreleased  print release notes (prereleases use [Unreleased])
  release.py package X.Y.Z PREFIX  build PREFIX-full.zip and PREFIX-min.zip (no STL headers)
"""
# horrible looking helper claude wrote for the release workflow
import re
import subprocess
import sys
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
METADATA = ROOT / "broma_ida" / "metadata.py"
CHANGELOG = ROOT / "CHANGELOG.md"
REQUIREMENTS = ROOT / "requirements.txt"
STL_DIR = "broma_ida/headers/cxx-stl"
SHIPPED = ["BromaIDA.py", "broma_ida", "requirements.txt", "LICENSE", "README.md", "CHANGELOG.md"]

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
VERSION_LINE = re.compile(r'^__version__ = "[^"]*"', re.M)


def die(msg):
    sys.exit(f"error: {msg}")


def read(path):
    return path.read_text("utf-8")


def write(path, text):
    path.write_text(text, "utf-8", newline="\n")


def current_version():
    m = re.search(r'^__version__ = "([^"]*)"', read(METADATA), re.M)
    if not m:
        die("no __version__ line in metadata.py")
    return m.group(1) # type: ignore


def parse(v):
    """Validate SemVer and return the prerelease part ('' when stable)."""
    m = SEMVER.match(v)
    if not m:
        die(f"{v!r} is not valid SemVer")
    return m.group(1) or "" # type: ignore


def stamp(text, v):
    return VERSION_LINE.sub(f'__version__ = "{v}"', text, count=1)


def section(text, name):
    m = re.search(
        rf"^## \[{re.escape(name)}\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]: |\Z)",
        text, re.M | re.S,
    )
    return m.group(1) if m else None


def clean(body):
    """Strip comments and any '### Heading' that has no list items under it."""
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    blocks = re.split(r"(?m)^(?=### )", body)
    keep = [
        b.strip() for b in blocks
        if not b.startswith("### ") or re.search(r"(?m)^\s*[-*] ", b)
    ]
    return "\n\n".join(k for k in keep if k)


def get_notes(name):
    body = section(read(CHANGELOG), name)
    if body is None:
        die(f"CHANGELOG.md has no '## [{name}]' section")
    body = clean(body)
    if not body:
        die(f"the [{name}] section has no entries")
    return body


def relink(text):
    base = re.search(r'^PLUGIN_GITHUB = "([^"]+)"', read(METADATA), re.M).group(1) # type: ignore
    body = re.split(r"(?m)^\[Unreleased\]: ", text)[0].rstrip() + "\n\n"
    vers = re.findall(r"(?m)^## \[(\d[^\]]*)\]", body)
    links = [
        f"[Unreleased]: {base}/compare/v{vers[0]}...HEAD" if vers
        else f"[Unreleased]: {base}/commits/master"
    ]
    for i, v in enumerate(vers):
        older = vers[i + 1] if i + 1 < len(vers) else None
        links.append(
            f"[{v}]: {base}/compare/v{older}...v{v}" if older
            else f"[{v}]: {base}/releases/tag/v{v}"
        )
    return body + "\n".join(links) + "\n"


def cmd_check():
    v = current_version()
    parse(v)
    if not re.search(r"(?m)^## \[Unreleased\]\s*$", read(CHANGELOG)):
        die("CHANGELOG.md needs a '## [Unreleased]' heading")
    req = read(REQUIREMENTS)
    pins = set(re.findall(r"(?mi)^pybroma==(\S+)", req))
    tags = set(re.findall(r"expanded_assets/v(\S+)", req))
    if pins != tags:
        die(f"pybroma pin {pins} does not match --find-links tag {tags}")
    print(f"ok: metadata version {v}")


def cmd_verify(v):
    if not parse(v) and v != current_version():
        die(f"tag v{v} does not match metadata.py ({current_version()})")
    get_notes(v if not parse(v) else "Unreleased")


def cmd_bump(v):
    if parse(v):
        print("prerelease: nothing to write")
        return
    text = read(CHANGELOG)
    if section(text, v) is not None:
        die(f"[{v}] is already in CHANGELOG.md")
    get_notes("Unreleased")     # refuse to release an empty changelog
    text = text.replace(
        "## [Unreleased]\n", f"## [Unreleased]\n\n## [{v}] - {date.today().isoformat()}\n", 1
    )
    write(CHANGELOG, relink(text))
    write(METADATA, stamp(read(METADATA), v))


def cmd_notes(v):
    print(get_notes(v if v != "Unreleased" and not parse(v) else "Unreleased"))


def cmd_package(v, prefix):
    parse(v)
    files = subprocess.run(
        ["git", "ls-files", "-z", "--recurse-submodules", "--", *SHIPPED],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.split("\0")
    if f"{STL_DIR}/manifest.json" not in files:
        die(f"{STL_DIR} is empty, run: git submodule update --init")

    Path(prefix).parent.mkdir(parents=True, exist_ok=True)
    for kind in ("full", "min"):
        out = Path(f"{prefix}-{kind}.zip")
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for f in filter(None, files):
                if kind == "min" and f.startswith(f"{STL_DIR}/"):
                    continue
                if f == "broma_ida/metadata.py":
                    z.writestr(f, stamp(read(ROOT / f), v))
                else:
                    z.write(ROOT / f, f)
        print(f"wrote {out}")


def main():
    cmd, *args = sys.argv[1:] or [""]
    if cmd == "version":
        print(current_version())
    elif cmd == "check":
        cmd_check()
    elif cmd == "verify":
        if len(args) != 1: die("usage: release.py verify X.Y.Z[-pre]")
        cmd_verify(*args)
    elif cmd == "bump":
        if len(args) != 1: die("usage: release.py bump X.Y.Z[-pre]")
        cmd_bump(*args)
    elif cmd == "notes":
        if len(args) != 1: die("usage: release.py notes X.Y.Z|Unreleased")
        cmd_notes(*args)
    elif cmd == "package":
        if len(args) != 2: die("usage: release.py package X.Y.Z OUT.zip")
        cmd_package(*args)
    else:
        die(__doc__)


main()
