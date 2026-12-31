#!/usr/bin/env python3
"""Makes the list that `tracewarden packages` compares with (ADR 0065), from the public data of https://osv.dev.

    malicious-packages.py OUT npm.zip PyPI.zip     writes the list in OUT
    malicious-packages.py --self-test              checks this script

The zips are https://osv-vulnerabilities.storage.googleapis.com/ECOSYSTEM/all.zip: one JSON file for each entry. Those whose number starts with MAL are
packages that were made to do harm, found by the OpenSSF and by those who report to it.
"""
import io
import json
import re
import sys
import zipfile
from datetime import datetime, timezone

# A name or a version longer than this, or with anything but these, is none.
WORD = re.compile(r"[!-~]{1,214}")
FEWEST = {"npm": 100_000, "pypi": 5_000}


def plain(name):
    """The one way that all the names of a package of Python stand for."""
    return re.sub(r"[-_.]+", "-", name).lower()


def lines_of(archive, registry):
    """`name` for a package that is malicious as a whole, and `name version` for one version of another."""
    whole, versions = set(), set()
    for entry in archive.namelist():
        if not entry.startswith("MAL-"):
            continue
        said = json.loads(archive.read(entry))
        if said.get("withdrawn"):
            continue
        for affected in said.get("affected", []):
            name = affected.get("package", {}).get("name", "")
            if registry == "pypi":
                name = plain(name)
            if not WORD.fullmatch(name):
                continue
            events = [event for one in affected.get("ranges", []) for event in one.get("events", [])]
            starts = any(event.get("introduced") == "0" for event in events)
            ends = any(key != "introduced" for event in events for key in event)
            if starts and not ends:
                whole.add(name)
                continue
            versions.update((name, version) for version in affected.get("versions", []) if WORD.fullmatch(version))
    return sorted(whole | {f"{name} {version}" for name, version in versions if name not in whole})


def make(archives, now, fewest):
    text = [f"tw.packages/1 {now:%Y-%m-%dT%H:%M:%SZ}"]
    for registry, archive in archives.items():
        lines = lines_of(archive, registry)
        # Something is wrong with the data: the list of yesterday is better.
        if len(lines) < fewest[registry]:
            raise SystemExit(f"{registry}: only {len(lines)} packages")
        text += [f"{registry}:", *lines]
    return "\n".join([*text, "end", ""])


def self_test():
    def archive(**entries):
        file = io.BytesIO()
        with zipfile.ZipFile(file, "w") as out:
            for name, said in entries.items():
                out.writestr(name.replace("_", "-") + ".json", json.dumps(said))
        return zipfile.ZipFile(file)

    def one(name, versions=(), events=(), **more):
        ranges = [{"events": list(events)}]
        return {"affected": [{"package": {"name": name}, "versions": list(versions), "ranges": ranges}], **more}

    always = [{"introduced": "0"}]
    npm = archive(
        MAL_1=one("bad", ["1.0.0"], always),
        MAL_2=one("chalk", ["5.6.1"]),
        MAL_3=one("sorry", ["1.0.0"], always, withdrawn="2026-01-01T00:00:00Z"),
        MAL_4=one("fixed", ["1.0.0"], [*always, {"fixed": "1.0.1"}]),
        MAL_5=one("two words", [], always),
        GHSA_1=one("only-a-flaw", ["1.0.0"], always),
    )
    pypi = archive(MAL_6=one("Bad_One", [], always))
    now = datetime(2026, 12, 31, 1, 2, 3, tzinfo=timezone.utc)
    made = make({"npm": npm, "pypi": pypi}, now, {"npm": 1, "pypi": 1})
    expected = ["tw.packages/1 2026-12-31T01:02:03Z", "npm:", "bad", "chalk 5.6.1", "fixed 1.0.0", "pypi:", "bad-one", "end", ""]
    assert made.split("\n") == expected, made
    try:
        make({"npm": npm, "pypi": pypi}, now, FEWEST)
    except SystemExit:
        return
    raise AssertionError("a list with nearly nothing in it was made")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        print("ok")
    elif len(sys.argv) == 4:
        with zipfile.ZipFile(sys.argv[2]) as npm, zipfile.ZipFile(sys.argv[3]) as pypi:
            text = make({"npm": npm, "pypi": pypi}, datetime.now(timezone.utc), FEWEST)
        with open(sys.argv[1], "w", encoding="ascii", newline="\n") as out:
            out.write(text)
        print(f"{text.count(chr(10)) - 4} packages")
    else:
        sys.exit(__doc__)
