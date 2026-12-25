"""Compare auditor-authored findings and maintain a private, per-user decision file."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tempfile
import uuid

if os.name == "posix":
    import fcntl

# -I excludes the script directory from sys.path. Load only our trusted sibling.
scan = runpy.run_path(str(Path(__file__).resolve().with_name("scan.py")))["scan"]
STORE = Path.home() / ".config" / "skill-security-audit" / "accepted-risks.json"
IDENTITY = ("source", "skill", "target")
LEVELS = ("low", "medium", "high", "critical")
LIMIT = 16 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def text(value):
    require(isinstance(value, str) and value.strip() == value and 0 < len(value) <= 4096
            and value.isprintable(), "Expected a nonempty single line of text")
    return value


def digest(value):
    require(re.fullmatch(r"[0-9a-f]{64}", text(value)), "Expected a SHA-256 digest")
    return value


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "Duplicate JSON key")
        result[k] = v
    return result


def read_json(stream):
    data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, "JSON size limit exceeded")
    value = json.loads(data, object_pairs_hook=unique)
    require(isinstance(value, dict), "Expected a JSON object")
    return value


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def identity(review):
    scope = tuple(text(review[k]) for k in IDENTITY)
    target = review["target"]
    require(os.path.isabs(target) and os.path.normpath(target) == target
            and not target.startswith("//") and target != "/",
            "Use the absolute, normalized installation path")
    return scope


def finding_key(finding):
    key = text(finding["id"])
    require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,95}", key), "Use a stable lowercase risk ID")
    require(finding["severity"] in LEVELS, "Unknown severity belongs in gaps")
    text(finding["risk"])
    text(finding["conditions"])
    return key


def fingerprint(finding):
    # Line numbers may move. Bind to exact bytes, paths, modes and reviewed meaning.
    parts = sorted((text(e["path"]), text(e["mode"]), digest(e["sha256"]))
                   for e in finding["evidence"])
    require(parts, "Every risk needs evidence")
    payload = [finding_key(finding), finding["risk"], finding["severity"],
               finding["conditions"], parts]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()


def line_range(ref):
    first, last = ref["start"], ref["end"]
    require(type(first) is int and type(last) is int and 1 <= first <= last,
            "Invalid evidence line range")
    return first - 1, last


def validate(store):
    require(set(store) == {"schema", "reviews"} and type(store["schema"]) is int
            and store["schema"] == 1
            and isinstance(store["reviews"], list), "Unsupported decision file")
    seen, tokens = set(), set()
    for record in store["reviews"]:
        scope = identity(record)
        token = text(record["review_id"])
        require(re.fullmatch(r"[0-9a-f]{32}", token), "Invalid review ID")
        require(scope not in seen and token not in tokens, "Duplicate review")
        seen.add(scope)
        tokens.add(token)
        digest(record["tree_sha256"])
        text(record["reviewed_at"])
        require(isinstance(record["findings"], dict), "Invalid findings")
        for key, finding in record["findings"].items():
            require(finding["rechecked"] is True and isinstance(finding["evidence"], list)
                    and key == finding_key(finding) and fingerprint(finding) == finding["fingerprint"],
                    "Inconsistent stored finding")
            for ref in finding["evidence"]:
                line_range(ref)
            if "accepted" in finding:
                approval = finding["accepted"]
                digest(approval["tree_sha256"])
                text(approval["reason"])
                text(approval["at"])
                require(approval["fingerprint"] == finding["fingerprint"]
                        and identity(approval) == scope, "Acceptance does not match this risk")


def private_fd(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        os.close(fd)
        raise ValueError("Expected an owner-only regular file (0600, no links)")
    return fd


@contextmanager
def database():
    directory = STORE.parent
    require(directory.is_absolute() and directory.resolve() == directory,
            "Use a real private configuration directory, not a symlink")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = directory.lstat()
    require(info.st_uid == os.getuid() and stat.S_ISDIR(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o700, "Decision directory must be owner-only (0700)")
    with os.fdopen(private_fd(directory / ".lock", os.O_RDWR | os.O_CREAT), "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            fd = private_fd(STORE, os.O_RDONLY)
        except FileNotFoundError:
            store = {"schema": 1, "reviews": []}
            old = None
        else:
            with os.fdopen(fd, "rb") as saved:
                store = read_json(saved)
            validate(store)
            old = json.dumps(store)
        yield store
        validate(store)
        if old == json.dumps(store):
            return
        data = (json.dumps(store, indent=2, ensure_ascii=False) + "\n").encode()
        require(len(data) <= LIMIT, "Decision file too large")
        fd, temp = tempfile.mkstemp(dir=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, STORE)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)


def inspect(snapshot, report):
    require(set(report) == {*IDENTITY, "tree_sha256", "complete", "gaps", "findings"},
            "Expected only source, skill, target, tree_sha256, complete, gaps and findings")
    identity(report)
    require(report["complete"] is True and report["gaps"] == [],
            "Incomplete review. Keep prior decisions unchanged and report all gaps")
    expected = digest(report["tree_sha256"])
    require(isinstance(report["findings"], list), "Expected findings array")
    capture, findings = {}, {}
    for f in report["findings"]:
        require(set(f) == {"id", "risk", "severity", "conditions", "evidence", "rechecked"},
                "Unexpected finding fields")
        key = finding_key(f)
        require(key not in findings, "Duplicate finding ID")
        require(f["rechecked"] is True, "Recheck the risk, controls and surrounding behavior first")
        require(isinstance(f["evidence"], list) and f["evidence"], "Missing evidence")
        for ref in f["evidence"]:
            require(set(ref) == {"path", "start", "end"}, "Invalid evidence reference")
            capture[text(ref["path"])] = None
        findings[key] = f
    code, current = scan(snapshot, expected, all_lines=True, capture=capture)
    require(code != 2 and current["matches_expected"] is True,
            "Snapshot changed or scan incomplete. No decisions applied")
    modes = {item["path"]: item["mode"] for item in current["entries"]}
    lines = {}
    for path, data in capture.items():
        require(data is not None, "Evidence file not found in snapshot")
        lines[path] = data.splitlines(keepends=True)
    for f in findings.values():
        for ref in f["evidence"]:
            path = ref["path"]
            start, end = line_range(ref)
            require(end <= len(lines[path]), "Evidence range outside the reviewed file")
            fragment = b"".join(lines[path][start:end])
            require(fragment.strip(), "Evidence cannot be blank")
            ref.update(mode=modes[path], sha256=hashlib.sha256(fragment).hexdigest())
        f["fingerprint"] = fingerprint(f)
    return {**{k: report[k] for k in IDENTITY}, "tree_sha256": expected,
            "review_id": uuid.uuid4().hex, "reviewed_at": now(), "findings": findings}


def compare(store, current):
    reviews = store["reviews"]
    previous = next((r for r in reviews if identity(r) == identity(current)), None)
    old = previous["findings"] if previous else {}
    fresh = current["findings"]
    changes = {"new": [], "changed": [], "pending": [], "accepted": [], "resolved": []}
    for key, f in fresh.items():
        before = old.get(key)
        if not before:
            changes["new"].append(f)
        elif before["fingerprint"] != f["fingerprint"]:
            changes["changed"].append({"current": f, "previous": before})
        elif "accepted" in before:
            f["accepted"] = before["accepted"]
            changes["accepted"].append(f)
        else:
            changes["pending"].append(f)
    changes["resolved"] = [f for k, f in old.items() if k not in fresh]
    # Replace only the last completed audit. Removed or changed acceptances cannot reappear.
    if previous:
        reviews.remove(previous)
    reviews.append(current)
    return {**changes, "previous_tree_sha256": previous and previous["tree_sha256"]}


def decision(record, args):
    if args.command == "accept":
        reasons = read_json(sys.stdin.buffer)
        require(reasons, "Supply an explicit reason for each accepted ID")
        for key, reason in reasons.items():
            f = record["findings"][key]
            require("accepted" not in f, "Revoke an existing decision before replacing it")
            f["accepted"] = {**{k: record[k] for k in IDENTITY}, "tree_sha256": record["tree_sha256"],
                             "fingerprint": f["fingerprint"], "reason": text(reason), "at": now()}
    else:
        for key in args.ids:
            del record["findings"][key]["accepted"]
    # An old decision command cannot undo a later revocation.
    record["review_id"] = uuid.uuid4().hex


def run(args):
    if args.command == "review":
        current = inspect(args.snapshot, read_json(sys.stdin.buffer))
    with database() as store:
        if args.command == "init":
            return 0, {"path": str(STORE), "reviews": len(store["reviews"])}
        if args.command == "previous":
            return 0, {"reviews": [r for r in store["reviews"] if r["skill"] == args.skill]}
        if args.command == "review":
            output = compare(store, current)
        else:
            current = next((r for r in store["reviews"] if r["review_id"] == args.review_id), None)
            require(current, "Unknown or stale review ID. Read the current review first")
            decision(current, args)
            output = {}
        pending = [k for k, f in current["findings"].items() if "accepted" not in f]
        output.update(unaccepted_ids=pending, status="STOP" if pending else "NO_PENDING_FINDINGS",
                      **{k: current[k] for k in (*IDENTITY, "tree_sha256", "review_id")})
    return int(bool(pending)), output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("previous").add_argument("skill")
    commands.add_parser("review").add_argument("snapshot")
    commands.add_parser("accept").add_argument("review_id")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("review_id")
    revoke.add_argument("ids", nargs="+")
    args = parser.parse_args()
    try:
        require(os.name == "posix", "POSIX required")
        code, result = run(args)
    except (OSError, KeyError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        message = str(exc) if type(exc) is ValueError else "Check the private file, input and IDs"
        code, result = 2, {"status": "STOP", "error": message}
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
