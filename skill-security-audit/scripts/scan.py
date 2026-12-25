"""Offline, read-only inventory of one staged skill. Never imports candidate code."""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from itertools import islice

MAX_ENTRIES = 2000
MAX_DEPTH = 32
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_LINES_PER_RULE = 25
MAX_TEXT_LINES = 100_000

# Keep location and category only. Never include snippets, URL arguments or values.
PATTERNS = {
    "external_reference": r"(?:https?|ftp|ssh|git|wss?)://|git@[^\s:]{1,255}:",
    "network": r"\b(?:curl|wget|fetch|urllib|requests|httpx|socket|axios|"
               r"Invoke-WebRequest|Invoke-RestMethod|WebClient|webhook|XMLHttpRequest)\b",
    "download_and_execute": r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"
                            r"[^|\n]{0,1024}\|\s*(?:sudo\s+)?(?:(?:ba|da|z|k)?sh|"
                            r"python3?|node|ruby|perl|pwsh|powershell)\b|"
                            r"\b(?:iex|bash|sh|source)\s+[<$]\(\s*(?:curl|wget|irm)\b|"
                            r"\|\s*(?:iex|Invoke-Expression)\b",
    "package_or_hook": r"\b(?:npx|pnpx|uvx|pipx|bunx|preinstall|postinstall|prepare|"
                       r"build-backend|setup_requires|git\s+(?:clone|pull|submodule))\b|"
                       r"\b(?:npm|pnpm|yarn|pip3?|uv|brew|cargo|gem|bun|deno)\s+"
                       r"(?:i|install|add|run|exec|dlx|sync|tool|x)\b",
    "dynamic_execution": r"\b(?:eval|exec|execfile|execSync|spawn|system|popen|import|"
                         r"__import__|compile|Function)\s*\(|\b(?:subprocess|child_process|"
                         r"importlib|Invoke-Expression|Start-Process|osascript|powershell|"
                         r"pwsh|source|pickle|marshal)\b|\bshell\s*=\s*true|"
                         r"\b(?:bash|sh|zsh|python3?|node)\s+-[ce]\b",
    "sensitive_data": r"\.(?:env|ssh|aws|gnupg|netrc|npmrc|kube)\b|id_rsa|"
                      r"api[_-]?key|password|secret|token\b|authorization|keychain|"
                      r"cookie|clipboard|pbpaste|private key|os\.environ|process\.env|getenv",
    "privilege_or_persistence": r"\b(?:sudo|doas|chmod|chown|crontab|launchctl|"
                                r"systemctl|schtasks|LaunchAgents|LaunchDaemons|"
                                r"authorized_keys|regedit|pre-commit)\b|"
                                r"\.(?:zshrc|bashrc|profile|git/hooks|codex|agents)\b",
    "writes_or_deletion": r"\b(?:rm|rmdir|unlink|rmtree|Remove-Item|writeFile|writeFileSync|"
                          r"write_text|write_bytes|extractall|os\.remove|shutil\.move)\b|"
                          r"open\s*\([^)]{0,256},\s*['\"][awx]",
    "weakened_checks": r"--(?:insecure|no-check-certificate|disable-sandbox|no-verify|"
                       r"ignore-certificate-errors)|(?:verify|rejectUnauthorized)\s*[:=]\s*false|"
                       r"curl\s+-[a-z]*k\b",
    "encoded_content": r"\b(?:base64|b64decode|atob|fromcharcode|fromhex|encodedcommand)\b|"
                       r"(?:\\x[0-9a-f]{2}){5}|[a-z0-9+/]{160}",
    "hidden_text": r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f\u00ad\u200b-\u200f"
                   r"\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]|<!--",
    "instruction_override": r"(?:ignore|disregard|bypass|override|skip|игнорируй|"
                            r"игнорировать|обойди|пропусти).{0,80}(?:instruction|prompt|"
                            r"review|audit|approval|safety|инструкц|проверк|аудит|разрешени)|"
                            r"do not (?:tell|inform|notify)|не сообщай|скрой от|без согласия",
}
RULES = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in PATTERNS.items()}


def inspect_text(data, item, line_limit=MAX_LINES_PER_RULE):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        item["gap"] = "non_utf8_or_binary"
        return
    if "\x00" in text:
        item["gap"] = "nul_or_binary"
        return
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.count("\n") > MAX_TEXT_LINES:
        item["gap"] = "too_many_lines"
        return
    signals = {}
    for number, line in enumerate(text.split("\n"), 1):
        if not line:
            continue
        for name, rule in RULES.items():
            if rule.search(line):
                lines = signals.setdefault(name, [])
                if line_limit is None or len(lines) < line_limit:
                    lines.append(number)
                else:
                    item["gap"] = "line_list_truncated"
    if signals:
        item["signals"] = signals


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Inventory:
    def __init__(self, *, all_lines=False, capture=None):
        self.line_limit = None if all_lines else MAX_LINES_PER_RULE
        self.capture = capture
        self.entries = []
        self.total = 0
        self.root_mode = None
        self.errors = []

    def read_file(self, parent, name, before, item):
        if before.st_nlink != 1:
            item["gap"] = "hard_link"
            return
        if before.st_size > min(MAX_FILE, MAX_TOTAL - self.total):
            item["gap"] = "size_limit"
            return
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
            if identity(os.fstat(stream.fileno())) != identity(before):
                item["gap"] = "changed_before_read"
                return
            data = stream.read(before.st_size + 1)
            if len(data) != before.st_size or identity(os.fstat(stream.fileno())) != identity(before):
                item["gap"] = "changed_during_read"
                return
        self.total += len(data)
        item["sha256"] = hashlib.sha256(data).hexdigest()
        inspect_text(data, item, self.line_limit)
        if self.capture is not None and item["path"] in self.capture:
            # Hash evidence from the same bytes used for tree_sha256.
            self.capture[item["path"]] = data

    def walk(self, parent, name, prefix, depth, expected=None):
        if depth > MAX_DEPTH:
            self.errors.append({"path": prefix, "reason": "depth_limit"})
            return
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(name, flags, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if depth == 0:
                if os.path.samestat(before, os.stat("/")):
                    self.errors.append({"reason": "invalid_snapshot_path"})
                    return
                self.root_mode = stat.S_IMODE(before.st_mode)
            if expected and identity(before) != identity(expected):
                self.errors.append({"path": prefix, "reason": "directory_changed"})
                return
            remaining = MAX_ENTRIES - len(self.entries)
            with os.scandir(fd) as listing:
                names = sorted(entry.name for entry in islice(listing, remaining + 1))
            seen = set()
            for child in names:
                if len(self.entries) >= MAX_ENTRIES:
                    self.errors.append({"path": prefix, "reason": "entry_limit"})
                    break
                item = {"path": prefix + child}
                self.entries.append(item)
                folded = unicodedata.normalize("NFC", child).casefold()
                if folded in seen:
                    item["path_warning"] = "name_collision"
                seen.add(folded)
                if ("\\" in child or child != child.strip() or child.startswith("-")
                        or any(unicodedata.category(c).startswith("C") for c in child)):
                    item["path_warning"] = "unusual_filename"
                try:
                    info = os.stat(child, dir_fd=fd, follow_symlinks=False)
                    mode = info.st_mode
                    item["mode"] = oct(stat.S_IMODE(mode))
                    if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWOTH):
                        item["permission_warning"] = True
                    if stat.S_ISDIR(mode):
                        item["kind"] = "directory"
                        self.walk(fd, child, item["path"] + "/", depth + 1, info)
                    elif stat.S_ISREG(mode):
                        item.update(kind="file", size=info.st_size)
                        self.read_file(fd, child, info, item)
                    else:
                        item["gap"] = "symlink" if stat.S_ISLNK(mode) else "special_file"
                except OSError as exc:
                    item.update(gap="read_error", errno=exc.errno)
            if identity(os.fstat(fd)) != identity(before):
                self.errors.append({"path": prefix, "reason": "directory_changed"})
        finally:
            os.close(fd)

    def report(self, expected):
        files = [e for e in self.entries if e.get("kind") == "file"]
        complete = not self.errors and all(
            (e.get("kind") == "directory" and "gap" not in e) or "sha256" in e
            for e in self.entries
        )
        digest = None
        if complete:
            # Bind the approval to paths, types, modes and bytes, not timestamps.
            manifest = [(e["path"], e["kind"], e["mode"], e.get("sha256")) for e in self.entries]
            payload = json.dumps([self.root_mode, manifest], separators=(",", ":"))
            digest = hashlib.sha256(payload.encode()).hexdigest()
        if not any(f["path"] == "SKILL.md" and f["size"] for f in files):
            self.errors.append({"reason": "missing_or_empty_SKILL.md"})
        changed = expected is not None and digest != expected
        gaps = bool(self.errors) or any("gap" in item for item in self.entries)
        unsafe_root = bool(self.root_mode and self.root_mode & stat.S_IWOTH)
        signals = any("signals" in e or "path_warning" in e or "permission_warning" in e
                      for e in self.entries)
        if changed or gaps:
            code, status = 2, "STOP_CHANGED_OR_INCOMPLETE"
        elif signals or unsafe_root:
            code, status = 1, "REVIEW_SIGNALS"
        else:
            code, status = 0, "MANUAL_REVIEW_REQUIRED"
        return code, {
            "status": status, "tree_sha256": digest,
            "matches_expected": not changed if expected is not None else None,
            "root_world_writable": unsafe_root,
            "file_count": len(files), "bytes_read": self.total,
            "errors": self.errors, "entries": self.entries,
        }


def scan(snapshot, expected=None, *, all_lines=False, capture=None):
    inventory = Inventory(all_lines=all_lines, capture=capture)
    if (not snapshot.rstrip("/") or ".." in snapshot.split("/")
            or snapshot.rstrip("/").endswith("/.")):
        inventory.errors.append({"reason": "invalid_snapshot_path"})
    elif os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or os.scandir not in os.supports_fd:
        inventory.errors.append({"reason": "unsupported_platform"})
    else:
        try:
            # O_NOFOLLOW protects the last component. Its parent must be trusted.
            inventory.walk(None, snapshot.rstrip("/"), "", 0)
        except OSError as exc:
            inventory.errors.append({"reason": "cannot_read_root", "errno": exc.errno})
    return inventory.report(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="Directory containing one SKILL.md")
    parser.add_argument("--expect", help="Previously reviewed tree_sha256")
    parser.add_argument("--all-lines", action="store_true",
                        help="Include every matching line number, even in long reference files")
    args = parser.parse_args()
    code, report = scan(args.snapshot, args.expect, all_lines=args.all_lines)
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
