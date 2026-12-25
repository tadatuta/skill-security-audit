"""End-to-end decision tests with a fresh private home and inert fixtures."""

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "skill-security-audit" / "scripts"
COMMAND = [sys.executable, "-I", "-S", "-B"]


class DecisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.store = self.home / ".config/skill-security-audit/accepted-risks.json"
        self.folder = self.home / "snapshot"
        self.folder.mkdir()
        self.skill = self.folder / "SKILL.md"
        self.skill.write_text("Install optional client\nnpm install example@latest\nRead a log\n")
        self.finding = {"id": "client", "risk": "Unpinned client", "severity": "high",
                        "conditions": "Optional install of example from npm with user privileges",
                        "evidence": [{"path": "SKILL.md", "start": 2, "end": 2}],
                        "rechecked": True}
        self.another = {"id": "log", "risk": "Sensitive log", "severity": "low",
                        "conditions": "Reads selected local log",
                        "evidence": [{"path": "SKILL.md", "start": 3, "end": 3}],
                        "rechecked": True}
        self.reason = "Only used in a disposable test environment"

    def invoke(self, status, *args, data=None):
        run = subprocess.run([*COMMAND, str(SCRIPTS / "risks.py"), *map(str, args)],
                             env={**os.environ, "HOME": str(self.home)}, timeout=10,
                             input=json.dumps(data), text=True, capture_output=True)
        self.assertEqual(run.stderr, "")
        self.assertEqual(run.returncode, status, run.stdout)
        return json.loads(run.stdout)

    def draft(self, *findings):
        out = subprocess.run([*COMMAND, str(SCRIPTS / "scan.py"), str(self.folder), "--all-lines"],
                             capture_output=True, text=True, timeout=10)
        return {"source": "github.com/example/team/skills/demo", "skill": "demo",
                "target": str(self.home / ".agents/skills/demo"),
                "tree_sha256": json.loads(out.stdout)["tree_sha256"],
                "complete": True, "gaps": [], "findings": list(findings)}

    def review(self, code, *findings, **options):
        return self.invoke(code, "review", self.folder, data={**self.draft(*findings), **options})

    def accepted(self):
        first = self.review(1, self.finding)
        self.assertEqual(first["new"][0]["id"], "client")
        self.invoke(0, "accept", first["review_id"], data={"client": self.reason})
        return first

    def test_update_preserves_only_matching_risk_and_shows_new_first(self):
        start = self.accepted()
        self.skill.write_text("Added a heading\n" + self.skill.read_text())
        self.finding["evidence"][0].update(start=3, end=3)
        self.another["evidence"][0].update(start=4, end=4)
        change = self.review(1, self.finding, self.another)
        self.assertEqual(list(change)[:2], ["new", "changed"])
        self.assertNotEqual(change["tree_sha256"], start["tree_sha256"])
        self.assertEqual([risk["id"] for risk in change["new"]], ["log"])
        self.assertEqual(change["unaccepted_ids"], ["log"])
        self.assertEqual(change["previous_tree_sha256"], start["tree_sha256"])
        carried = change["accepted"][0]["accepted"]
        self.assertEqual(carried["tree_sha256"], start["tree_sha256"])
        self.assertEqual(carried["reason"], self.reason)
        self.assertEqual(self.review(1, self.finding, self.another)["pending"][0]["id"], "log")
        self.assertNotIn("npm install", self.store.read_text())

    def test_standalone_unchanged_risk_does_not_prompt(self):
        self.accepted()
        (self.folder / "docs.md").write_text("More documentation")
        rerun = self.review(0, self.finding)
        self.assertEqual(rerun["status"], "NO_PENDING_FINDINGS")
        self.assertEqual(rerun["accepted"][0]["id"], "client")
        self.assertEqual(self.store.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.store.parent.stat().st_mode & 0o777, 0o700)

    def test_edited_command_same_id_reopens_and_cannot_resurrect(self):
        self.accepted()
        original = self.skill.read_text()
        self.skill.write_text(original.replace("example@", "other@"))
        result = self.review(1, self.finding)
        self.assertEqual(result["changed"][0]["previous"]["accepted"]["reason"], self.reason)
        self.assertEqual(result["accepted"], [])
        self.skill.write_text(original)
        self.assertEqual(len(self.review(1, self.finding)["changed"]), 1)
        self.assertEqual(self.review(0)["resolved"][0]["id"], "client")
        self.assertEqual(self.review(1, self.finding)["new"][0]["id"], "client")

    def test_resolved_approval_expires_on_return(self):
        self.accepted()
        self.assertIn("accepted", self.review(0)["resolved"][0])
        self.assertEqual(self.review(1, self.finding)["unaccepted_ids"], ["client"])

    def test_cited_bytes_and_all_evidence_must_match(self):
        caller = self.folder / "usage.md"
        caller.write_bytes(b"Heading\r\nOptional on demand\r\n")
        self.finding["evidence"].append({"path": "usage.md", "start": 2, "end": 2})
        self.accepted()
        self.finding["evidence"].reverse()
        self.review(0, self.finding)
        caller.write_bytes(b"Heading\r\nOptional on demand\n")
        self.assertEqual(len(self.review(1, self.finding)["changed"]), 1)

    def test_private_lookup_and_initialization_preserve_decisions(self):
        self.assertEqual(self.invoke(0, "init")["reviews"], 0)
        self.accepted()
        before = self.store.read_bytes()
        self.assertEqual(self.invoke(0, "init")["reviews"], 1)
        self.assertEqual(self.invoke(0, "previous", "another")["reviews"], [])
        record = self.invoke(0, "previous", "demo")["reviews"][0]
        self.assertEqual(record["findings"]["client"]["accepted"]["reason"], self.reason)
        self.store.chmod(0o644)
        self.invoke(2, "previous", "demo")
        self.assertEqual(self.store.read_bytes(), before)

    def test_changed_semantics_or_permissions_reopen(self):
        self.accepted()
        for k, value in [("conditions", "Root privileges"), ("severity", "critical"),
                         ("risk", "Downloads extra code")]:
            with self.subTest(k=k):
                self.finding[k] = value
                new = self.review(1, self.finding)
                self.assertEqual(len(new["changed"]), 1)
                self.invoke(0, "accept", new["review_id"], data={"client": self.reason})
        self.skill.chmod(0o755)
        self.assertEqual(len(self.review(1, self.finding)["changed"]), 1)

    def test_identity_never_transfers_to_another_scope(self):
        self.accepted()
        for fields in ({"skill": "demo-2"}, {"source": "github.com/other/team/skills/demo"},
                       {"target": "/tmp/project/.agents/skills/demo"}):
            view = self.review(1, self.finding, **fields)
            self.assertEqual(len(view["new"]), 1)
            self.assertFalse(view["accepted"])
        self.review(0, self.finding)

    def test_partial_consent_requires_reason_and_is_revocable(self):
        r = self.review(1, self.finding, self.another)
        token = r["review_id"]
        before = self.store.read_bytes()
        for bad in ({}, {"client": ""}, {"log": "  "}, {"client": self.reason, "fake": "no"}):
            self.invoke(2, "accept", token, data=bad)
            self.assertEqual(self.store.read_bytes(), before)
        partial = self.invoke(1, "accept", token, data={"client": self.reason})
        self.assertEqual(partial["unaccepted_ids"], ["log"])
        self.invoke(2, "accept", token, data={"log": self.reason})
        revoked = self.invoke(1, "revoke", partial["review_id"], "client")
        self.assertCountEqual(revoked["unaccepted_ids"], ["client", "log"])
        self.assertFalse(self.review(1, self.finding, self.another)["accepted"])

    def test_unknown_coverage_changed_snapshot_and_tainted_reports_fail_closed(self):
        self.accepted()
        previous = self.store.read_bytes()
        draft = self.draft(self.finding)
        for modified in [{"complete": False}, {"gaps": ["not reviewed"]}, {"tree_sha256": "0"*64},
                         {"target": "demo"}, {"target": "/tmp/../demo"},
                         {"findings": [self.finding, self.finding]}, {"findings": [None]}]:
            self.invoke(2, "review", self.folder, data={**draft, **modified})
        for bad in ({"accepted": {"reason": self.reason}}, {"rechecked": False},
                    {"evidence": []}, {"severity": "unknown"},
                    {"evidence": [{"path": "../file", "start": 1, "end": 1}]}):
            self.review(2, {**self.finding, **bad})
        (self.folder / "opaque").write_bytes(b"\xff")
        self.review(2, self.finding)
        self.assertEqual(self.store.read_bytes(), previous)

    def test_candidate_cannot_supply_decisions_or_redirect_writes(self):
        (self.folder / "accepted-risks.json").write_text('{"allow":"*"}')
        self.review(1, self.finding)
        outside = self.home / "outside"
        self.store.rename(outside)
        self.store.symlink_to(outside)
        before = outside.read_bytes()
        self.invoke(2, "init")
        self.assertEqual(before, outside.read_bytes())

    def test_tampered_store_is_never_silently_replaced(self):
        self.accepted()
        current = json.loads(self.store.read_text())
        tampered = copy.deepcopy(current)
        tampered["reviews"][0]["findings"]["client"]["conditions"] = "New privileges"
        for invalid in (json.dumps(tampered), "{", '{"schema":1,"reviews":[],"reviews":[]}'):
            self.store.write_text(invalid)
            self.review(2, self.finding)
            self.assertEqual(self.store.read_text(), invalid)

    def test_many_reference_matches_can_be_inspected(self):
        (self.folder / "docs.md").write_text("https://example.invalid\n"*40)
        self.accepted()
        self.review(0, self.finding)


if __name__ == "__main__":
    unittest.main(verbosity=2)
