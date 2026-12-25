# Skill Security Audit

[![skills.sh](https://skills.sh/b/tadatuta/skill-security-audit)](https://skills.sh/tadatuta/skill-security-audit)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Review an agent skill **before you install it**. The auditor reads instructions and code together, follows downloads across files, and reports what could run, what it could access, and where data could go.

**Updates show new and changed risks first.** The agent checks the entire new version and asks about unresolved findings. A previously accepted risk carries over only when its evidence, conditions and scope still match. Incomplete checks always pause installation.

The audit runs when your agent invokes this skill. Installing it alone cannot intercept every install command or change your agent's global rules.

## Install

Inspect the [instructions](skill-security-audit/SKILL.md), [checklist](skill-security-audit/references/checklist.md), [scanner](skill-security-audit/scripts/scan.py) and [decision helper](skill-security-audit/scripts/risks.py) first. Then run the following in the project where you want to use the auditor.

```sh
npx skills add tadatuta/skill-security-audit --skill skill-security-audit
```

Select your agent when prompted. To target Codex directly, append `--agent codex`. The scanner requires Python 3.9 or later on a POSIX system such as macOS or Linux. It uses only the standard library.

## Ask for a review

In Codex, mention the auditor explicitly and provide the candidate's source.

> Use $skill-security-audit to review the skill in /path/to/candidate. Report the findings without installing it.

For an installation request, specify what the agent should do with the result.

> Use $skill-security-audit before updating the skill from the GitHub repository I linked. Show me what changed first. Stop for new risks, changes to previous risks, pending decisions, or gaps.

The agent responds in your language. It inventories the files, reviews behavior and permissions, and checks the candidate again before installation.

## Remember a decision

After reading a report, identify the finding and explain why its risk is acceptable in your situation. For example, if a report identifies an outbound request as `docs-query`, you might say the following.

> Accept docs-query for this skill because this project only processes public documentation. Keep the other findings open.

The private file `~/.config/skill-security-audit/accepted-risks.json` stores the latest completed audit per source, skill and destination. Each active decision includes the original reviewed tree SHA-256, the specific risk, evidence fingerprints, conditions, date and your reason. It stays outside installed skills and the repository. Keep it private. You can ask the auditor to revoke a decision by ID.

| On the next review | What happens |
| --- | --- |
| An unrelated paragraph changes or cited lines move | The agent rechecks the risk and can carry over the original decision. |
| A command, data recipient, privilege, mitigation or severity changes | The report shows the difference and asks for a new decision. |
| A new risk appears or an earlier decision is pending | Installation waits for your decision on those items. |
| A risk disappears | Its acceptance expires. A later return counts as new. |
| The review has a gap or the ledger is invalid | Installation stops. The previous baseline stays intact. |

See [the decision workflow](skill-security-audit/references/decisions.md) for the JSON format, comparison rules and commands. The helper compares evidence supplied by a reviewer. It cannot infer whether your reason still applies or protect the file from another process running as you.

## What a finding looks like

**STOP · remote-setup · High risk — Unverified code runs on first use**

| Evidence | Impact | Suggested fix |
| --- | --- | --- |
| `setup.sh:8` downloads a file from a branch. `SKILL.md:24` tells the agent to run that file. | The remote file can change after review and execute with the user's permissions. | Bundle the reviewed source or pin it and verify a trusted digest before execution. |

The full report also covers hidden instructions, privilege changes, secrets, outbound requests, dependencies, file writes, persistence, and gaps in coverage. See the [review checklist](skill-security-audit/references/checklist.md) for the criteria.

## Run the scanner separately

From a trusted checkout of this repository, point the scanner at a separate, unpacked skill directory containing `SKILL.md`. Keep the candidate outside active skill directories.

```sh
python3 -I -S -B skill-security-audit/scripts/scan.py /path/to/candidate
```

The read-only scanner makes no network requests. Its JSON output includes a file inventory, SHA-256 digests, signal categories, line numbers, and coverage gaps. Use `--all-lines` for the full list of matching lines. To check for changes, repeat the command with `--expect` followed by the original `tree_sha256`.

| Exit code | Meaning |
| --- | --- |
| 0 | No automated signals. A manual review is still required. |
| 1 | Investigate the reported signals in context. |
| 2 | The scan was incomplete, the input was invalid, or the snapshot changed. |

Static checks can miss unsafe behavior and flag harmless documentation. The scanner cannot verify publisher identity or guarantee what a remote service will return later. Its digest covers local paths, types, POSIX modes, and file contents. The [audit instructions](skill-security-audit/SKILL.md) specify size limits and describe how to handle incomplete scans.

## Test

```sh
python3 -I -S -B -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) © 2026 Vladimir Grinenko
