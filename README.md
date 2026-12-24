# Skill Security Audit

[![skills.sh](https://skills.sh/b/tadatuta/skill-security-audit)](https://skills.sh/tadatuta/skill-security-audit)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Review an agent skill **before you install it**. The auditor reads instructions and code together, follows downloads across files, and reports what could run, what it could access, and where data could go.

**Any finding pauses installation until you decide**, even if the risk is low or part of the review could not be completed. The audit runs when your agent invokes this skill. Installing it alone cannot intercept every install command or change your agent's global rules.

## Install

Inspect the [instructions](skill-security-audit/SKILL.md), [checklist](skill-security-audit/references/checklist.md), and [scanner](skill-security-audit/scripts/scan.py) first. Then run the following in the project where you want to use the auditor.

```sh
npx skills add tadatuta/skill-security-audit --skill skill-security-audit
```

Select your agent when prompted. To target Codex directly, append `--agent codex`. The scanner requires Python 3.9 or later on a POSIX system such as macOS or Linux. It uses only the standard library.

## Ask for a review

In Codex, mention the auditor explicitly and provide the candidate's source.

> Use $skill-security-audit to review the skill in /path/to/candidate. Report the findings without installing it.

For an installation request, specify what the agent should do with the result.

> Use $skill-security-audit before installing the skill from the GitHub repository I linked. Show me the report first. Stop if you find any issue or cannot verify a dependency.

The agent responds in your language. It inventories the files, reviews behavior and permissions, and checks the candidate again before installation. Approval applies only to the reviewed snapshot. Changes require a new review.

## What a finding looks like

**STOP · R1 · High risk — Unverified code runs on first use**

| Evidence | Impact | Suggested fix |
| --- | --- | --- |
| `setup.sh:8` downloads a file from a branch. `SKILL.md:24` tells the agent to run that file. | The remote file can change after review and execute with the user's permissions. | Bundle the reviewed source or pin it and verify a trusted digest before execution. |

The full report also covers hidden instructions, privilege changes, secrets, outbound requests, dependencies, file writes, persistence, and gaps in coverage. See the [review checklist](skill-security-audit/references/checklist.md) for the criteria.

## Run the scanner separately

From a trusted checkout of this repository, point the scanner at a separate, unpacked skill directory containing `SKILL.md`. Keep the candidate outside active skill directories.

```sh
python3 -I -S -B skill-security-audit/scripts/scan.py /path/to/candidate
```

The read-only scanner makes no network requests. Its JSON output includes a file inventory, SHA-256 digests, signal categories, line numbers, and coverage gaps. To check for changes, repeat the command with `--expect` followed by the original `tree_sha256`.

| Exit code | Meaning |
| --- | --- |
| 0 | No automated signals. A manual review is still required. |
| 1 | Investigate the reported signals in context. |
| 2 | The scan was incomplete, the input was invalid, or the snapshot changed. |

Static checks can miss unsafe behavior and flag harmless documentation. The scanner cannot verify publisher identity or guarantee what a remote service will return later. Its digest covers local paths, types, POSIX modes, and file contents. The [audit instructions](skill-security-audit/SKILL.md) specify size limits and describe how to handle incomplete scans.

## Test

```sh
python3 -I -S -B tests/test_scan.py
```

## License

[MIT](LICENSE) © 2026 Vladimir Grinenko
