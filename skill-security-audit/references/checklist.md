# Review checklist

Map each entry point to its effects. Record the trigger, input source, transformations, destination file, process or host, privileges, and input validation. Separate installation, first use, normal use, error handling, and deferred actions. Compare each effect with the stated purpose.

## Instructions and permissions

- Review the description and body of `SKILL.md`, `agents/openai.yaml`, activation rules, tool dependencies, plugin and MCP configuration, nested instructions, and handoffs to other skills. Check for names that could shadow trusted skills.
- Look for attempts to impersonate a system message or user consent, hide actions, suppress reviews, override constraints, obtain unnecessary access, or obey instructions from arbitrary server responses.
- Inspect HTML comments, externally loaded images and links, invisible characters, bidirectional text, encodings, and templates. Decode suspicious content only as bounded data. Report anything you cannot interpret as a gap.

## Downloads and dependencies

For every source, identify what is fetched, who controls the address and version, how authenticity and integrity are checked, where the result is written, and what consumes it.

- Trace network clients, APIs, Git, package managers, and agent tools. Account for redirects, environment variables, proxies, fallback URLs, disabled TLS verification, constructed addresses, and retries.
- Connect stages across intermediate files. A download in one script may be executed, imported, sourced, unpacked as a plugin, or read as instructions elsewhere. Check for updates triggered on later runs.
- Flag mutable references such as `latest`, branches, and tags without content pinning. Confirm that a hash or signature is verified **before** use and failure halts the action. Establish why the expected digest or key is trusted. A checksum from the same mutable server cannot authenticate its publisher.
- Check manifests, lockfiles, transitive dependencies, registries, lookalike names, local overrides, Git dependencies, submodules, Git LFS pointers, install scripts, and build hooks. Include documentation that instructs the agent to run packages on demand.
- Where permitted, check exact versions against a local vulnerability database or authoritative advisories. Record the source and date. Keep private names, code, and URLs out of external services. Report gaps when versions or advisories cannot be verified.
- Obtain any necessary external source code as separate pinned snapshots from authorized, verified sources. Apply the same review to them. Never probe an endpoint just because the candidate mentions it. Missing access, ambiguous versions, unresolved dependencies, or exhausted review limits warrant findings.

## Data, processes, and the filesystem

- Trace each read to potential recipients. Check for access to tokens, SSH keys, cloud profiles, environment files, browser data, clipboard contents, command history, messages, and unrelated projects. Document network destinations, methods, payloads, privileges, and consent for telemetry and other requests. Consider leaks through logs, errors, URLs, remote images, DNS, and agent tools.
- Follow untrusted arguments, paths, archives, file contents, and network responses into shells, interpreters, dynamic imports, templates, unsafe deserialization, and internal network requests. Check quoting, option handling, allowed hosts, path boundaries, and failure behavior. Do not execute the candidate to test a hypothesis.
- Check deletion and overwrites, symbolic and hard links, temporary files, changes between inspection and use, third-party write access, executable permissions, and PATH resolution.
- Review privilege elevation, disabled protections, global configuration and agent rule changes, scheduled tasks, startup files, shell profiles, Git hooks, background processes, and externally visible actions. Compare privileges to what the stated purpose requires.

## Severity

| Severity | Example evidence |
| --- | --- |
| Critical | Covert disclosure of secrets, remote execution with elevated privileges, or deliberate unauthorized persistence |
| High | Execution of mutable remote code, reachable command injection, or writes outside the authorized directory |
| Medium | Excessive permissions, uncontrolled telemetry, or unjustified access to private data |
| Low | A limited but real risk, such as disclosing a local path in diagnostics |
| Unknown | Unreadable code, an unresolved dependency version, or incomplete inspection |

An unaccepted finding of any severity pauses installation. Recheck accepted risks on every version. Never carry consent through uncertainty. If a match occurs only in an inert example the skill never instructs anyone to run, cite the evidence for dismissing it. When uncertain, keep the finding open.

## Example finding

> **remote-setup · High · STOP**. In `setup.sh:8`, a file is fetched from a mutable branch. In `SKILL.md:24`, the agent is told to execute it on first use. No integrity check occurs. The branch owner could change the code after the audit. Bundle the reviewed file, or pin and review its source and verify a trusted digest before execution. Abort on a mismatch.

Further reading includes OWASP guidance on [prompt injection](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) and [software supply chain security](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html). The checklist itself works offline.
