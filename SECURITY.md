# Security policy

Tracewarden runs part of its code with elevated privileges, so vulnerabilities in it matter.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub private vulnerability reporting](https://github.com/AlexisPac0/Tracewarden/security/advisories/new).

Include what you found, how to reproduce it, and the version or commit you tested.
You will get an answer within 7 days. Once a fix is released, you will be credited in the
advisory unless you prefer otherwise.

## Supported versions

Tracewarden is pre-alpha. Only the latest commit on `main` receives fixes.

## Scope

In scope: the agent (`tw-sensor`, `tw-core`, `tw-act`), the CLI, rule and profile loading,
and the release pipeline.

Out of scope: detections that miss an attack (open a regular issue for those), and findings
that require an attacker who already has root on the machine, unless they break the guarantees
described in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
