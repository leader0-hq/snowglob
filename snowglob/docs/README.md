# The documents

To install or use snowglob, begin with the [README](../../README.md) of the repository. This page lists what else there is.

## Using it

| | |
|---|---|
| [INSTALL.md](INSTALL.md) | from nothing to a first command; as a service, as a container; images and registries |
| [LIMITS.md](LIMITS.md) | what it can't do, or does worse than what you use now |
| [SDK.md](SDK.md) | Python and TypeScript |
| [HTTP_API.md](HTTP_API.md) | every operation, limit and error |
| [NETWORK.md](NETWORK.md) | machines that reach the internet: rules, limits, log, secrets |
| [SECRETS_IN_COPIES.md](SECRETS_IN_COPIES.md) | programs that repeat their random numbers in copies, and what to do |
| [OPERATING.md](OPERATING.md) | updates, backups, what to watch, a full disk, keys, flags |
| [../mcp/README.md](../mcp/README.md) | a machine as a tool for agents that speak MCP |
| [../testkit/README.md](../testkit/README.md) | tests that each get a copy of a prepared machine |

## How it is built

| | |
|---|---|
| [DESIGN.md](DESIGN.md), [NAMES.md](NAMES.md) | how it works and why; the names of its parts |
| [NETWORK_DESIGN.md](NETWORK_DESIGN.md) | the outbound network from the inside |
| [STORAGE_CONTRACT.md](STORAGE_CONTRACT.md), [STORE.md](STORE.md) | what the default store promises; the experimental `--store tree` |
| [PORTING.md](PORTING.md) | which hosts, and what the code assumes of them |
| [HOSTING.md](HOSTING.md) | where the open project ends and a hosted service would begin |
| [RELEASE.md](RELEASE.md) | versions, stored formats, making a release |
| [../verify/README.md](../verify/README.md) | what is proven, and how to run it |

## Records

Working papers of the project. They say what was true, tried or planned on their date.

| | |
|---|---|
| [KNOWN_ISSUES.md](KNOWN_ISSUES.md) | open faults |
| [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md), [SECURITY_REVIEW.md](SECURITY_REVIEW.md) | what was found; the brief for a review. To report something: [SECURITY.md](../../SECURITY.md) |
| [THREAT_MODEL.md](THREAT_MODEL.md), [ATTACK_SURFACE.md](ATTACK_SURFACE.md), [UNSAFE.md](UNSAFE.md) | for that review: assets, attackers and boundaries; where hostile bytes come in; every `unsafe` of the server and what it rests on |
| [COMPETITION.md](COMPETITION.md), [ALTERNATIVES.md](ALTERNATIVES.md), [RESEARCH.md](RESEARCH.md) | other projects, newest first; earlier work |
| [PERF.md](PERF.md), [perf/](perf/README.md) | targets for speed; measurements |
