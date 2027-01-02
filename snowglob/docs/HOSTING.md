# The boundary a hosted service builds on

snowglob is open for everything that runs on **one host**: the whole workspace, the HTTP API, the SDKs, the console behind `--console`, and `--multi` for several tenants on one machine. This page names the line a hosted service across **many hosts** would build on. It describes what such a service is and which public API it uses. It contains no plans of that service.

## What a hosted service is

A service that runs snowglob for many customers on many hosts adds four things that are deliberately not in this repository:

- **Placement.** Which host a tenant's worker runs on, and when a session or a template moves to another host.
- **Moving sessions.** Failover and migration of running sessions and their data between hosts.
- **Accounts.** Sign-up, plans, and the business relationship around the technical tenant.
- **Billing.** Metering from the usage counts the open server already gives, turned into invoices.

None of these is a wall between guests and hosts or between tenants. Those walls are all here, in the open repository, and stay here. For now, 1.0 claims them for your own code only, not for strangers' ([LIMITS.md](LIMITS.md#whose-code)).

## The public API the service builds on

The service talks to open servers **only** through these interfaces, never by patching them:

| What the service needs | The open interface it uses |
|---|---|
| Start, stop, fork, exec, read files in a tenant's machines | The HTTP data plane, [HTTP_API.md](HTTP_API.md) (`/v1/sessions`, `/v1/sessions/:id/exec`, `/v1/sessions/:id/fork`, `/v1/sessions/:id/files`, …) |
| Administration of tenants and their keys | `snowglob keys add LABEL --tenant NAME`, `list`, `revoke ID`, and the key file; with `--multi` each tenant has a worker process and a data directory of its own ([OPERATING.md](OPERATING.md)) |
| Usage counts for metering and quotas | `GET /v1/disk` (who holds what on disk), `GET /v1/stats` (admin: memory, pauses), the usage counts in `GET /api/console/stats` (a key that may manage), and the per-session `Status` fields |
| Images and templates a tenant can start from | `GET /v1/templates`, `POST /v1/templates`, `snowglob image … --tenant NAME` |

If the service needs more — starting a tenant's worker on a given host, moving a session to another host — that is added to the **open** server as a public interface with a test, not kept as a closed fork. The open repository stays the one that is proven, attacked and tested.

## What this means

- The open project is complete for anybody on one host, a team or several teams sharing it.
- The closed service holds no wall of its own between guests and hosts or between tenants. If it ever does, that part comes under the same rules (attack, controls) in its own repository.
- The service's repository depends on the open crates or binaries by version. No closed code lives in this repository.
