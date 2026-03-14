# AgentAuth Live Demo

A live HTTP demo showing cross-org agent-to-agent authorization using AgentAuth.

## Architecture

```
Acme Org (port 3101)                    Vendor Org (port 3102)
┌─────────────────────┐                 ┌─────────────────────┐
│ agent://acme/buyer   │ ── HTTP ──→    │ agent://vendor/api   │
│                      │    + token     │                      │
│ Issues token,        │                │ Parses token,        │
│ delegates to vendor  │                │ verifies chain,      │
│                      │  ←── HTTP ──  │ returns result       │
└─────────────────────┘                 └─────────────────────┘
        ↑ key discovery via GET /key/:agentId ↗
```

The Vendor server discovers Acme's public keys over HTTP (real network key discovery) — no pre-shared secrets.

## Running the demo

From the repo root:

```bash
npx tsx examples/live-demo/run-demo.ts
```

## What it demonstrates

**Scenario 1 — Success:** Acme's buyer agent issues a token scoped to `inventory.read`, delegates it to `agent://vendor/api`, and sends it to the Vendor's `/quote` endpoint. The Vendor verifies the full delegation chain by fetching Acme's public keys over HTTP, then returns a price quote.

**Scenario 2 — Failure:** The same read-only token is sent to the Vendor's `/quote-write` endpoint which requires `inventory.write`. The Vendor correctly rejects it with a 403 and detailed error information.
