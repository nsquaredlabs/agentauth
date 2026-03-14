# AgentAuth

**OAuth for AI Agents.**

Delegated, scoped, verifiable authorization for agent-to-agent interactions. When your agents talk to each other — across services, teams, or organizations — AgentAuth answers: who is this agent, what is it allowed to do, and how did it get that permission?

![npm](https://img.shields.io/npm/v/agentauth)
![license](https://img.shields.io/badge/license-MIT-blue)
![bundle size](https://img.shields.io/bundlephobia/minzip/agentauth)

---

## The Problem

AI agents increasingly call other AI agents. An order management agent calls a payment agent. A refund bot calls a dispute resolver. A procurement bot delegates to a vendor's quoting system. These interactions cross trust boundaries — between teams, services, and organizations — and they happen without a human in the loop.

Today, engineers typically handle this with:

- **Shared API keys** — No per-agent scoping, no audit trail, rotating one key breaks everything
- **Bespoke auth per integration** — Works once, doesn't generalize, no interoperability
- **No auth at all** — Just trust whatever agent shows up

None of these are acceptable when agents are initiating payments, reading sensitive data, or acting on behalf of users.

AgentAuth gives you cryptographically verifiable, scope-limited, delegatable credentials for agent-to-agent calls — with full provenance preserved at every step.

---

## A Real-World Example

Shopify runs an `order-manager` agent that needs to call Stripe's `dispute-resolver` to handle a chargeback. The chain looks like this:

```
Shopify (org root key)
  → agent://shopify/order-manager    scopes: ["payment.*"]
    → agent://shopify/refund-bot     scopes: ["payment.refund"]
      → calls agent://stripe/dispute-resolver
```

Stripe's `dispute-resolver` receives the token and verifies the full chain offline — no callback to Shopify, no shared secret, no round trip to an auth server. It confirms:

1. The token was issued by the Shopify org root key
2. Each delegation in the chain is signed by the previous agent
3. Scopes narrowed at each step (no escalation)
4. Nothing in the chain has expired

If all checks pass, `dispute-resolver` knows exactly who it's talking to and what they're authorized to do. If any check fails, it gets a structured result with error codes — and no exception is thrown.

### When do you need this?

| Situation | Why AgentAuth |
|---|---|
| Building a multi-agent system | Scoped permissions between internal agents |
| Exposing APIs to customers' agents | Verify identity and scope without building custom auth |
| Compliance and audit requirements | Cryptographic receipt trail for every interaction |
| MCP server author | Protect tools from unauthorized or over-privileged access |

---

## How It Works: From Zero to Verified

Before any agent can talk to any other agent, someone has to set up the trust infrastructure. Here's the full sequence, from nothing to a verified cross-org agent call.

### Phase 0: The Organization Sets Up

Think of this like a company getting its corporate seal, or a Certificate Authority generating its root certificate. This happens once.

```
  Acme Corp runs: AgentAuth.generateKeyPair()
       |
       v
  +---------------------------+
  |  Org Root Key Pair        |
  |  - Private key: SECRET    |  (stored in a vault, HSM, or env var)
  |  - Public key: SHARED     |  (published so verifiers can look it up)
  +---------------------------+
```

The private key never leaves the org's secure storage. The public key gets distributed to anyone who might need to verify Acme's agents — partners, customers, internal services. How it gets distributed is up to you: a config file, an HTTP endpoint, a database, DNS records. AgentAuth doesn't prescribe this — it provides the `KeyResolver` interface so you can plug in whatever works.

### Phase 1: The Org Creates Agents

Each agent gets its own key pair and an identity document signed by the org. This is like the company issuing an employee badge — the badge says who you are, and the company's signature proves you actually work there.

```
  Acme Corp (org private key)
       |
       | signs identity for
       v
  +----------------------------------+
  | Agent Identity                   |
  | - agentId: agent://acme/order-bot|
  | - capabilities: [payment.read]   |
  | - publicKey: (agent's own key)   |
  | - organizationSignature: ✓       |
  +----------------------------------+
```

### Phase 2: Agents Issue and Delegate Tokens

Now the agents can operate. When `order-bot` needs `refund-bot` to do something on its behalf, it issues a delegated token — like a manager giving a limited power of attorney to a contractor.

```
  agent://acme/order-bot
       |
       | issues token for itself: scopes = [payment.read, payment.refund]
       | delegates to refund-bot: scopes = [payment.refund]  (narrowed!)
       v
  +----------------------------------------------+
  | Token                                         |
  | - subject: agent://acme/refund-bot            |
  | - scopes: [payment.refund]                    |
  | - delegation chain:                           |
  |     link 0: order-bot → refund-bot (signed)   |
  | - signature: ✓                                |
  +----------------------------------------------+
```

### Phase 3: The Receiving Agent Verifies

When `refund-bot` presents this token to Stripe's `dispute-resolver`, verification walks the chain backwards:

```
  Stripe's dispute-resolver receives token
       |
       | 1. Is the token expired?              → No  ✓
       | 2. Does the signature check out?      → Yes ✓
       | 3. Walk the delegation chain:
       |    - link 0: order-bot → refund-bot
       |      - Is order-bot's key valid?      → Yes ✓  (looked up via KeyResolver)
       |      - Did scopes narrow or stay same? → Yes ✓
       |      - Is order-bot's signature valid? → Yes ✓
       | 4. Do the token's scopes cover
       |    what's being requested?             → Yes ✓
       |
       v
  VerificationResult { valid: true, scopes: ["payment.refund"], delegationDepth: 1 }
```

No network call to Acme. No shared secret. No auth server. Just math.

### The Trust Chain, Summarized

```
Org root key (the anchor — like a Certificate Authority)
  → signs agent identities (like issuing certificates)
    → agents sign tokens (like a signed API request)
      → agents delegate tokens (like a power of attorney)
        → verifiers check the full chain (like verifying a certificate chain)
```

If any link breaks — expired, wrong signature, scope escalation — the whole thing is invalid.

---

## Quick Start

```bash
npm install agentauth
```

```typescript
import { AgentAuth, type KeyResolver } from "agentauth";

// 1. Generate key pairs for the org and two agents
const orgKeys = await AgentAuth.generateKeyPair();
const agentAKeys = await AgentAuth.generateKeyPair();
const agentBKeys = await AgentAuth.generateKeyPair();

// 2. Create agent identities, signed by the org
const identityA = await AgentAuth.signIdentity(
  AgentAuth.createIdentity({
    agentId: "agent://acme/orchestrator",
    name: "Orchestrator",
    organizationId: "acme",
    publicKey: Buffer.from(agentAKeys.publicKey).toString("base64url"),
    capabilities: ["inventory.read", "inventory.write"],
    expiresInSeconds: 86400,
  }),
  orgKeys.privateKey,
);

// 3. Agent A issues a token for itself
const token = await AgentAuth.issueToken({
  issuer: "agent://acme/orchestrator",
  subject: "agent://acme/orchestrator",
  scopes: ["inventory.read", "inventory.write"],
  expiresInSeconds: 3600,
  issuerPrivateKey: agentAKeys.privateKey,
});

// 4. Agent A delegates to Agent B with narrowed scope
const delegated = await AgentAuth.delegateToken(
  token,
  "agent://acme/inventory-reader",
  ["inventory.read"], // inventory.write intentionally excluded
  agentAKeys.privateKey,
);

// 5. Serialize for transport
const tokenString = AgentAuth.serializeToken(delegated);
// eyJhbGdvcml0aG0iOiJFZDI1NTE5Ii...

// 6. On the receiving end — verify
const keyResolver: KeyResolver = {
  resolveAgentKey: async (id) => agentKeyMap.get(id) ?? null,
  resolveOrgKey: async (id) => orgKeyMap.get(id) ?? null,
};

const result = await AgentAuth.verify(
  AgentAuth.parseToken(tokenString),
  keyResolver,
  { requiredScope: "inventory.read" },
);

console.log(result.valid);           // true
console.log(result.agentId);        // "agent://acme/inventory-reader"
console.log(result.delegationDepth); // 1
console.log(result.scopes);         // ["inventory.read"]

// Attempt a scope that was not delegated
const denied = await AgentAuth.verify(
  AgentAuth.parseToken(tokenString),
  keyResolver,
  { requiredScope: "inventory.write" },
);

console.log(denied.valid);          // false
console.log(denied.errors[0].code); // "INSUFFICIENT_SCOPE"
```

---

## If You Know OAuth, You Already Know This

AgentAuth borrows from OAuth's mental model, but adapts it for a world where both parties are autonomous agents.

| Concept | OAuth 2.0 | AgentAuth |
|---|---|---|
| **Who issues credentials** | Authorization server (e.g., Google, Auth0) | Organization root key |
| **Who holds credentials** | User's browser / app | AI agent |
| **Credential format** | JWT access token | AgentAuth token (JWT-like, not JWT) |
| **What limits access** | Scopes (`read`, `write`, `admin`) | Scopes (`inventory.read`, `payment.*`) |
| **Delegation** | Limited — refresh tokens, token exchange | First-class — full delegation chains preserved in token |
| **Verification** | Call the token introspection endpoint | Offline — verify Ed25519 signatures locally |
| **Trust anchor** | The auth server's signing key | The organization's root key |
| **Audience restriction** | `aud` claim in JWT | `audience` field in token payload |

### What's different

**Delegation is the big one.** In OAuth, if Service A wants Service B to act on its behalf, you typically need a separate token exchange or a new client credentials grant. The original caller's identity is lost.

In AgentAuth, delegation is built into the token itself:

```
OAuth:           User → Auth Server → Service A → ??? → Service B
                                                   ^
                                          (identity lost, new grant needed)

AgentAuth:       Org → Agent A (payment.*) → Agent B (payment.refund) → Agent C
                       |___________________________|________________________|
                              full chain preserved, every link signed
```

Agent C can verify the entire chain: who started it, what scopes existed at each step, and that every delegation narrowed (or maintained) the scope. No round-trip to an auth server required.

**No auth server.** OAuth requires a centralized authorization server to issue and validate tokens. AgentAuth is a library — the org's root key pair replaces the auth server. Verification happens locally using Ed25519 signatures. This matters in agent-to-agent scenarios where adding a network hop to an auth server introduces latency and a single point of failure.

**No human in the loop.** OAuth was designed around a human granting consent ("Allow this app to access your calendar?"). AgentAuth is designed for autonomous agents that delegate to other agents programmatically, with scope constraints enforced cryptographically rather than through consent screens.

---

## Core Concepts

### Agent Identity

Every agent has an **Agent Identity Document** signed by its organization's root key. The org signature is what establishes the trust chain: if you trust the org, you trust the agent.

```typescript
// agent ID format: agent://{org}/{agent-name}
const identity = AgentAuth.createIdentity({
  agentId: "agent://acme/procurement-bot",
  organizationId: "acme",
  publicKey: "...",
  capabilities: ["payment.initiate", "inventory.*"],
  expiresInSeconds: 86400,
});

const signed = await AgentAuth.signIdentity(identity, orgPrivateKey);
```

### Scopes

Scopes follow a hierarchical `resource.action` pattern. The library enforces one rule: delegation can only narrow scopes, never widen them.

```
inventory.read       -- Read inventory
inventory.write      -- Write inventory
inventory.*          -- All inventory operations
payment.initiate     -- Initiate a payment
*                    -- Everything (use sparingly)
```

A token with `inventory.*` covers `inventory.read` and `inventory.write`. A delegated token can grant `inventory.read` from that parent — but it cannot grant `payment.initiate`, which wasn't in the original scope.

### Tokens

Tokens are portable, self-contained credentials. The format is `base64url(header).base64url(payload).base64url(signature)` — intentionally familiar to JWT readers, but NOT a JWT. Using a custom format means none of the known JWT vulnerability classes apply.

Ed25519 signatures are fast (< 1ms), small (64 bytes), and have no configuration choices that could introduce footguns. There is no algorithm negotiation in AgentAuth.

### Delegation Chains

The key differentiator from OAuth. When Agent A authorizes Agent B, and Agent B further delegates to Agent C, the full chain is embedded in the token and travels with it:

```
Org root key → Agent A (payment.*) → Agent B (payment.refund) → Agent C
                                                                    |
                                       verifies all three links  <--+
                                       offline, in microseconds
```

Chains have a maximum depth of 5 (configurable). Every link in the chain includes the delegator's signature over the scopes and timestamp. If any link is invalid, the entire token is invalid.

### Verification

Verification never throws. It always returns a `VerificationResult`, so auth failures don't crash agent workflows. The agent decides how to handle a denial.

```typescript
const result = await AgentAuth.verify(token, keyResolver, options);

if (!result.valid) {
  for (const err of result.errors) {
    // err.code: "TOKEN_EXPIRED" | "INVALID_SIGNATURE" | "INSUFFICIENT_SCOPE" | ...
    // err.message: human-readable explanation
    // err.link: which delegation link failed (if applicable)
  }
}
```

---

## API Reference

### Identity

| Function | Description |
|---|---|
| `AgentAuth.generateKeyPair()` | Generate an Ed25519 key pair `{ publicKey, privateKey }` |
| `AgentAuth.createIdentity(opts)` | Create an unsigned agent identity document |
| `AgentAuth.signIdentity(identity, orgPrivateKey)` | Sign an identity with the org's root key |
| `AgentAuth.verifyIdentitySignature(identity, orgPublicKey)` | Verify an identity's org signature |

### Tokens

| Function | Description |
|---|---|
| `AgentAuth.issueToken(opts)` | Issue a new signed token |
| `AgentAuth.delegateToken(token, newSubject, newScopes, delegatorPrivateKey)` | Delegate a token with equal or narrowed scopes |
| `AgentAuth.serializeToken(token)` | Serialize a token to a compact string for transport |
| `AgentAuth.parseToken(tokenString)` | Parse a compact token string back to an `AgentToken` |

### Verification

| Function | Description |
|---|---|
| `AgentAuth.verify(token, keyResolver, opts?)` | Full verification — signature, expiry, scopes, chain |
| `AgentAuth.verifyChain(token)` | Verify only the delegation chain structure (no key resolution) |
| `AgentAuth.verifyScope(token, requiredScope)` | Synchronous scope check — no crypto, useful for hot paths |

---

## Key Design Decisions

- **Library, not a platform.** `npm install agentauth` and you're done. No hosted service, no cloud account, no vendor lock-in.

- **Ed25519 only.** No algorithm negotiation means no downgrade attacks. If the protocol needs a new algorithm, it gets a new version.

- **No network calls in core.** The library never makes HTTP requests. Key resolution is handled by the `KeyResolver` interface — provide an in-memory map for tests, a database lookup in production, or DNS-based discovery for cross-org scenarios.

- **Verification never throws.** Auth failures return `VerificationResult` with `valid: false`. Agent workflows don't need to wrap verification in try/catch.

- **Custom token format, not JWT.** The wire format is JWT-like (three base64url segments) but uses its own header and is verified against its own implementation. This sidesteps the entire class of JWT-specific vulnerabilities (algorithm confusion, none algorithm, key confusion).

- **Zero runtime dependencies beyond `@noble/ed25519`.** Audited, pure JS, zero transitive dependencies. The bundle target is under 50KB minified.

---

## Trust Model

AgentAuth has two trust layers:

**Identity layer:** An organization signs each agent identity with its root key. The organization's root public key is the anchor of trust. If you trust the org key, you trust that the org is attesting to the agent's identity.

**Verification layer:** The `KeyResolver` you provide controls which organizations and agents are trusted. AgentAuth does not maintain a central registry. When your agent receives a token, it uses your resolver to look up the issuer's public key. If your resolver returns `null`, the token fails with `UNKNOWN_ISSUER`. Your resolver is your policy.

What AgentAuth does **not** do: decide which agents are allowed to call which services, manage key storage, or enforce any scope vocabulary. Those are consumer policy decisions. AgentAuth provides the mechanism; you provide the policy.

---

## Development

```bash
pnpm install       # Install dependencies
pnpm test          # Run all tests (Vitest)
pnpm test:watch    # Run tests in watch mode
pnpm build         # Build with tsup
pnpm lint          # Lint and format check (Biome)
pnpm lint:fix      # Auto-fix lint and format issues
pnpm typecheck     # tsc --noEmit
```

The test suite includes unit tests, property-based tests (via fast-check, 10,000 runs on crypto properties), YAML-driven scenario tests, and adversarial tests covering replay attacks, signature forgery, scope escalation, chain injection, and more.

---

## License

MIT
