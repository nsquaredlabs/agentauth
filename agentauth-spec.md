# AgentAuth: OAuth for AI Agents

## Technical Specification v0.1

### For autonomous development via Claude Code

---

## 1. Project Overview

### What We're Building

AgentAuth is an open-source library that provides delegated, scoped, verifiable authorization for agent-to-agent interactions. It answers the question: **"Should this agent be allowed to do this thing on behalf of this entity?"**

Think of it as OAuth, but for a world where both parties in a transaction are AI agents operating across organizational boundaries with no human in the loop at the moment of interaction.

### Core Philosophy

- **Library, not a platform.** This is an `npm install` / `pip install`, not a hosted service. No cloud dependency, no vendor lock-in.
- **Small and focused.** The core should be ~2,000 lines. If it's growing past 5,000, we're doing too much.
- **Crypto-verifiable.** Any agent can verify a credential without calling home to the issuer. Offline verification is a first-class requirement.
- **Framework-agnostic.** Works with LangChain, CrewAI, AutoGen, raw MCP, or plain HTTP. No framework coupling.
- **Open-source (MIT license).** No CLA, no enterprise edition, no premium tier.

### What This Is NOT

- Not a communication protocol (MCP, A2A handle that)
- Not an identity provider (we don't manage agent registration)
- Not a human-to-agent auth system (Anon, Composio handle that)
- Not an agent framework or orchestrator

---

## 2. Core Concepts

### 2.1 Agent Identity

Every agent in the system has an **Agent Identity Document (AID)** that establishes who it is.

```typescript
interface AgentIdentity {
  // Unique identifier for the agent (URI format)
  agentId: string; // e.g., "agent://acme-corp/procurement-bot-v2"

  // Human-readable name
  name: string;

  // Organization that owns/operates this agent
  organizationId: string;

  // The agent's public key (Ed25519)
  publicKey: string; // Base64-encoded

  // Metadata about the agent's capabilities
  capabilities: string[]; // e.g., ["invoice.create", "inventory.read"]

  // When this identity was issued and expires
  issuedAt: number; // Unix timestamp
  expiresAt: number; // Unix timestamp

  // Signature from the organization's root key
  organizationSignature: string;
}
```

**Key decisions:**
- Agent IDs use URI format: `agent://{org}/{agent-name}`
- Ed25519 for all signatures (fast, small keys, no configuration choices)
- Organization signs the agent identity, establishing the chain of trust: Org → Agent

### 2.2 Scopes

Scopes define what an agent is allowed to do. They follow a hierarchical `resource.action` pattern.

```
invoice.create        -- Create invoices
invoice.read          -- Read invoices
invoice.*             -- All invoice operations
inventory.read        -- Read inventory
payment.initiate      -- Initiate a payment
payment.approve       -- Approve a payment (higher privilege)
compliance.verify     -- Request compliance verification
*                     -- All operations (superuser, use sparingly)
```

**Scope rules:**
- Scopes can only be narrowed in delegation, never widened
- Wildcard (`*`) scopes are valid but should be discouraged in documentation
- Custom scopes are allowed — the library doesn't enforce a fixed vocabulary
- Scope format: `{resource}.{action}` — always lowercase, dot-separated

### 2.3 Credential Token (AgentToken)

The core portable credential. This is what an agent presents when making a request to another agent.

```typescript
interface AgentToken {
  // Token header
  header: {
    version: "agentauth-v0.1";
    algorithm: "Ed25519";
    type: "agent-token";
  };

  // Token payload
  payload: {
    // Unique token ID (for revocation and audit)
    tokenId: string; // UUIDv4

    // Who issued this token
    issuer: string; // agentId of the issuing agent or org

    // Who this token is for (the agent presenting it)
    subject: string; // agentId of the authorized agent

    // Who this token is intended for (optional - restricts which agent can accept it)
    audience?: string; // agentId of the receiving agent

    // What the subject is allowed to do
    scopes: string[];

    // The delegation chain (see 2.4)
    delegationChain: DelegationLink[];

    // Temporal bounds
    issuedAt: number; // Unix timestamp
    expiresAt: number; // Unix timestamp
    notBefore?: number; // Unix timestamp (optional)

    // Constraints
    maxUses?: number; // Max number of times this token can be used
    ipRestrictions?: string[]; // Optional network restrictions
    metadata?: Record<string, string>; // Arbitrary key-value pairs
  };

  // Signature over the payload by the issuer
  signature: string;
}
```

**Token format:** Serialized as a compact string for transport: `base64url(header).base64url(payload).base64url(signature)` (similar to JWT structure, intentionally familiar).

### 2.4 Delegation Chains

The key differentiator from OAuth. When Agent A authorizes Agent B, which then authorizes Agent C, the full chain is preserved and verifiable.

```typescript
interface DelegationLink {
  // Who delegated
  delegator: string; // agentId

  // Who received the delegation
  delegate: string; // agentId

  // Scopes at this point in the chain (must be equal to or subset of previous link)
  scopes: string[];

  // When this delegation was made
  timestamp: number;

  // Signature by the delegator
  signature: string;
}
```

**Example chain:**
```
Acme Corp (org root key)
  → agent://acme/procurement-bot (scopes: inventory.*, payment.initiate)
    → agent://acme/sub-agent-3 (scopes: inventory.read)
      → agent://vendor-x/quote-bot (scopes: inventory.read)
```

**Chain rules:**
- Maximum chain depth: 5 (configurable, default 5)
- Each link MUST have equal or narrower scopes than the previous link
- Every signature in the chain must be independently verifiable
- If any link is invalid, the entire chain is invalid
- The chain is included in the token so the verifier can check the full provenance

### 2.5 Verification Result

What the verifier returns after checking a token.

```typescript
interface VerificationResult {
  valid: boolean;
  agentId: string | null;
  organizationId: string | null;
  scopes: string[];
  delegationDepth: number;
  expiresAt: number;
  errors: VerificationError[];
  warnings: string[];
}

interface VerificationError {
  code: string; // e.g., "TOKEN_EXPIRED", "INVALID_SIGNATURE", "SCOPE_ESCALATION"
  message: string;
  link?: number; // Which delegation link failed (if applicable)
}
```

---

## 3. Architecture

### 3.1 Module Structure

```
agentauth/
├── core/
│   ├── identity.ts        -- Agent identity creation and management
│   ├── token.ts           -- Token creation, serialization, parsing
│   ├── scopes.ts          -- Scope parsing, comparison, subsetting
│   ├── delegation.ts      -- Delegation chain construction and validation
│   ├── verify.ts          -- Token verification (the critical path)
│   └── crypto.ts          -- Ed25519 sign/verify, key generation
├── middleware/
│   ├── mcp.ts             -- MCP server/client middleware
│   ├── http.ts            -- Express/Fastify middleware
│   └── langchain.ts       -- LangChain tool wrapper
├── audit/
│   ├── logger.ts          -- Audit log generation
│   └── receipt.ts         -- Immutable transaction receipts
├── testing/
│   ├── harness.ts         -- Trust playground test harness
│   ├── scenarios/         -- Canonical test scenarios (YAML)
│   ├── adversarial/       -- Attack scenario tests
│   └── chaos.ts           -- Chaos testing utilities
├── index.ts               -- Public API surface
└── types.ts               -- All TypeScript interfaces
```

### 3.2 Public API Surface

The library exposes a small, intentional API:

```typescript
// === Identity ===
AgentAuth.generateKeyPair(): { publicKey, privateKey }
AgentAuth.createIdentity(opts): AgentIdentity
AgentAuth.signIdentity(identity, orgPrivateKey): AgentIdentity

// === Tokens ===
AgentAuth.issueToken(opts): AgentToken
AgentAuth.delegateToken(existingToken, newSubject, newScopes, delegatorPrivateKey): AgentToken
AgentAuth.serializeToken(token): string
AgentAuth.parseToken(tokenString): AgentToken

// === Verification ===
AgentAuth.verify(token, opts?): VerificationResult
AgentAuth.verifyScope(token, requiredScope): boolean
AgentAuth.verifyChain(token): VerificationResult

// === Audit ===
AgentAuth.createReceipt(token, action, result): AuditReceipt
AgentAuth.verifyReceipt(receipt): boolean

// === Middleware ===
AgentAuth.mcpMiddleware(opts): MCPMiddleware
AgentAuth.httpMiddleware(opts): ExpressMiddleware
AgentAuth.langchainAuth(opts): LangChainToolAuth
```

---

## 4. Protocol Flows

### 4.1 Basic Agent-to-Agent Request

```
Agent A (requester)                    Agent B (service provider)
      |                                        |
      |  1. Create AgentToken                  |
      |     - subject: Agent A                 |
      |     - scopes: ["inventory.read"]       |
      |     - sign with Agent A's private key  |
      |                                        |
      |  2. Send request + serialized token    |
      |--------------------------------------->|
      |                                        |
      |     3. Parse token                     |
      |     4. Verify signature                |
      |     5. Check expiry                    |
      |     6. Check scopes match request      |
      |     7. Validate delegation chain       |
      |     8. Check org identity              |
      |                                        |
      |  9. Return response + audit receipt    |
      |<---------------------------------------|
      |                                        |
```

### 4.2 Delegated Multi-Agent Chain

```
Org Admin                Agent A              Agent B              Agent C (external)
    |                        |                    |                       |
    | 1. Issue root token    |                    |                       |
    |   scopes: payment.*    |                    |                       |
    |----------------------->|                    |                       |
    |                        |                    |                       |
    |   2. Delegate token    |                    |                       |
    |     scopes: payment.read                    |                       |
    |                        |------------------->|                       |
    |                        |                    |                       |
    |                        |  3. Delegate token |                       |
    |                        |    scopes: payment.read                    |
    |                        |    (cross-org!)    |                       |
    |                        |                    |---------------------->|
    |                        |                    |                       |
    |                        |                    |   4. Agent C verifies:|
    |                        |                    |      - C's token sig  |
    |                        |                    |      - B's delegation |
    |                        |                    |      - A's delegation |
    |                        |                    |      - Org root sig   |
    |                        |                    |      - Scope narrowing|
    |                        |                    |      - All unexpired  |
```

### 4.3 Token Refresh / Rotation

```
Agent A                                   Agent B
    |                                        |
    |  Request with token (nearing expiry)   |
    |--------------------------------------->|
    |                                        |
    |  Response + header:                    |
    |  X-AgentAuth-Token-Expiry-Warning: 60s |
    |<---------------------------------------|
    |                                        |
    |  [Agent A requests new token from       |
    |   its issuer/org before expiry]         |
    |                                        |
    |  New request with fresh token          |
    |--------------------------------------->|
```

---

## 5. Cryptographic Decisions

### Algorithm: Ed25519 (non-negotiable for v0.1)

- **Why Ed25519:** Fast signing/verification, small keys (32 bytes), small signatures (64 bytes), no configuration footguns (unlike RSA key sizes or ECDSA curve choices), widely supported
- **Library:** Use `@noble/ed25519` (JavaScript) — audited, zero dependencies, pure JS
- **No algorithm negotiation in v0.1.** This avoids downgrade attacks and simplifies implementation. If we need to add algorithms later, version the protocol.

### Key Management

- Key generation uses the platform's secure random (`crypto.getRandomValues` / `crypto.randomBytes`)
- Private keys are never serialized into tokens
- The library DOES NOT handle key storage — that's the consumer's responsibility
- Document recommended key storage patterns (env vars, secret managers, HSMs) but don't implement them

### Token Serialization

- Format: `{base64url(header)}.{base64url(payload)}.{base64url(signature)}`
- Intentionally JWT-like to reduce learning curve
- NOT a JWT — we don't use JWT libraries to avoid their known vulnerability classes
- Signature covers: `sha512(base64url(header) + "." + base64url(payload))`

---

## 6. Audit Receipts

Every verified transaction can produce an immutable receipt.

```typescript
interface AuditReceipt {
  receiptId: string; // UUIDv4
  tokenId: string; // Which token was used
  action: string; // What was requested (e.g., "inventory.read")
  result: "allowed" | "denied";
  verifierAgentId: string; // Who verified
  requesterAgentId: string; // Who requested
  delegationDepth: number;
  timestamp: number;
  errors?: VerificationError[];
  // Signature by the verifier over the receipt contents
  verifierSignature: string;
}
```

**Receipt properties:**
- Receipts are signed by the verifier, making them tamper-evident
- Both parties (requester and verifier) can independently store receipts
- Receipts reference the tokenId but DO NOT contain the full token (avoids replay)
- Receipts are designed to be aggregated into audit logs for compliance

---

## 7. Error Handling

### Error Codes

```typescript
enum AgentAuthError {
  // Token errors
  TOKEN_EXPIRED = "TOKEN_EXPIRED",
  TOKEN_NOT_YET_VALID = "TOKEN_NOT_YET_VALID",
  TOKEN_MALFORMED = "TOKEN_MALFORMED",
  TOKEN_MAX_USES_EXCEEDED = "TOKEN_MAX_USES_EXCEEDED",

  // Signature errors
  INVALID_SIGNATURE = "INVALID_SIGNATURE",
  UNKNOWN_ISSUER = "UNKNOWN_ISSUER",

  // Scope errors
  INSUFFICIENT_SCOPE = "INSUFFICIENT_SCOPE",
  SCOPE_ESCALATION = "SCOPE_ESCALATION", // Delegation tried to widen scopes

  // Chain errors
  CHAIN_TOO_DEEP = "CHAIN_TOO_DEEP",
  CHAIN_LINK_INVALID = "CHAIN_LINK_INVALID",
  CHAIN_BROKEN = "CHAIN_BROKEN", // A link in the chain can't be verified

  // Identity errors
  IDENTITY_EXPIRED = "IDENTITY_EXPIRED",
  ORG_SIGNATURE_INVALID = "ORG_SIGNATURE_INVALID",

  // Audience errors
  AUDIENCE_MISMATCH = "AUDIENCE_MISMATCH",
}
```

**Error philosophy:** Verification never throws. It always returns a `VerificationResult` with `valid: false` and descriptive errors. This prevents auth failures from crashing agent workflows — the calling agent can decide how to handle denial gracefully.

---

## 8. Configuration

```typescript
interface AgentAuthConfig {
  // Maximum delegation chain depth (default: 5)
  maxChainDepth: number;

  // Clock skew tolerance in seconds (default: 30)
  clockSkewSeconds: number;

  // Whether to require audience field in tokens (default: false)
  requireAudience: boolean;

  // Token max lifetime in seconds (default: 3600 = 1 hour)
  maxTokenLifetimeSeconds: number;

  // Whether to generate audit receipts automatically (default: true)
  autoAuditReceipts: boolean;

  // Custom scope validator (optional - for enforcing org-specific scope rules)
  scopeValidator?: (scopes: string[]) => boolean;

  // Public key resolver (for looking up agent/org public keys)
  // Default: in-memory map. Can be replaced with DNS, HTTP, or custom resolver.
  keyResolver: KeyResolver;
}

interface KeyResolver {
  resolveAgentKey(agentId: string): Promise<string | null>;
  resolveOrgKey(orgId: string): Promise<string | null>;
}
```

---

## 9. Test Plan

### 9.1 Property-Based Tests (Layer 1)

Use a property-based testing library (e.g., fast-check) to verify invariants:

- **Signature integrity:** Any modification to a signed token invalidates the signature (fuzz the payload)
- **Scope narrowing:** Delegated scopes are always a subset of or equal to parent scopes (generate random scope trees)
- **Chain ordering:** Verification fails if any link is reordered, removed, or duplicated
- **Temporal bounds:** Tokens are only valid within their `issuedAt` → `expiresAt` window (fuzz timestamps)
- **Serialization roundtrip:** `parse(serialize(token))` always equals the original token

### 9.2 Scenario Tests (Layer 2)

Create YAML-defined scenarios in `testing/scenarios/`:

```yaml
# scenario: basic-cross-org-delegation.yaml
name: "Basic cross-org delegation"
description: "Agent A from Org1 delegates read access to Agent B from Org2"

setup:
  organizations:
    - id: "org1"
      name: "Acme Corp"
    - id: "org2"
      name: "Vendor Inc"
  agents:
    - id: "agent://org1/procurement-bot"
      org: "org1"
      capabilities: ["inventory.read", "inventory.write", "payment.initiate"]
    - id: "agent://org2/quote-bot"
      org: "org2"
      capabilities: ["inventory.read"]

steps:
  - action: "issue_token"
    issuer: "org1"
    subject: "agent://org1/procurement-bot"
    scopes: ["inventory.read", "inventory.write"]
    expect: "success"

  - action: "delegate_token"
    delegator: "agent://org1/procurement-bot"
    delegate: "agent://org2/quote-bot"
    scopes: ["inventory.read"]
    expect: "success"

  - action: "verify_token"
    presenter: "agent://org2/quote-bot"
    required_scope: "inventory.read"
    expect:
      valid: true
      delegationDepth: 2

  - action: "verify_token"
    presenter: "agent://org2/quote-bot"
    required_scope: "inventory.write"
    expect:
      valid: false
      error: "INSUFFICIENT_SCOPE"
```

**Canonical scenarios to implement:**

1. `basic-same-org.yaml` — Agent to agent within same org
2. `basic-cross-org.yaml` — Agent to agent across orgs
3. `delegation-3-deep.yaml` — Three-level delegation chain
4. `delegation-max-depth.yaml` — Chain at max depth (should succeed)
5. `delegation-exceed-depth.yaml` — Chain exceeding max depth (should fail)
6. `scope-narrowing.yaml` — Progressive scope reduction through chain
7. `scope-escalation-attempt.yaml` — Attempt to widen scopes in delegation (should fail)
8. `expired-token.yaml` — Token past expiry
9. `not-yet-valid.yaml` — Token used before `notBefore`
10. `audience-restricted.yaml` — Token with audience field, presented to wrong agent
11. `cross-org-no-trust.yaml` — Agent presents token from unknown org (no key in resolver)
12. `multi-scope-partial-match.yaml` — Token has some but not all required scopes
13. `chain-with-expired-link.yaml` — One delegation link in chain is expired
14. `revoked-identity.yaml` — Agent identity expired but token hasn't
15. `concurrent-delegation.yaml` — Same token delegated to two different agents

### 9.3 Adversarial Tests (Layer 3)

```
testing/adversarial/
├── replay-attack.test.ts         -- Capture and replay a valid token
├── signature-forgery.test.ts     -- Modify payload, keep old signature
├── scope-escalation.test.ts      -- Try to widen scopes in delegation
├── chain-injection.test.ts       -- Insert a fake link in delegation chain
├── chain-reorder.test.ts         -- Reorder delegation chain links
├── clock-skew-exploit.test.ts    -- Exploit clock differences
├── token-substitution.test.ts    -- Swap token between requests
├── audience-bypass.test.ts       -- Present audience-restricted token to wrong agent
├── key-confusion.test.ts         -- Use one agent's key to sign another's token
├── truncation-attack.test.ts     -- Truncate the token string
├── unicode-smuggling.test.ts     -- Unicode characters in agent IDs / scopes
└── max-depth-bypass.test.ts      -- Try to circumvent chain depth limits
```

### 9.4 Integration Tests (Layer 4)

Build minimal working examples for each framework:

```
examples/
├── mcp/
│   ├── server.ts          -- MCP server that requires AgentAuth
│   └── client.ts          -- MCP client that presents AgentAuth tokens
├── http/
│   ├── server.ts          -- Express server with AgentAuth middleware
│   └── client.ts          -- HTTP client with AgentAuth headers
├── langchain/
│   └── tool-with-auth.ts  -- LangChain tool wrapped with AgentAuth
└── multi-agent/
    ├── org-a-agent.ts     -- Agent from Org A
    ├── org-b-agent.ts     -- Agent from Org B
    └── scenario.ts        -- Full cross-org interaction
```

### 9.5 Chaos Tests (Layer 5)

Built into the library as a test utility:

```typescript
import { ChaosMode } from 'agentauth/testing';

const chaos = new ChaosMode({
  // Randomly add latency to key resolution (0-5000ms)
  keyResolutionLatency: { min: 0, max: 5000 },

  // Randomly fail key resolution (20% of the time)
  keyResolutionFailRate: 0.2,

  // Random clock skew (-60s to +60s)
  clockSkew: { min: -60, max: 60 },

  // Randomly corrupt token bytes (for resilience testing)
  tokenCorruptionRate: 0.05,
});

// Use chaos-wrapped verify in tests
const result = await chaos.verify(token);
```

---

## 10. Implementation Priorities

### Phase 1: Core (ship this first)

1. `crypto.ts` — Key generation, sign, verify (Ed25519 via @noble/ed25519)
2. `types.ts` — All TypeScript interfaces
3. `scopes.ts` — Scope parsing and subset checking
4. `token.ts` — Token creation, serialization, parsing
5. `identity.ts` — Agent identity creation and org signing
6. `delegation.ts` — Delegation chain construction
7. `verify.ts` — Full token verification
8. `index.ts` — Public API surface
9. Property-based tests for all core modules
10. First 5 scenario tests

**Ship as v0.1.0 on npm when Phase 1 is complete.**

### Phase 2: Audit + Testing

1. `audit/receipt.ts` — Audit receipt generation and verification
2. `audit/logger.ts` — Structured audit log output
3. All 15 scenario tests
4. All adversarial tests
5. Chaos testing utilities

**Ship as v0.2.0.**

### Phase 3: Middleware + Integrations

1. `middleware/http.ts` — Express/Fastify middleware
2. `middleware/mcp.ts` — MCP middleware
3. `middleware/langchain.ts` — LangChain integration
4. All integration examples
5. README and documentation site

**Ship as v0.3.0.**

---

## 11. Technical Constraints

- **Runtime:** Node.js 18+ and modern browsers (via Web Crypto API)
- **Dependencies:** Minimize aggressively. Target ≤3 production dependencies.
  - `@noble/ed25519` for cryptography
  - `uuid` for token/receipt IDs (or use `crypto.randomUUID()`)
  - That might be it.
- **Bundle size:** Target <50KB minified
- **TypeScript:** Strict mode, full type coverage, ship type declarations
- **No network calls in core.** The library itself never makes HTTP requests. Key resolution is pluggable — the default is an in-memory map, consumers provide their own resolver for DNS/HTTP/database lookups.
- **Zero global state.** Everything is instantiated. Multiple AgentAuth instances can coexist (useful for testing and multi-tenant scenarios).

---

## 12. Naming and Package

- **Package name:** `agentauth`
- **GitHub repo:** `agentauth/agentauth` (or `{your-org}/agentauth`)
- **License:** MIT
- **Token header prefix:** `AgentAuth` (e.g., HTTP header: `Authorization: AgentAuth {token}`)
- **Conventional file extension for exported tokens:** `.aat` (Agent Auth Token)

---

## 13. Open Questions (Decide During Implementation)

1. **Key discovery:** Should v0.1 include a simple HTTP-based key resolver (like `GET agent://org/.well-known/agentauth-keys`)? Or is in-memory enough for now?

2. **Revocation:** v0.1 has expiry-based invalidation only. Should we add a revocation list mechanism in v0.2, or let consumers handle it?

3. **Token binding:** Should tokens be bound to a specific transport session (like TLS channel binding)? Adds security but adds complexity.

4. **Multi-signature:** Should a token be signable by multiple parties (e.g., both the agent and a compliance sidecar must sign)? Powerful but complex.

5. **Scope ontology:** Should we publish a recommended scope vocabulary for common business operations, or leave it entirely to consumers?

---

## 14. Success Criteria

**v0.1 is successful if:**
- A developer can `npm install agentauth` and issue + verify a token between two agents in <15 minutes
- All property-based tests pass with 10,000 random inputs
- The first 5 scenario tests pass
- The API surface fits on a single README page
- Zero runtime dependencies beyond `@noble/ed25519`

**The project is successful if:**
- At least one major agent framework (LangChain, CrewAI, AutoGen) integrates it
- The scenario test suite becomes a reference for agent auth testing
- Other implementations (Python, Rust, Go) emerge using the same spec
- It becomes the default answer to "how do I secure agent-to-agent communication?"
