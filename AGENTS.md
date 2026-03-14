# AGENTS.md — AgentAuth Implementation Guide

This file is for coding agents (Cursor, Copilot, Claude Code, etc.) implementing or integrating with the AgentAuth protocol. Read this before touching any code.

---

## Protocol Summary

AgentAuth is an OAuth-like delegated authorization protocol for AI agent-to-agent interactions. It uses Ed25519 signatures and a JWT-like (but **NOT JWT**) token format.

Key design decisions:
- No JWT libraries. Ever. The format looks similar but the signing construction differs.
- Verification functions **never throw** — they return structured results.
- Scopes only narrow through delegation chains, never expand.
- All keys and signatures are base64url-encoded.

---

## Token Format

Three dot-separated base64url segments:

```
base64url(header_json).base64url(payload_json).base64url(signature)
```

### Header (always exactly this)

```json
{
  "version": "agentauth-v0.1",
  "algorithm": "Ed25519",
  "type": "agent-token"
}
```

### Payload Fields

```typescript
{
  tokenId: string;           // UUIDv4
  issuer: string;            // "agent://{org}/{name}" — the original issuer
  subject: string;           // agentId of the authorized agent
  audience?: string;         // if present, verifier must match this value
  scopes: string[];          // what the subject can do
  delegationChain: DelegationLink[];  // [] for non-delegated tokens
  issuedAt: number;          // unix timestamp (seconds)
  expiresAt: number;         // unix timestamp (seconds)
  notBefore?: number;        // earliest validity, unix timestamp
  maxUses?: number;
  ipRestrictions?: string[];
  metadata?: Record<string, string>;
}
```

### Signature Construction

```
1. headerEncoded  = base64url(JSON.stringify(header))
2. payloadEncoded = base64url(JSON.stringify(payload))
3. signingInput   = headerEncoded + "." + payloadEncoded   // UTF-8 bytes
4. hash           = sha512(signingInput)
5. signature      = Ed25519Sign(privateKey, hash)
6. token          = headerEncoded + "." + payloadEncoded + "." + base64url(signature)
```

For **delegated tokens**, the signature is produced by the **last delegator** in the chain, not the original issuer.

---

## Delegation Chain

Each link in a delegation chain:

```typescript
interface DelegationLink {
  delegator: string;   // agentId granting authority
  delegate: string;    // agentId receiving authority
  scopes: string[];    // scopes being delegated (must be subset of parent)
  timestamp: number;   // unix timestamp
  signature: string;   // base64url Ed25519 signature
}
```

### Link Signature Construction

```
1. Sort scopes alphabetically
2. content = JSON.stringify({ delegator, delegate, scopes: [...scopes].sort(), timestamp })
3. hash = sha512(content as UTF-8 bytes)
4. signature = base64url(Ed25519Sign(delegatorPrivateKey, hash))
```

### Chain Validation Rules

- `chain[N].delegate === chain[N+1].delegator` — chain must be connected
- Each link's scopes must be a subset of the previous link's scopes
- The token's `scopes` must be a subset of the last link's scopes
- Maximum depth: 5 links (configurable via `maxChainDepth`)

---

## Scope Format

```
*                  — matches everything
resource.*         — matches all actions on resource (e.g. "inventory.*")
resource.action    — exact match (e.g. "inventory.read")
```

Segment character set: `[a-z][a-z0-9-]*`

### Subset Checking Rules

A set of **child scopes** is a valid subset of **parent scopes** when every child scope is satisfied by at least one parent scope.

| Parent scope      | Child scope        | Valid? |
|-------------------|--------------------|--------|
| `*`               | `inventory.read`   | Yes    |
| `inventory.*`     | `inventory.read`   | Yes    |
| `inventory.read`  | `inventory.*`      | **No** |
| `inventory.read`  | `inventory.write`  | **No** |
| `inventory.*`     | `orders.read`      | **No** |

Scope expansion is a protocol violation (`SCOPE_ESCALATION` error).

---

## KeyResolver Interface

The only external dependency consumers must provide. Everything else is self-contained.

```typescript
interface KeyResolver {
  resolveAgentKey(agentId: string): Promise<string | null>;
  // Returns base64url-encoded Ed25519 public key (32 bytes), or null if unknown

  resolveOrgKey(orgId: string): Promise<string | null>;
  // Returns base64url-encoded Ed25519 public key (32 bytes), or null if unknown
}
```

The default implementation is an in-memory `Map<string, string>`. Consumers plug in their own (database, HTTP discovery, etc.). The library itself makes no network calls.

---

## Agent Identity Document

```typescript
interface AgentIdentity {
  agentId: string;               // "agent://{org}/{name}"
  name: string;
  organizationId: string;
  publicKey: string;             // base64url Ed25519 public key
  capabilities: string[];
  issuedAt: number;
  expiresAt: number;
  organizationSignature: string; // base64url, signed by org key
}
```

### Identity Signing Construction

```
1. Sort capabilities alphabetically
2. content = JSON.stringify({
     agentId, name, organizationId, publicKey,
     capabilities: [...capabilities].sort(),
     issuedAt, expiresAt
   })
3. hash = sha512(content as UTF-8 bytes)
4. organizationSignature = base64url(Ed25519Sign(orgPrivateKey, hash))
```

---

## Verification Pipeline

Execute in this exact order. Return `{ valid: false, errors: [...] }` on any failure — **do not throw**.

```
Step 1: Header structure
  - version === "agentauth-v0.1"
  - algorithm === "Ed25519"
  - type === "agent-token"
  → Error: TOKEN_MALFORMED

Step 2: Temporal bounds
  - now >= issuedAt - clockSkewSeconds        (default clockSkew: 30s)
  - now <= expiresAt + clockSkewSeconds
  - if notBefore present: now >= notBefore - clockSkewSeconds
  → Errors: TOKEN_EXPIRED, TOKEN_NOT_YET_VALID

Step 3: Token lifetime
  - (expiresAt - issuedAt) <= maxTokenLifetimeSeconds   (default: 3600s)
  → Error: TOKEN_MALFORMED

Step 4: Audience check (if requireAudience: true or audience present)
  - payload.audience must equal configured verifier audience
  → Error: AUDIENCE_MISMATCH

Step 5: Token signature
  - Resolve signer key:
      - Non-delegated: resolveAgentKey(payload.issuer)
      - Delegated: resolveAgentKey(lastLink.delegator)
  - Null result → UNKNOWN_ISSUER
  - Reconstruct signingInput, verify Ed25519 signature
  → Errors: UNKNOWN_ISSUER, INVALID_SIGNATURE

Step 6: Delegation chain
  - Chain depth <= maxChainDepth (default: 5)        → CHAIN_TOO_DEEP
  - For each link: verify link signature              → CHAIN_LINK_INVALID
  - Chain connectivity (link[N].delegate === link[N+1].delegator)  → CHAIN_BROKEN
  - Scope narrowing at each step                      → SCOPE_ESCALATION

Step 7: Required scope check
  - requiredScopes (from verifier config) must be a subset of token scopes
  → Error: INSUFFICIENT_SCOPE
```

### VerificationResult Shape

```typescript
type VerificationResult =
  | { valid: true; payload: TokenPayload; identity?: AgentIdentity }
  | { valid: false; errors: VerificationError[] };

interface VerificationError {
  code: ErrorCode;
  message: string;
  field?: string;
}
```

---

## Error Codes

```typescript
type ErrorCode =
  | "TOKEN_EXPIRED"
  | "TOKEN_NOT_YET_VALID"
  | "TOKEN_MALFORMED"
  | "TOKEN_MAX_USES_EXCEEDED"
  | "INVALID_SIGNATURE"
  | "UNKNOWN_ISSUER"
  | "INSUFFICIENT_SCOPE"
  | "SCOPE_ESCALATION"
  | "CHAIN_TOO_DEEP"
  | "CHAIN_LINK_INVALID"
  | "CHAIN_BROKEN"
  | "IDENTITY_EXPIRED"
  | "ORG_SIGNATURE_INVALID"
  | "AUDIENCE_MISMATCH";
```

---

## Defaults

```typescript
const DEFAULTS = {
  maxChainDepth: 5,
  clockSkewSeconds: 30,
  maxTokenLifetimeSeconds: 3600,
  requireAudience: false,
};
```

---

## How to Implement a Verifier

The most common integration. You need a `KeyResolver`; everything else is deterministic.

```typescript
// Pseudocode
async function verify(token: string, opts: VerifyOptions): Promise<VerificationResult> {
  // 1. Split on "." — expect exactly 3 parts
  const [headerB64, payloadB64, sigB64] = token.split(".");

  // 2. Decode and parse header and payload
  const header = JSON.parse(base64urlDecode(headerB64));
  const payload = JSON.parse(base64urlDecode(payloadB64));

  // 3. Run the 7-step pipeline (see above)
  // Step 5 example — reconstruct signing input exactly as issuer did:
  const signingInput = headerB64 + "." + payloadB64;  // already base64url-encoded
  const hash = sha512(utf8Encode(signingInput));
  const signerKey = payload.delegationChain.length > 0
    ? await opts.keyResolver.resolveAgentKey(lastLink.delegator)
    : await opts.keyResolver.resolveAgentKey(payload.issuer);
  const valid = ed25519Verify(signerKey, hash, base64urlDecode(sigB64));
}
```

---

## How to Implement an Issuer

```typescript
// Pseudocode
async function issueToken(opts: IssueOptions): Promise<string> {
  const header = {
    version: "agentauth-v0.1",
    algorithm: "Ed25519",
    type: "agent-token",
  };
  const payload = {
    tokenId: crypto.randomUUID(),
    issuer: opts.issuerAgentId,
    subject: opts.subjectAgentId,
    scopes: opts.scopes,
    delegationChain: [],
    issuedAt: Math.floor(Date.now() / 1000),
    expiresAt: Math.floor(Date.now() / 1000) + opts.lifetimeSeconds,
    ...opts.optional,
  };

  const headerB64 = base64url(JSON.stringify(header));
  const payloadB64 = base64url(JSON.stringify(payload));
  const hash = sha512(utf8Encode(headerB64 + "." + payloadB64));
  const sig = base64url(ed25519Sign(opts.privateKey, hash));

  return `${headerB64}.${payloadB64}.${sig}`;
}
```

---

## How to Delegate a Token

```typescript
// Pseudocode — appends a link to the chain and re-signs the token body
async function delegateToken(token: string, opts: DelegateOptions): Promise<string> {
  const { header, payload } = parseToken(token);

  // 1. Validate requested scopes are a subset of current token scopes
  assertScopeSubset(opts.newScopes, payload.scopes);  // throws on escalation

  // 2. Build delegation link
  const link: DelegationLink = {
    delegator: opts.delegatorAgentId,
    delegate: opts.delegateAgentId,
    scopes: opts.newScopes,
    timestamp: Math.floor(Date.now() / 1000),
    signature: "",  // computed next
  };

  // 3. Sign the link
  const linkContent = JSON.stringify({
    delegator: link.delegator,
    delegate: link.delegate,
    scopes: [...link.scopes].sort(),  // MUST sort
    timestamp: link.timestamp,
  });
  link.signature = base64url(ed25519Sign(opts.delegatorPrivateKey, sha512(utf8Encode(linkContent))));

  // 4. Build new payload with updated chain and scopes
  const newPayload = {
    ...payload,
    scopes: opts.newScopes,
    delegationChain: [...payload.delegationChain, link],
  };

  // 5. Re-sign the token — signer is the delegator (opts.delegatorPrivateKey)
  const headerB64 = base64url(JSON.stringify(header));
  const newPayloadB64 = base64url(JSON.stringify(newPayload));
  const hash = sha512(utf8Encode(headerB64 + "." + newPayloadB64));
  const sig = base64url(ed25519Sign(opts.delegatorPrivateKey, hash));

  return `${headerB64}.${newPayloadB64}.${sig}`;
}
```

---

## Common Pitfalls

| Pitfall | Correct Behavior |
|---------|-----------------|
| Using a JWT library | Don't. The signing construction is different. |
| Throwing from verify() | Return `{ valid: false, errors: [...] }` |
| Signing with issuer key on delegated tokens | Sign with the **last delegator's** key |
| Forgetting to sort scopes before signing a link | Always sort: `[...scopes].sort()` |
| String-matching scopes instead of subset-checking | `inventory.*` satisfies `inventory.read`; the reverse does not |
| Assuming chain connectivity | Validate `link[N].delegate === link[N+1].delegator` explicitly |
| Comparing base64 vs base64url | Use base64url throughout (no `+`, `/`, or `=` padding) |

---

## Dependency Constraints

- **Allowed:** `@noble/ed25519` for Ed25519 operations, `crypto.randomUUID()` for token IDs
- **Not allowed:** JWT libraries, HTTP clients, any library that pushes bundle size past 50KB minified
- Use Node.js built-in `crypto` for SHA-512: `crypto.createHash('sha512').update(input).digest()`

---

## Coding Conventions (this repo)

- Named exports only. No default exports except `index.ts`.
- No classes in core. Use plain functions and interfaces.
- No `any`. Use `unknown` and narrow with type guards.
- No `console.log`. Use the audit logger for structured output.
- All returned objects are immutable. Use `Readonly<>`. Never mutate inputs.
- Verification functions never throw. All other functions may throw on invalid input with descriptive messages.

---

## File Layout Reference

```
src/
  types.ts            — all interfaces and enums
  core/
    crypto.ts         — Ed25519 key gen, sign, verify, SHA-512
    scopes.ts         — scope parsing and subset checking
    token.ts          — token creation and serialization
    identity.ts       — agent identity and org signing
    delegation.ts     — chain construction and validation
    verify.ts         — the 7-step verification pipeline
  index.ts            — public API surface only
```

Start with `types.ts`, then `core/crypto.ts`, then `core/scopes.ts`. Everything else depends on these three.
