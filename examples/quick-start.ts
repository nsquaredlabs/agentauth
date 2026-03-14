/**
 * AgentAuth Quick-Start Example
 *
 * Demonstrates real-world agent-to-agent delegation:
 *   - An org signs two agent identities
 *   - Agent A issues a token and delegates a narrowed scope to Agent B
 *   - Agent B verifies the token and checks scopes
 *
 * Run with:
 *   npx tsx examples/quick-start.ts
 */

import { AgentAuth, type KeyResolver } from "../src/index.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Encode raw bytes as base64url (same encoding AgentAuth uses internally) */
function toBase64url(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("base64url");
}

// ---------------------------------------------------------------------------
// Step 1 — Generate key pairs for the org and both agents
// ---------------------------------------------------------------------------

console.log("=== AgentAuth Quick-Start ===\n");

console.log("1. Generating key pairs...");
const orgKeys = await AgentAuth.generateKeyPair();
const agentAKeys = await AgentAuth.generateKeyPair();
const agentBKeys = await AgentAuth.generateKeyPair();

const orgId = "acme-corp";
const agentAId = "agent://acme-corp/orchestrator";
const agentBId = "agent://acme-corp/inventory-reader";

console.log(`   Org ID:      ${orgId}`);
console.log(`   Agent A ID:  ${agentAId}`);
console.log(`   Agent B ID:  ${agentBId}`);
console.log();

// ---------------------------------------------------------------------------
// Step 2 — Create identities for both agents, signed by the org
// ---------------------------------------------------------------------------

console.log("2. Creating and signing agent identities...");

const unsignedIdentityA = AgentAuth.createIdentity({
	agentId: agentAId,
	name: "Orchestrator",
	organizationId: orgId,
	publicKey: toBase64url(agentAKeys.publicKey),
	capabilities: ["inventory.read", "inventory.write", "orders.create"],
	expiresInSeconds: 86400, // 24 hours
});

const identityA = await AgentAuth.signIdentity(unsignedIdentityA, orgKeys.privateKey);
console.log(`   Agent A identity signed. Capabilities: [${identityA.capabilities.join(", ")}]`);

const unsignedIdentityB = AgentAuth.createIdentity({
	agentId: agentBId,
	name: "Inventory Reader",
	organizationId: orgId,
	publicKey: toBase64url(agentBKeys.publicKey),
	capabilities: ["inventory.read"],
	expiresInSeconds: 86400,
});

const identityB = await AgentAuth.signIdentity(unsignedIdentityB, orgKeys.privateKey);
console.log(`   Agent B identity signed. Capabilities: [${identityB.capabilities.join(", ")}]`);
console.log();

// Verify identity signatures are valid
const identityAValid = await AgentAuth.verifyIdentitySignature(identityA, orgKeys.publicKey);
const identityBValid = await AgentAuth.verifyIdentitySignature(identityB, orgKeys.publicKey);
console.log(`   Identity A signature valid: ${identityAValid}`);
console.log(`   Identity B signature valid: ${identityBValid}`);
console.log();

// ---------------------------------------------------------------------------
// Step 3 — Agent A issues a token with full inventory scopes
// ---------------------------------------------------------------------------

console.log('3. Agent A issues a token with scopes ["inventory.read", "inventory.write"]...');

const tokenA = await AgentAuth.issueToken({
	issuer: agentAId,
	subject: agentAId,
	scopes: ["inventory.read", "inventory.write"],
	expiresInSeconds: 3600, // 1 hour
	issuerPrivateKey: agentAKeys.privateKey,
	metadata: { purpose: "inventory-management" },
});

const serializedA = AgentAuth.serializeToken(tokenA);
console.log(`   Token A issued. Token ID: ${tokenA.payload.tokenId}`);
console.log(`   Scopes: [${tokenA.payload.scopes.join(", ")}]`);
console.log();
console.log("   Serialized token (truncated):");
console.log(`   ${serializedA.slice(0, 80)}...`);
console.log();

// ---------------------------------------------------------------------------
// Step 4 — Agent A delegates to Agent B with narrowed scope ["inventory.read"]
// ---------------------------------------------------------------------------

console.log('4. Agent A delegates to Agent B with narrowed scope ["inventory.read"]...');

const delegatedToken = await AgentAuth.delegateToken(
	tokenA,
	agentBId,
	["inventory.read"], // narrowed — inventory.write is intentionally excluded
	agentAKeys.privateKey,
);

const serializedDelegated = AgentAuth.serializeToken(delegatedToken);
console.log(`   Delegated token issued. Token ID: ${delegatedToken.payload.tokenId}`);
console.log(`   Subject: ${delegatedToken.payload.subject}`);
console.log(`   Scopes: [${delegatedToken.payload.scopes.join(", ")}]`);
console.log(`   Delegation chain depth: ${delegatedToken.payload.delegationChain.length}`);
console.log();
console.log("   Serialized delegated token (truncated):");
console.log(`   ${serializedDelegated.slice(0, 80)}...`);
console.log();

// ---------------------------------------------------------------------------
// Step 5 — Build a KeyResolver so Agent B can verify the token
// ---------------------------------------------------------------------------

// In production this would resolve keys from a registry, database, or discovery endpoint.
// For this example we use a simple in-memory map keyed by agentId.
const agentKeyMap = new Map<string, string>([
	[agentAId, toBase64url(agentAKeys.publicKey)],
	[agentBId, toBase64url(agentBKeys.publicKey)],
]);

const orgKeyMap = new Map<string, string>([[orgId, toBase64url(orgKeys.publicKey)]]);

const keyResolver: KeyResolver = {
	async resolveAgentKey(agentId: string): Promise<string | null> {
		return agentKeyMap.get(agentId) ?? null;
	},
	async resolveOrgKey(orgId: string): Promise<string | null> {
		return orgKeyMap.get(orgId) ?? null;
	},
};

// ---------------------------------------------------------------------------
// Step 6 — Agent B verifies the delegated token for "inventory.read"
// ---------------------------------------------------------------------------

console.log('5. Agent B verifies the delegated token (required scope: "inventory.read")...');

const parsedToken = AgentAuth.parseToken(serializedDelegated);
const verificationResult = await AgentAuth.verify(parsedToken, keyResolver, {
	requiredScope: "inventory.read",
});

console.log(`   Valid: ${verificationResult.valid}`);
console.log(`   Agent ID: ${verificationResult.agentId}`);
console.log(`   Scopes: [${verificationResult.scopes.join(", ")}]`);
console.log(`   Delegation depth: ${verificationResult.delegationDepth}`);
if (verificationResult.warnings.length > 0) {
	console.log(`   Warnings: ${verificationResult.warnings.join(", ")}`);
}
console.log();

// ---------------------------------------------------------------------------
// Step 7 — Show serialized token string in full
// ---------------------------------------------------------------------------

console.log("6. Full serialized delegated token:");
console.log(`   ${serializedDelegated}`);
console.log();

// ---------------------------------------------------------------------------
// Step 8 — Verify a scope that should FAIL: inventory.write
// ---------------------------------------------------------------------------

console.log('7. Verifying a scope that should FAIL: "inventory.write"...');

const failResult = await AgentAuth.verify(parsedToken, keyResolver, {
	requiredScope: "inventory.write",
});

console.log(`   Valid: ${failResult.valid}`);
if (!failResult.valid) {
	for (const err of failResult.errors) {
		console.log(`   Error [${err.code}]: ${err.message}`);
	}
}
console.log();

// Quick synchronous scope check (no signature verification — for hot paths)
const hasScopeRead = AgentAuth.verifyScope(parsedToken, "inventory.read");
const hasScopeWrite = AgentAuth.verifyScope(parsedToken, "inventory.write");
console.log(`   Quick scope check — inventory.read:  ${hasScopeRead}`);
console.log(`   Quick scope check — inventory.write: ${hasScopeWrite}`);
console.log();

console.log("=== Done ===");
