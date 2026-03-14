import { describe, expect, it } from "vitest";
import { base64urlEncode, generateKeyPair } from "../../src/core/crypto.js";
import { delegateToken } from "../../src/core/delegation.js";
import { createToken } from "../../src/core/token.js";
import { verify, verifyChain, verifyScope } from "../../src/core/verify.js";
import { AgentAuthErrorCode } from "../../src/types.js";
import type { AgentToken, KeyResolver } from "../../src/types.js";

// Helper: create a simple in-memory KeyResolver
function createKeyResolver(
	agentKeys: Map<string, Uint8Array>,
	orgKeys?: Map<string, Uint8Array>,
): KeyResolver {
	return {
		async resolveAgentKey(agentId: string) {
			const key = agentKeys.get(agentId);
			return key ? base64urlEncode(key) : null;
		},
		async resolveOrgKey(orgId: string) {
			const key = orgKeys?.get(orgId);
			return key ? base64urlEncode(key) : null;
		},
	};
}

// Helper: create a valid token and return it along with the key resolver
async function makeValidToken(opts?: {
	scopes?: string[];
	audience?: string;
	expiresInSeconds?: number;
	notBefore?: number;
}) {
	const issuerKp = await generateKeyPair();
	const issuerId = "agent://acme/issuer";
	const subjectId = "agent://acme/worker";

	const token = await createToken({
		issuer: issuerId,
		subject: subjectId,
		scopes: opts?.scopes ?? ["inventory.read"],
		audience: opts?.audience,
		expiresInSeconds: opts?.expiresInSeconds ?? 3600,
		notBefore: opts?.notBefore,
		issuerPrivateKey: issuerKp.privateKey,
	});

	const agentKeys = new Map<string, Uint8Array>([[issuerId, issuerKp.publicKey]]);
	const keyResolver = createKeyResolver(agentKeys);

	return { token, issuerKp, issuerId, subjectId, keyResolver, agentKeys };
}

describe("verify — happy path", () => {
	it("valid token passes verification", async () => {
		const { token, keyResolver } = await makeValidToken();
		const result = await verify(token, keyResolver);

		expect(result.valid).toBe(true);
		expect(result.errors).toHaveLength(0);
		expect(result.agentId).toBe("agent://acme/worker");
		expect(result.scopes).toEqual(["inventory.read"]);
		expect(result.delegationDepth).toBe(0);
	});

	it("returns correct delegationDepth for simple token", async () => {
		const { token, keyResolver } = await makeValidToken();
		const result = await verify(token, keyResolver);
		expect(result.delegationDepth).toBe(0);
	});

	it("returns correct expiresAt", async () => {
		const { token, keyResolver } = await makeValidToken({ expiresInSeconds: 1800 });
		const result = await verify(token, keyResolver);
		expect(result.expiresAt).toBe(token.payload.expiresAt);
	});
});

describe("verify — temporal checks", () => {
	it("expired token fails with TOKEN_EXPIRED", async () => {
		const issuerKp = await generateKeyPair();
		const issuerId = "agent://acme/issuer";

		// Create token that expired in the past (beyond clock skew)
		const now = Math.floor(Date.now() / 1000);
		const token = await createToken({
			issuer: issuerId,
			subject: "agent://acme/worker",
			scopes: ["inventory.read"],
			expiresInSeconds: 1, // will expire in 1 second, we then offset issuedAt manually
			issuerPrivateKey: issuerKp.privateKey,
		});

		// Manually create an expired token by patching times
		const expiredToken: AgentToken = {
			...token,
			payload: {
				...token.payload,
				issuedAt: now - 7200,
				expiresAt: now - 3600, // expired an hour ago
			},
		};

		// Need fresh signature for the tampered token — we can't easily do that,
		// so instead we'll just test that the time check fires (signature will also fail).
		// To test cleanly, we use a resolver that returns the key, so only time error fires.
		// But since payload changed, signature will be invalid too.
		// Let's create a truly expired token: set expiresInSeconds = -7200 using a raw approach.
		// The cleanest way: create the token fields directly.
		const agentKeys = new Map<string, Uint8Array>([[issuerId, issuerKp.publicKey]]);
		const keyResolver = createKeyResolver(agentKeys);

		const result = await verify(expiredToken, keyResolver);
		expect(result.valid).toBe(false);
		const hasExpiredError = result.errors.some((e) => e.code === AgentAuthErrorCode.TOKEN_EXPIRED);
		expect(hasExpiredError).toBe(true);
	});

	it("token not yet valid fails with TOKEN_NOT_YET_VALID", async () => {
		const { token, keyResolver } = await makeValidToken({
			notBefore: Math.floor(Date.now() / 1000) + 9999, // far in the future
		});

		const result = await verify(token, keyResolver);
		expect(result.valid).toBe(false);
		const hasNotYetValid = result.errors.some(
			(e) => e.code === AgentAuthErrorCode.TOKEN_NOT_YET_VALID,
		);
		expect(hasNotYetValid).toBe(true);
	});
});

describe("verify — signature checks", () => {
	it("token with tampered signature fails with INVALID_SIGNATURE", async () => {
		const { token, keyResolver } = await makeValidToken();

		const tamperedToken: AgentToken = {
			...token,
			signature:
				"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		};

		const result = await verify(tamperedToken, keyResolver);
		expect(result.valid).toBe(false);
		const hasSigError = result.errors.some((e) => e.code === AgentAuthErrorCode.INVALID_SIGNATURE);
		expect(hasSigError).toBe(true);
	});

	it("token with unknown issuer fails with UNKNOWN_ISSUER", async () => {
		const { token } = await makeValidToken();
		// Key resolver that doesn't know the issuer
		const emptyKeyResolver = createKeyResolver(new Map());

		const result = await verify(token, emptyKeyResolver);
		expect(result.valid).toBe(false);
		const hasUnknownIssuer = result.errors.some(
			(e) => e.code === AgentAuthErrorCode.UNKNOWN_ISSUER,
		);
		expect(hasUnknownIssuer).toBe(true);
	});

	it("token signed with wrong key fails with INVALID_SIGNATURE", async () => {
		const { token } = await makeValidToken();
		// Register a different key for the issuer
		const wrongKp = await generateKeyPair();
		const wrongKeyResolver = createKeyResolver(
			new Map([["agent://acme/issuer", wrongKp.publicKey]]),
		);

		const result = await verify(token, wrongKeyResolver);
		expect(result.valid).toBe(false);
		const hasSigError = result.errors.some((e) => e.code === AgentAuthErrorCode.INVALID_SIGNATURE);
		expect(hasSigError).toBe(true);
	});
});

describe("verify — audience checks", () => {
	it("audience mismatch fails with AUDIENCE_MISMATCH", async () => {
		const { token, keyResolver } = await makeValidToken({ audience: "agent://acme/receiver" });

		const result = await verify(token, keyResolver, { audience: "agent://acme/other" });
		expect(result.valid).toBe(false);
		const hasAudienceError = result.errors.some(
			(e) => e.code === AgentAuthErrorCode.AUDIENCE_MISMATCH,
		);
		expect(hasAudienceError).toBe(true);
	});

	it("audience check passes when audience matches", async () => {
		const { token, keyResolver } = await makeValidToken({ audience: "agent://acme/receiver" });

		const result = await verify(token, keyResolver, { audience: "agent://acme/receiver" });
		expect(result.valid).toBe(true);
		expect(result.errors).toHaveLength(0);
	});

	it("requireAudience: true fails when no audience in token", async () => {
		const { token, keyResolver } = await makeValidToken(); // no audience

		const result = await verify(token, keyResolver, {
			config: { requireAudience: true },
		});
		expect(result.valid).toBe(false);
		const hasAudienceError = result.errors.some(
			(e) => e.code === AgentAuthErrorCode.AUDIENCE_MISMATCH,
		);
		expect(hasAudienceError).toBe(true);
	});

	it("requireAudience: true passes when audience present", async () => {
		const { token, keyResolver } = await makeValidToken({ audience: "agent://acme/receiver" });

		const result = await verify(token, keyResolver, {
			config: { requireAudience: true },
		});
		expect(result.valid).toBe(true);
	});
});

describe("verify — scope checks", () => {
	it("token with matching requiredScope passes", async () => {
		const { token, keyResolver } = await makeValidToken({ scopes: ["inventory.read"] });

		const result = await verify(token, keyResolver, { requiredScope: "inventory.read" });
		expect(result.valid).toBe(true);
	});

	it("token without matching requiredScope fails with INSUFFICIENT_SCOPE", async () => {
		const { token, keyResolver } = await makeValidToken({ scopes: ["inventory.read"] });

		const result = await verify(token, keyResolver, { requiredScope: "orders.write" });
		expect(result.valid).toBe(false);
		const hasScopeError = result.errors.some(
			(e) => e.code === AgentAuthErrorCode.INSUFFICIENT_SCOPE,
		);
		expect(hasScopeError).toBe(true);
	});

	it("wildcard scope covers specific requiredScope", async () => {
		const { token, keyResolver } = await makeValidToken({ scopes: ["inventory.*"] });

		const result = await verify(token, keyResolver, { requiredScope: "inventory.read" });
		expect(result.valid).toBe(true);
	});

	it("global wildcard covers any requiredScope", async () => {
		const { token, keyResolver } = await makeValidToken({ scopes: ["*"] });

		const result = await verify(token, keyResolver, { requiredScope: "orders.write" });
		expect(result.valid).toBe(true);
	});
});

describe("verify — delegation chain", () => {
	it("2-level delegated token verifies correctly", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();
		const workerId = "agent://acme/worker";
		const issuerId = "agent://acme/issuer";
		const delegatorId = "agent://acme/orchestrator";

		const originalToken = await createToken({
			issuer: issuerId,
			subject: delegatorId,
			scopes: ["inventory.read", "inventory.write"],
			issuerPrivateKey: issuerKp.privateKey,
		});

		const delegatedToken = await delegateToken(
			originalToken,
			workerId,
			["inventory.read"],
			delegatorKp.privateKey,
		);

		const agentKeys = new Map<string, Uint8Array>([
			[issuerId, issuerKp.publicKey],
			[delegatorId, delegatorKp.publicKey],
		]);
		const keyResolver = createKeyResolver(agentKeys);

		const result = await verify(delegatedToken, keyResolver);
		expect(result.valid).toBe(true);
		expect(result.delegationDepth).toBe(1);
		expect(result.agentId).toBe(workerId);
		expect(result.scopes).toEqual(["inventory.read"]);
	});

	it("3-level delegation chain verifies correctly", async () => {
		const issuerKp = await generateKeyPair();
		const level1Kp = await generateKeyPair();
		const level2Kp = await generateKeyPair();
		const issuerId = "agent://acme/issuer";
		const level1Id = "agent://acme/level1";
		const level2Id = "agent://acme/level2";
		const level3Id = "agent://acme/level3";

		const token1 = await createToken({
			issuer: issuerId,
			subject: level1Id,
			scopes: ["inventory.read", "orders.read"],
			issuerPrivateKey: issuerKp.privateKey,
		});

		const token2 = await delegateToken(token1, level2Id, ["inventory.read"], level1Kp.privateKey);
		const token3 = await delegateToken(token2, level3Id, ["inventory.read"], level2Kp.privateKey);

		const agentKeys = new Map<string, Uint8Array>([
			[issuerId, issuerKp.publicKey],
			[level1Id, level1Kp.publicKey],
			[level2Id, level2Kp.publicKey],
		]);
		const keyResolver = createKeyResolver(agentKeys);

		const result = await verify(token3, keyResolver);
		expect(result.valid).toBe(true);
		expect(result.delegationDepth).toBe(2);
		expect(result.agentId).toBe(level3Id);
	});

	it("chain exceeding maxChainDepth fails with CHAIN_TOO_DEEP", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();
		const issuerId = "agent://acme/issuer";
		const delegatorId = "agent://acme/orchestrator";
		const workerId = "agent://acme/worker";

		const token = await createToken({
			issuer: issuerId,
			subject: delegatorId,
			scopes: ["inventory.read"],
			issuerPrivateKey: issuerKp.privateKey,
		});

		const delegated = await delegateToken(
			token,
			workerId,
			["inventory.read"],
			delegatorKp.privateKey,
		);

		const agentKeys = new Map<string, Uint8Array>([
			[issuerId, issuerKp.publicKey],
			[delegatorId, delegatorKp.publicKey],
		]);
		const keyResolver = createKeyResolver(agentKeys);

		// Set maxChainDepth to 0 to force CHAIN_TOO_DEEP
		const result = await verify(delegated, keyResolver, { config: { maxChainDepth: 0 } });
		expect(result.valid).toBe(false);
		const hasChainError = result.errors.some((e) => e.code === AgentAuthErrorCode.CHAIN_TOO_DEEP);
		expect(hasChainError).toBe(true);
	});
});

describe("verify — warnings", () => {
	it("token expiring within 5 minutes produces a warning", async () => {
		const { token, keyResolver } = await makeValidToken({ expiresInSeconds: 60 });

		const result = await verify(token, keyResolver);
		expect(result.valid).toBe(true);
		expect(result.warnings.length).toBeGreaterThan(0);
		expect(result.warnings[0]).toMatch(/expires soon/i);
	});

	it("token expiring far in the future produces no warning", async () => {
		const { token, keyResolver } = await makeValidToken({ expiresInSeconds: 3600 });

		const result = await verify(token, keyResolver);
		expect(result.warnings).toHaveLength(0);
	});
});

describe("verifyScope", () => {
	it("returns true for exact scope match", async () => {
		const { token } = await makeValidToken({ scopes: ["inventory.read"] });
		expect(verifyScope(token, "inventory.read")).toBe(true);
	});

	it("returns false for non-matching scope", async () => {
		const { token } = await makeValidToken({ scopes: ["inventory.read"] });
		expect(verifyScope(token, "orders.write")).toBe(false);
	});

	it("handles wildcard resource scope", async () => {
		const { token } = await makeValidToken({ scopes: ["inventory.*"] });
		expect(verifyScope(token, "inventory.write")).toBe(true);
		expect(verifyScope(token, "orders.write")).toBe(false);
	});

	it("handles global wildcard scope", async () => {
		const { token } = await makeValidToken({ scopes: ["*"] });
		expect(verifyScope(token, "anything.here")).toBe(true);
	});

	it("returns false when scopes array is empty", async () => {
		const issuerKp = await generateKeyPair();
		const token = await createToken({
			issuer: "agent://acme/issuer",
			subject: "agent://acme/worker",
			scopes: [],
			issuerPrivateKey: issuerKp.privateKey,
		});
		expect(verifyScope(token, "inventory.read")).toBe(false);
	});
});

describe("verifyChain", () => {
	it("validates chain independently for a valid delegated token", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();
		const issuerId = "agent://acme/issuer";
		const delegatorId = "agent://acme/orchestrator";
		const workerId = "agent://acme/worker";

		const originalToken = await createToken({
			issuer: issuerId,
			subject: delegatorId,
			scopes: ["inventory.read"],
			issuerPrivateKey: issuerKp.privateKey,
		});

		const delegated = await delegateToken(
			originalToken,
			workerId,
			["inventory.read"],
			delegatorKp.privateKey,
		);

		const agentKeys = new Map<string, Uint8Array>([
			[issuerId, issuerKp.publicKey],
			[delegatorId, delegatorKp.publicKey],
		]);
		const keyResolver = createKeyResolver(agentKeys);

		const result = await verifyChain(delegated, keyResolver);
		expect(result.valid).toBe(true);
		expect(result.errors).toHaveLength(0);
		expect(result.delegationDepth).toBe(1);
	});

	it("returns valid true for token with empty chain", async () => {
		const { token, keyResolver } = await makeValidToken();
		const result = await verifyChain(token, keyResolver);
		expect(result.valid).toBe(true);
		expect(result.delegationDepth).toBe(0);
	});

	it("fails when delegator key is unknown", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();
		const issuerId = "agent://acme/issuer";
		const delegatorId = "agent://acme/orchestrator";

		const token = await createToken({
			issuer: issuerId,
			subject: delegatorId,
			scopes: ["inventory.read"],
			issuerPrivateKey: issuerKp.privateKey,
		});

		const delegated = await delegateToken(
			token,
			"agent://acme/worker",
			["inventory.read"],
			delegatorKp.privateKey,
		);

		// Only include issuer key, not delegator
		const keyResolver = createKeyResolver(new Map([[issuerId, issuerKp.publicKey]]));

		const result = await verifyChain(delegated, keyResolver);
		expect(result.valid).toBe(false);
	});

	it("respects custom maxChainDepth", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();
		const issuerId = "agent://acme/issuer";
		const delegatorId = "agent://acme/orchestrator";

		const token = await createToken({
			issuer: issuerId,
			subject: delegatorId,
			scopes: ["inventory.read"],
			issuerPrivateKey: issuerKp.privateKey,
		});

		const delegated = await delegateToken(
			token,
			"agent://acme/worker",
			["inventory.read"],
			delegatorKp.privateKey,
		);

		const agentKeys = new Map<string, Uint8Array>([
			[issuerId, issuerKp.publicKey],
			[delegatorId, delegatorKp.publicKey],
		]);
		const keyResolver = createKeyResolver(agentKeys);

		// maxChainDepth = 0 means even 1-level chain is too deep
		const result = await verifyChain(delegated, keyResolver, 0);
		expect(result.valid).toBe(false);
		expect(result.errors.some((e) => e.code === AgentAuthErrorCode.CHAIN_TOO_DEEP)).toBe(true);
	});
});
