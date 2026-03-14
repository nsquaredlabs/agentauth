import { describe, expect, it } from "vitest";
import { base64urlDecode, generateKeyPair } from "../../src/core/crypto.js";
import {
	createDelegationLink,
	delegateToken,
	getDelegationSigningContent,
	validateChain,
} from "../../src/core/delegation.js";
import { createToken } from "../../src/core/token.js";
import { AgentAuthErrorCode } from "../../src/types.js";
import type { DelegationLink } from "../../src/types.js";

// Helper to create a test token
async function makeToken(opts: {
	issuer: string;
	subject: string;
	scopes: string[];
	privateKey: Uint8Array;
}) {
	return createToken({
		issuer: opts.issuer,
		subject: opts.subject,
		scopes: opts.scopes,
		issuerPrivateKey: opts.privateKey,
	});
}

describe("createDelegationLink", () => {
	it("produces a valid structure with signature", async () => {
		const { privateKey } = await generateKeyPair();
		const link = await createDelegationLink({
			delegator: "agent://acme/orchestrator",
			delegate: "agent://acme/worker",
			scopes: ["inventory.read"],
			delegatorPrivateKey: privateKey,
		});

		expect(link.delegator).toBe("agent://acme/orchestrator");
		expect(link.delegate).toBe("agent://acme/worker");
		expect(link.scopes).toEqual(["inventory.read"]);
		expect(typeof link.timestamp).toBe("number");
		expect(link.timestamp).toBeGreaterThan(0);
		expect(typeof link.signature).toBe("string");
		expect(link.signature.length).toBeGreaterThan(0);

		// Signature should be valid base64url (decodable to 64 bytes)
		const sigBytes = base64urlDecode(link.signature);
		expect(sigBytes.length).toBe(64);
	});

	it("signature changes with different keys", async () => {
		const kp1 = await generateKeyPair();
		const kp2 = await generateKeyPair();

		const link1 = await createDelegationLink({
			delegator: "agent://acme/a",
			delegate: "agent://acme/b",
			scopes: ["inventory.read"],
			delegatorPrivateKey: kp1.privateKey,
		});

		const link2 = await createDelegationLink({
			delegator: "agent://acme/a",
			delegate: "agent://acme/b",
			scopes: ["inventory.read"],
			delegatorPrivateKey: kp2.privateKey,
		});

		expect(link1.signature).not.toBe(link2.signature);
	});
});

describe("delegateToken", () => {
	it("creates new token with narrowed scopes", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();

		const token = await makeToken({
			issuer: "agent://acme/issuer",
			subject: "agent://acme/orchestrator",
			scopes: ["inventory.read", "inventory.write"],
			privateKey: issuerKp.privateKey,
		});

		const delegated = await delegateToken(
			token,
			"agent://acme/worker",
			["inventory.read"],
			delegatorKp.privateKey,
		);

		expect(delegated.payload.subject).toBe("agent://acme/worker");
		expect(delegated.payload.scopes).toEqual(["inventory.read"]);
		expect(delegated.payload.issuer).toBe("agent://acme/issuer");
	});

	it("preserves and extends the delegation chain", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();

		const token = await makeToken({
			issuer: "agent://acme/issuer",
			subject: "agent://acme/orchestrator",
			scopes: ["inventory.read", "inventory.write"],
			privateKey: issuerKp.privateKey,
		});

		expect(token.payload.delegationChain).toHaveLength(0);

		const delegated = await delegateToken(
			token,
			"agent://acme/worker",
			["inventory.read"],
			delegatorKp.privateKey,
		);

		expect(delegated.payload.delegationChain).toHaveLength(1);
		expect(delegated.payload.delegationChain[0].delegator).toBe("agent://acme/orchestrator");
		expect(delegated.payload.delegationChain[0].delegate).toBe("agent://acme/worker");
		expect(delegated.payload.delegationChain[0].scopes).toEqual(["inventory.read"]);

		// Delegate again
		const kp3 = await generateKeyPair();
		const reDelegated = await delegateToken(
			delegated,
			"agent://acme/sub-worker",
			["inventory.read"],
			kp3.privateKey,
		);

		expect(reDelegated.payload.delegationChain).toHaveLength(2);
		expect(reDelegated.payload.delegationChain[1].delegator).toBe("agent://acme/worker");
		expect(reDelegated.payload.delegationChain[1].delegate).toBe("agent://acme/sub-worker");
	});

	it("throws on scope escalation", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();

		const token = await makeToken({
			issuer: "agent://acme/issuer",
			subject: "agent://acme/orchestrator",
			scopes: ["inventory.read"],
			privateKey: issuerKp.privateKey,
		});

		await expect(
			delegateToken(token, "agent://acme/worker", ["inventory.write"], delegatorKp.privateKey),
		).rejects.toThrow(/scope escalation/i);
	});

	it("works with equal scopes (not just narrower)", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();

		const token = await makeToken({
			issuer: "agent://acme/issuer",
			subject: "agent://acme/orchestrator",
			scopes: ["inventory.read", "inventory.write"],
			privateKey: issuerKp.privateKey,
		});

		const delegated = await delegateToken(
			token,
			"agent://acme/worker",
			["inventory.read", "inventory.write"],
			delegatorKp.privateKey,
		);

		expect(delegated.payload.scopes).toEqual(["inventory.read", "inventory.write"]);
	});

	it("generates a new tokenId", async () => {
		const issuerKp = await generateKeyPair();
		const delegatorKp = await generateKeyPair();

		const token = await makeToken({
			issuer: "agent://acme/issuer",
			subject: "agent://acme/orchestrator",
			scopes: ["inventory.read"],
			privateKey: issuerKp.privateKey,
		});

		const delegated = await delegateToken(
			token,
			"agent://acme/worker",
			["inventory.read"],
			delegatorKp.privateKey,
		);

		expect(delegated.payload.tokenId).not.toBe(token.payload.tokenId);
	});
});

describe("validateChain", () => {
	async function makeKeyMap(ids: string[]) {
		const keys: Map<string, { publicKey: Uint8Array; privateKey: Uint8Array }> = new Map();
		for (const id of ids) {
			keys.set(id, await generateKeyPair());
		}
		return keys;
	}

	function makeResolver(keys: Map<string, { publicKey: Uint8Array; privateKey: Uint8Array }>) {
		return async (agentId: string): Promise<Uint8Array | null> => {
			return keys.get(agentId)?.publicKey ?? null;
		};
	}

	it("returns empty errors for empty chain", async () => {
		const result = await validateChain([], async () => null, 5);
		expect(result.valid).toBe(true);
		expect(result.errors).toHaveLength(0);
	});

	it("succeeds for valid single-link chain", async () => {
		const agentA = "agent://acme/a";
		const agentB = "agent://acme/b";
		const keys = await makeKeyMap([agentA]);
		const resolver = makeResolver(keys);

		const link = await createDelegationLink({
			delegator: agentA,
			delegate: agentB,
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agentA)?.privateKey ??
				(() => {
					throw new Error("Missing key for agentA");
				})(),
		});

		const result = await validateChain([link], resolver, 5);
		expect(result.valid).toBe(true);
		expect(result.errors).toHaveLength(0);
	});

	it("succeeds for valid 3-link chain", async () => {
		const agents = ["agent://acme/a", "agent://acme/b", "agent://acme/c", "agent://acme/d"];
		const keys = await makeKeyMap(agents);
		const resolver = makeResolver(keys);

		const link1 = await createDelegationLink({
			delegator: agents[0],
			delegate: agents[1],
			scopes: ["inventory.read", "inventory.write"],
			delegatorPrivateKey:
				keys.get(agents[0])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[0]}`);
				})(),
		});

		const link2 = await createDelegationLink({
			delegator: agents[1],
			delegate: agents[2],
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agents[1])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[1]}`);
				})(),
		});

		const link3 = await createDelegationLink({
			delegator: agents[2],
			delegate: agents[3],
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agents[2])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[2]}`);
				})(),
		});

		const result = await validateChain([link1, link2, link3], resolver, 5);
		expect(result.valid).toBe(true);
		expect(result.errors).toHaveLength(0);
	});

	it("fails for chain exceeding max depth", async () => {
		const agentA = "agent://acme/a";
		const agentB = "agent://acme/b";
		const keys = await makeKeyMap([agentA]);
		const resolver = makeResolver(keys);

		const link = await createDelegationLink({
			delegator: agentA,
			delegate: agentB,
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agentA)?.privateKey ??
				(() => {
					throw new Error("Missing key for agentA");
				})(),
		});

		const result = await validateChain([link, link, link], resolver, 2);
		expect(result.valid).toBe(false);
		expect(result.errors.some((e) => e.code === AgentAuthErrorCode.CHAIN_TOO_DEEP)).toBe(true);
	});

	it("fails for broken link (wrong delegator key)", async () => {
		const agentA = "agent://acme/a";
		const agentB = "agent://acme/b";
		const wrongKp = await generateKeyPair();
		const keys = await makeKeyMap([agentA]);
		const resolver = makeResolver(keys);

		// Sign with wrong key
		const link = await createDelegationLink({
			delegator: agentA,
			delegate: agentB,
			scopes: ["inventory.read"],
			delegatorPrivateKey: wrongKp.privateKey, // Wrong key!
		});

		const result = await validateChain([link], resolver, 5);
		expect(result.valid).toBe(false);
		expect(result.errors.some((e) => e.code === AgentAuthErrorCode.CHAIN_LINK_INVALID)).toBe(true);
	});

	it("fails when public key cannot be resolved", async () => {
		const agentA = "agent://acme/a";
		const agentB = "agent://acme/b";
		const kp = await generateKeyPair();

		const link = await createDelegationLink({
			delegator: agentA,
			delegate: agentB,
			scopes: ["inventory.read"],
			delegatorPrivateKey: kp.privateKey,
		});

		// Resolver that returns null for everyone
		const result = await validateChain([link], async () => null, 5);
		expect(result.valid).toBe(false);
		expect(result.errors.some((e) => e.code === AgentAuthErrorCode.CHAIN_BROKEN)).toBe(true);
	});

	it("fails for scope escalation in chain", async () => {
		const agents = ["agent://acme/a", "agent://acme/b", "agent://acme/c"];
		const keys = await makeKeyMap(agents);
		const resolver = makeResolver(keys);

		const link1 = await createDelegationLink({
			delegator: agents[0],
			delegate: agents[1],
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agents[0])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[0]}`);
				})(),
		});

		// link2 escalates scopes beyond link1
		const link2 = await createDelegationLink({
			delegator: agents[1],
			delegate: agents[2],
			scopes: ["inventory.write"], // Not a subset of ["inventory.read"]
			delegatorPrivateKey:
				keys.get(agents[1])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[1]}`);
				})(),
		});

		const result = await validateChain([link1, link2], resolver, 5);
		expect(result.valid).toBe(false);
		expect(result.errors.some((e) => e.code === AgentAuthErrorCode.SCOPE_ESCALATION)).toBe(true);
	});

	it("fails when consecutive links don't connect (delegate !== next delegator)", async () => {
		const agents = ["agent://acme/a", "agent://acme/b", "agent://acme/c", "agent://acme/d"];
		const keys = await makeKeyMap(agents);
		const resolver = makeResolver(keys);

		const link1 = await createDelegationLink({
			delegator: agents[0],
			delegate: agents[1],
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agents[0])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[0]}`);
				})(),
		});

		// link2's delegator is agents[2], but link1's delegate is agents[1] — broken connection
		const link2 = await createDelegationLink({
			delegator: agents[2], // Should be agents[1]
			delegate: agents[3],
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agents[2])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[2]}`);
				})(),
		});

		const result = await validateChain([link1, link2], resolver, 5);
		expect(result.valid).toBe(false);
		expect(result.errors.some((e) => e.code === AgentAuthErrorCode.CHAIN_BROKEN)).toBe(true);
	});

	it("collects all errors without short-circuiting", async () => {
		const agents = ["agent://acme/a", "agent://acme/b", "agent://acme/c"];
		const keys = await makeKeyMap(agents);
		const wrongKp = await generateKeyPair();

		// Resolver only knows about agents[0] and agents[1]
		const resolver = async (id: string): Promise<Uint8Array | null> => {
			if (id === agents[0])
				return (
					keys.get(agents[0])?.publicKey ??
					(() => {
						throw new Error(`Missing key for ${agents[0]}`);
					})()
				);
			if (id === agents[1])
				return (
					keys.get(agents[1])?.publicKey ??
					(() => {
						throw new Error(`Missing key for ${agents[1]}`);
					})()
				);
			return null;
		};

		// link1: valid
		const link1 = await createDelegationLink({
			delegator: agents[0],
			delegate: agents[1],
			scopes: ["inventory.read"],
			delegatorPrivateKey:
				keys.get(agents[0])?.privateKey ??
				(() => {
					throw new Error(`Missing key for ${agents[0]}`);
				})(),
		});

		// link2: wrong key + scope escalation
		const link2 = await createDelegationLink({
			delegator: agents[1],
			delegate: agents[2],
			scopes: ["inventory.write"], // escalation
			delegatorPrivateKey: wrongKp.privateKey, // wrong key
		});

		const result = await validateChain([link1, link2], resolver, 5);
		expect(result.valid).toBe(false);
		expect(result.errors.length).toBeGreaterThanOrEqual(2);
	});
});

describe("getDelegationSigningContent", () => {
	it("is deterministic", () => {
		const link = {
			delegator: "agent://acme/a",
			delegate: "agent://acme/b",
			scopes: ["inventory.write", "inventory.read"],
			timestamp: 1700000000,
		};

		const content1 = getDelegationSigningContent(link);
		const content2 = getDelegationSigningContent(link);
		expect(content1).toBe(content2);
	});

	it("sorts scopes for canonical form", () => {
		const link1 = {
			delegator: "agent://acme/a",
			delegate: "agent://acme/b",
			scopes: ["inventory.write", "inventory.read"],
			timestamp: 1700000000,
		};
		const link2 = {
			delegator: "agent://acme/a",
			delegate: "agent://acme/b",
			scopes: ["inventory.read", "inventory.write"],
			timestamp: 1700000000,
		};

		expect(getDelegationSigningContent(link1)).toBe(getDelegationSigningContent(link2));
	});

	it("produces different content for different fields", () => {
		const base = {
			delegator: "agent://acme/a",
			delegate: "agent://acme/b",
			scopes: ["inventory.read"],
			timestamp: 1700000000,
		};

		const differentDelegate = { ...base, delegate: "agent://acme/c" };
		expect(getDelegationSigningContent(base)).not.toBe(
			getDelegationSigningContent(differentDelegate),
		);
	});
});
