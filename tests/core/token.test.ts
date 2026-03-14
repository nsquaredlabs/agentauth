import { describe, expect, it } from "vitest";
import { generateKeyPair, verify } from "../../src/core/crypto.js";
import { createToken, getSigningInput, parseToken, serializeToken } from "../../src/core/token.js";
import type { IssueTokenOptions } from "../../src/types.js";

async function makeOpts(overrides?: Partial<IssueTokenOptions>): Promise<IssueTokenOptions> {
	const { privateKey } = await generateKeyPair();
	return {
		issuer: "agent://acme/orchestrator",
		subject: "agent://acme/worker",
		scopes: ["inventory.read"],
		issuerPrivateKey: privateKey,
		...overrides,
	};
}

describe("createToken", () => {
	it("produces a token with correct header fields", async () => {
		const opts = await makeOpts();
		const token = await createToken(opts);
		expect(token.header.version).toBe("agentauth-v0.1");
		expect(token.header.algorithm).toBe("Ed25519");
		expect(token.header.type).toBe("agent-token");
	});

	it("uses default expiry of 3600 seconds", async () => {
		const opts = await makeOpts();
		const before = (Date.now() / 1000) | 0;
		const token = await createToken(opts);
		const after = (Date.now() / 1000) | 0;
		expect(token.payload.expiresAt - token.payload.issuedAt).toBe(3600);
		expect(token.payload.issuedAt).toBeGreaterThanOrEqual(before);
		expect(token.payload.issuedAt).toBeLessThanOrEqual(after);
	});

	it("respects custom expiresInSeconds", async () => {
		const opts = await makeOpts({ expiresInSeconds: 7200 });
		const token = await createToken(opts);
		expect(token.payload.expiresAt - token.payload.issuedAt).toBe(7200);
	});

	it("sets issuer, subject, and scopes from options", async () => {
		const opts = await makeOpts();
		const token = await createToken(opts);
		expect(token.payload.issuer).toBe("agent://acme/orchestrator");
		expect(token.payload.subject).toBe("agent://acme/worker");
		expect(token.payload.scopes).toEqual(["inventory.read"]);
	});

	it("initializes delegationChain as empty array", async () => {
		const opts = await makeOpts();
		const token = await createToken(opts);
		expect(token.payload.delegationChain).toEqual([]);
	});

	it("includes optional audience field when provided", async () => {
		const opts = await makeOpts({ audience: "agent://acme/receiver" });
		const token = await createToken(opts);
		expect(token.payload.audience).toBe("agent://acme/receiver");
	});

	it("omits audience when not provided", async () => {
		const opts = await makeOpts();
		const token = await createToken(opts);
		expect(token.payload.audience).toBeUndefined();
	});

	it("includes optional notBefore field", async () => {
		const nb = ((Date.now() / 1000) | 0) + 60;
		const opts = await makeOpts({ notBefore: nb });
		const token = await createToken(opts);
		expect(token.payload.notBefore).toBe(nb);
	});

	it("includes optional maxUses field", async () => {
		const opts = await makeOpts({ maxUses: 5 });
		const token = await createToken(opts);
		expect(token.payload.maxUses).toBe(5);
	});

	it("includes optional metadata field", async () => {
		const opts = await makeOpts({ metadata: { env: "prod", region: "us-east" } });
		const token = await createToken(opts);
		expect(token.payload.metadata).toEqual({ env: "prod", region: "us-east" });
	});

	it("generates a unique tokenId (UUID format) for each token", async () => {
		const opts = await makeOpts();
		const t1 = await createToken(opts);
		const t2 = await createToken(opts);
		const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
		expect(t1.payload.tokenId).toMatch(uuidRegex);
		expect(t2.payload.tokenId).toMatch(uuidRegex);
		expect(t1.payload.tokenId).not.toBe(t2.payload.tokenId);
	});
});

describe("serializeToken", () => {
	it("produces a 3-part dot-separated string", async () => {
		const opts = await makeOpts();
		const token = await createToken(opts);
		const serialized = serializeToken(token);
		const parts = serialized.split(".");
		expect(parts).toHaveLength(3);
	});

	it("produces non-empty parts", async () => {
		const opts = await makeOpts();
		const token = await createToken(opts);
		const [h, p, s] = serializeToken(token).split(".");
		expect(h.length).toBeGreaterThan(0);
		expect(p.length).toBeGreaterThan(0);
		expect(s.length).toBeGreaterThan(0);
	});
});

describe("parseToken", () => {
	it("roundtrip: parseToken(serializeToken(token)) deep-equals original", async () => {
		const opts = await makeOpts({ audience: "agent://acme/rx", metadata: { k: "v" } });
		const token = await createToken(opts);
		const parsed = parseToken(serializeToken(token));
		expect(parsed).toEqual(token);
	});

	it("throws on empty string", () => {
		expect(() => parseToken("")).toThrow();
	});

	it("throws on whitespace-only string", () => {
		expect(() => parseToken("   ")).toThrow();
	});

	it("throws on string with too few parts", () => {
		expect(() => parseToken("abc.def")).toThrow(/3/);
	});

	it("throws on string with too many parts", () => {
		expect(() => parseToken("a.b.c.d")).toThrow(/3/);
	});

	it("throws on invalid base64url in header", () => {
		expect(() => parseToken("!!!.validpayload.sig")).toThrow();
	});

	it("throws on invalid JSON in header", () => {
		// base64url of "{not json"
		const badHeader = Buffer.from("{not json")
			.toString("base64")
			.replace(/\+/g, "-")
			.replace(/\//g, "_")
			.replace(/=/g, "");
		expect(() => parseToken(`${badHeader}.eyJ0b2tlbklkIjoidGVzdCJ9.sig`)).toThrow(/JSON/i);
	});

	it("throws on invalid JSON in payload", () => {
		const goodHeader = Buffer.from(
			'{"version":"agentauth-v0.1","algorithm":"Ed25519","type":"agent-token"}',
		)
			.toString("base64")
			.replace(/\+/g, "-")
			.replace(/\//g, "_")
			.replace(/=/g, "");
		const badPayload = Buffer.from("{not json")
			.toString("base64")
			.replace(/\+/g, "-")
			.replace(/\//g, "_")
			.replace(/=/g, "");
		expect(() => parseToken(`${goodHeader}.${badPayload}.sig`)).toThrow(/JSON/i);
	});
});

describe("token signature verification", () => {
	it("signature verifies against issuer public key using getSigningInput", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		const opts = await makeOpts({ issuerPrivateKey: privateKey });
		const token = await createToken(opts);
		const signingInput = await getSigningInput(token);
		const sigBytes = Buffer.from(
			token.signature
				.replace(/-/g, "+")
				.replace(/_/g, "/")
				.padEnd(token.signature.length + ((4 - (token.signature.length % 4)) % 4), "="),
			"base64",
		);
		const valid = await verify(signingInput, new Uint8Array(sigBytes), publicKey);
		expect(valid).toBe(true);
	});

	it("signature does not verify with a different key", async () => {
		const { privateKey } = await generateKeyPair();
		const { publicKey: otherPublicKey } = await generateKeyPair();
		const opts = await makeOpts({ issuerPrivateKey: privateKey });
		const token = await createToken(opts);
		const signingInput = await getSigningInput(token);
		const sigBytes = Buffer.from(
			token.signature
				.replace(/-/g, "+")
				.replace(/_/g, "/")
				.padEnd(token.signature.length + ((4 - (token.signature.length % 4)) % 4), "="),
			"base64",
		);
		const valid = await verify(signingInput, new Uint8Array(sigBytes), otherPublicKey);
		expect(valid).toBe(false);
	});
});
