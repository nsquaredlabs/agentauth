import { describe, expect, it } from "vitest";
import { base64urlEncode, generateKeyPair } from "../../src/core/crypto.js";
import {
	createIdentity,
	getIdentitySigningContent,
	signIdentity,
	verifyIdentitySignature,
} from "../../src/core/identity.js";
import type { AgentIdentity } from "../../src/types.js";

function makeOpts(overrides: Partial<Parameters<typeof createIdentity>[0]> = {}) {
	return {
		agentId: "agent://acme/invoicer",
		name: "Invoicer",
		organizationId: "acme",
		publicKey: "dGVzdC1wdWJsaWMta2V5",
		capabilities: ["invoice.create", "inventory.read"],
		...overrides,
	};
}

describe("createIdentity", () => {
	it("produces a valid structure", () => {
		const identity = createIdentity(makeOpts());
		expect(identity.agentId).toBe("agent://acme/invoicer");
		expect(identity.name).toBe("Invoicer");
		expect(identity.organizationId).toBe("acme");
		expect(identity.publicKey).toBe("dGVzdC1wdWJsaWMta2V5");
		expect(identity.capabilities).toContain("invoice.create");
		expect(identity.capabilities).toContain("inventory.read");
		expect(typeof identity.issuedAt).toBe("number");
		expect(typeof identity.expiresAt).toBe("number");
		expect(identity.organizationSignature).toBe("");
	});

	it("defaults expiresInSeconds to 86400", () => {
		const before = Math.floor(Date.now() / 1000);
		const identity = createIdentity(makeOpts());
		const after = Math.floor(Date.now() / 1000);
		expect(identity.expiresAt - identity.issuedAt).toBe(86400);
		expect(identity.issuedAt).toBeGreaterThanOrEqual(before);
		expect(identity.issuedAt).toBeLessThanOrEqual(after);
	});

	it("respects custom expiresInSeconds", () => {
		const identity = createIdentity(makeOpts({ expiresInSeconds: 3600 }));
		expect(identity.expiresAt - identity.issuedAt).toBe(3600);
	});

	it("throws on agentId missing agent:// prefix", () => {
		expect(() => createIdentity(makeOpts({ agentId: "acme/invoicer" }))).toThrow(/agent:\/\//);
	});

	it("throws on agentId with wrong protocol", () => {
		expect(() => createIdentity(makeOpts({ agentId: "https://acme/invoicer" }))).toThrow();
	});
});

describe("signIdentity", () => {
	it("adds a non-empty organizationSignature", async () => {
		const { privateKey } = await generateKeyPair();
		const identity = createIdentity(makeOpts());
		const signed = await signIdentity(identity, privateKey);
		expect(signed.organizationSignature).not.toBe("");
		expect(typeof signed.organizationSignature).toBe("string");
	});

	it("preserves all other fields", async () => {
		const { privateKey } = await generateKeyPair();
		const identity = createIdentity(makeOpts());
		const signed = await signIdentity(identity, privateKey);
		expect(signed.agentId).toBe(identity.agentId);
		expect(signed.name).toBe(identity.name);
		expect(signed.organizationId).toBe(identity.organizationId);
		expect(signed.publicKey).toBe(identity.publicKey);
		expect(signed.issuedAt).toBe(identity.issuedAt);
		expect(signed.expiresAt).toBe(identity.expiresAt);
	});
});

describe("verifyIdentitySignature", () => {
	it("returns true for a correctly signed identity", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		const identity = createIdentity(makeOpts());
		const signed = await signIdentity(identity, privateKey);
		const valid = await verifyIdentitySignature(signed, publicKey);
		expect(valid).toBe(true);
	});

	it("returns false for a tampered identity (name changed)", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		const identity = createIdentity(makeOpts());
		const signed = await signIdentity(identity, privateKey);
		const tampered: AgentIdentity = { ...signed, name: "Evil Agent" };
		const valid = await verifyIdentitySignature(tampered, publicKey);
		expect(valid).toBe(false);
	});

	it("returns false when verified with a different org key", async () => {
		const { privateKey } = await generateKeyPair();
		const { publicKey: wrongPublicKey } = await generateKeyPair();
		const identity = createIdentity(makeOpts());
		const signed = await signIdentity(identity, privateKey);
		const valid = await verifyIdentitySignature(signed, wrongPublicKey);
		expect(valid).toBe(false);
	});

	it("returns false for an unsigned identity (empty signature)", async () => {
		const { publicKey } = await generateKeyPair();
		const identity = createIdentity(makeOpts());
		expect(identity.organizationSignature).toBe("");
		const valid = await verifyIdentitySignature(identity, publicKey);
		expect(valid).toBe(false);
	});
});

describe("getIdentitySigningContent", () => {
	it("is deterministic — same input produces same output", () => {
		const identity = createIdentity(makeOpts());
		const c1 = getIdentitySigningContent(identity);
		const c2 = getIdentitySigningContent(identity);
		expect(c1).toBe(c2);
	});

	it("sorts capabilities alphabetically", () => {
		const identity = createIdentity(makeOpts({ capabilities: ["z.scope", "a.scope", "m.scope"] }));
		const content = JSON.parse(getIdentitySigningContent(identity));
		expect(content.capabilities).toEqual(["a.scope", "m.scope", "z.scope"]);
	});

	it("does not include organizationSignature in signing content", () => {
		const identity = createIdentity(makeOpts());
		const content = getIdentitySigningContent(identity);
		expect(content).not.toContain("organizationSignature");
	});

	it("produces different content when fields differ", () => {
		const i1 = createIdentity(makeOpts({ name: "Agent A" }));
		const i2 = createIdentity(makeOpts({ name: "Agent B" }));
		expect(getIdentitySigningContent(i1)).not.toBe(getIdentitySigningContent(i2));
	});
});
