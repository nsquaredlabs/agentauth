import { describe, expect, it } from "vitest";
import {
	base64urlDecode,
	base64urlEncode,
	encodeText,
	generateKeyPair,
	sign,
	verify,
} from "../../src/core/crypto.js";

describe("generateKeyPair", () => {
	it("generates a valid key pair with 32-byte keys", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		expect(privateKey).toBeInstanceOf(Uint8Array);
		expect(publicKey).toBeInstanceOf(Uint8Array);
		expect(privateKey.length).toBe(32);
		expect(publicKey.length).toBe(32);
	});

	it("generates unique key pairs each time", async () => {
		const kp1 = await generateKeyPair();
		const kp2 = await generateKeyPair();
		expect(kp1.privateKey).not.toEqual(kp2.privateKey);
		expect(kp1.publicKey).not.toEqual(kp2.publicKey);
	});
});

describe("sign and verify", () => {
	it("sign and verify roundtrip succeeds", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		const message = encodeText("hello agentauth");
		const signature = await sign(message, privateKey);
		const valid = await verify(message, signature, publicKey);
		expect(valid).toBe(true);
	});

	it("verify fails with wrong public key", async () => {
		const { privateKey } = await generateKeyPair();
		const { publicKey: wrongPublicKey } = await generateKeyPair();
		const message = encodeText("hello");
		const signature = await sign(message, privateKey);
		const valid = await verify(message, signature, wrongPublicKey);
		expect(valid).toBe(false);
	});

	it("verify fails with tampered message", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		const message = encodeText("hello");
		const signature = await sign(message, privateKey);
		const tampered = encodeText("hello!");
		const valid = await verify(tampered, signature, publicKey);
		expect(valid).toBe(false);
	});

	it("verify fails with tampered signature", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		const message = encodeText("hello");
		const signature = await sign(message, privateKey);
		const tampered = new Uint8Array(signature);
		tampered[0] ^= 0xff;
		const valid = await verify(message, tampered, publicKey);
		expect(valid).toBe(false);
	});

	it("verify never throws on malformed input", async () => {
		const { publicKey } = await generateKeyPair();
		const result = await verify(new Uint8Array(0), new Uint8Array(0), publicKey);
		expect(result).toBe(false);
	});
});

describe("base64url", () => {
	it("roundtrip preserves bytes", () => {
		const data = new Uint8Array([0, 1, 2, 3, 255, 254, 253]);
		const encoded = base64urlEncode(data);
		const decoded = base64urlDecode(encoded);
		expect(decoded).toEqual(data);
	});

	it("encoded string has no padding or standard base64 characters", () => {
		const data = new Uint8Array([0xfb, 0xff, 0xfe]);
		const encoded = base64urlEncode(data);
		expect(encoded).not.toMatch(/[+/=]/);
	});

	it("handles empty input", () => {
		const data = new Uint8Array(0);
		const encoded = base64urlEncode(data);
		expect(encoded).toBe("");
		const decoded = base64urlDecode(encoded);
		expect(decoded.length).toBe(0);
	});
});

describe("encodeText", () => {
	it("encodes ASCII strings", () => {
		const bytes = encodeText("hello");
		expect(bytes).toEqual(new Uint8Array([104, 101, 108, 108, 111]));
	});

	it("encodes unicode strings", () => {
		const bytes = encodeText("こんにちは");
		expect(bytes.length).toBeGreaterThan(5);
		const decoded = new TextDecoder().decode(bytes);
		expect(decoded).toBe("こんにちは");
	});

	it("encodes emoji", () => {
		const bytes = encodeText("🤖");
		const decoded = new TextDecoder().decode(bytes);
		expect(decoded).toBe("🤖");
	});
});
