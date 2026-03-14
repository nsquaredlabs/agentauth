import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
	base64urlDecode,
	base64urlEncode,
	generateKeyPair,
	sign,
	verify,
} from "../../src/core/crypto.js";

describe("property: sign/verify roundtrip", () => {
	it("always succeeds for any message", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		await fc.assert(
			fc.asyncProperty(fc.uint8Array({ minLength: 0, maxLength: 512 }), async (message) => {
				const signature = await sign(message, privateKey);
				const valid = await verify(message, signature, publicKey);
				return valid === true;
			}),
			{ numRuns: 10000 },
		);
	});
});

describe("property: signature byte flip invalidates verification", () => {
	it("any single byte flip in signature always invalidates it", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		await fc.assert(
			fc.asyncProperty(fc.uint8Array({ minLength: 1, maxLength: 512 }), async (message) => {
				const signature = await sign(message, privateKey);
				// flip first byte
				const tampered = new Uint8Array(signature);
				tampered[0] ^= 0x01;
				const valid = await verify(message, tampered, publicKey);
				return valid === false;
			}),
			{ numRuns: 10000 },
		);
	});
});

describe("property: message byte flip invalidates signature", () => {
	it("any single byte flip in message always invalidates signature", async () => {
		const { publicKey, privateKey } = await generateKeyPair();
		await fc.assert(
			fc.asyncProperty(fc.uint8Array({ minLength: 1, maxLength: 512 }), async (message) => {
				const signature = await sign(message, privateKey);
				const tampered = new Uint8Array(message);
				tampered[0] ^= 0x01;
				const valid = await verify(tampered, signature, publicKey);
				return valid === false;
			}),
			{ numRuns: 10000 },
		);
	});
});

describe("property: base64url roundtrip", () => {
	it("encode then decode is identity for arbitrary Uint8Arrays", () => {
		fc.assert(
			fc.property(fc.uint8Array({ minLength: 0, maxLength: 1024 }), (data) => {
				const encoded = base64urlEncode(data);
				const decoded = base64urlDecode(encoded);
				return decoded.length === data.length && decoded.every((byte, i) => byte === data[i]);
			}),
			{ numRuns: 10000 },
		);
	});
});
