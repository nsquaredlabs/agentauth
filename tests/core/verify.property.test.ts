import * as fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import {
	base64urlDecode,
	base64urlEncode,
	base64urlEncode as encodeKey,
	generateKeyPair,
} from "../../src/core/crypto.js";
import type { KeyPair, KeyResolver } from "../../src/core/crypto.js";
import { createToken, parseToken, serializeToken } from "../../src/core/token.js";
import { verify } from "../../src/core/verify.js";
import type { AgentToken } from "../../src/types.js";

// Reusable key pairs — key generation is expensive; generate once and reuse
let issuerKp: KeyPair;
const issuerId = "agent://acme/issuer";
const subjectId = "agent://acme/worker";

function createKeyResolver(agentKeys: Map<string, Uint8Array>): KeyResolver {
	return {
		async resolveAgentKey(agentId: string) {
			const key = agentKeys.get(agentId);
			return key ? base64urlEncode(key) : null;
		},
		async resolveOrgKey(_orgId: string) {
			return null;
		},
	};
}

const SCOPE_POOL = [
	"inventory.read",
	"inventory.write",
	"orders.read",
	"orders.write",
	"invoice.create",
	"reports.read",
	"*",
];

beforeAll(async () => {
	issuerKp = await generateKeyPair();
});

describe("verify property-based tests", () => {
	it(
		"any modification to serialized token payload invalidates verification",
		async () => {
			// Generate a single valid token and resolver to reuse across runs
			const token = await createToken({
				issuer: issuerId,
				subject: subjectId,
				scopes: ["inventory.read"],
				issuerPrivateKey: issuerKp.privateKey,
			});
			const agentKeys = new Map([[issuerId, issuerKp.publicKey]]);
			const keyResolver = createKeyResolver(agentKeys);

			// Verify the base token is valid
			const baseResult = await verify(token, keyResolver);
			expect(baseResult.valid).toBe(true);

			await fc.assert(
				fc.asyncProperty(
					// Generate a byte index and replacement byte
					fc.integer({ min: 0, max: 199 }),
					fc.integer({ min: 0, max: 255 }),
					async (byteIndex, replacementByte) => {
						const serialized = serializeToken(token);
						// Split into parts to only tamper with payload (middle part)
						const parts = serialized.split(".");
						// Decode the payload bytes
						const payloadBytes = Array.from(base64urlDecode(parts[1]));

						// Only proceed if byteIndex is within payload bounds
						fc.pre(byteIndex < payloadBytes.length);

						// Only tamper if the byte actually changes
						fc.pre(payloadBytes[byteIndex] !== replacementByte);

						payloadBytes[byteIndex] = replacementByte;
						const tamperedPayloadB64 = base64urlEncode(new Uint8Array(payloadBytes));

						// Reassemble with tampered payload but original signature
						const tamperedSerialized = `${parts[0]}.${tamperedPayloadB64}.${parts[2]}`;

						let tamperedToken: AgentToken;
						try {
							tamperedToken = parseToken(tamperedSerialized);
						} catch {
							// Malformed JSON after tampering — that's fine, it's still invalid
							return true;
						}

						const result = await verify(tamperedToken, keyResolver);
						// Must not be valid — signature or structural check must catch it
						return !result.valid;
					},
				),
				{ numRuns: 10000 },
			);
		},
		{ timeout: 120000 },
	);

	it(
		"valid tokens with random scopes always verify successfully when no requiredScope is set",
		async () => {
			const agentKeys = new Map([[issuerId, issuerKp.publicKey]]);
			const keyResolver = createKeyResolver(agentKeys);

			await fc.assert(
				fc.asyncProperty(
					fc.uniqueArray(fc.constantFrom(...SCOPE_POOL), { minLength: 1, maxLength: 5 }),
					fc.integer({ min: 300, max: 3600 }),
					async (scopes, expiresInSeconds) => {
						const token = await createToken({
							issuer: issuerId,
							subject: subjectId,
							scopes,
							expiresInSeconds,
							issuerPrivateKey: issuerKp.privateKey,
						});

						const result = await verify(token, keyResolver);
						return result.valid;
					},
				),
				{ numRuns: 10000 },
			);
		},
		{ timeout: 120000 },
	);
});
