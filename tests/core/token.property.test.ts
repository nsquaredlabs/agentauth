import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { generateKeyPair } from "../../src/core/crypto.js";
import { createToken, parseToken, serializeToken } from "../../src/core/token.js";
import type { IssueTokenOptions } from "../../src/types.js";

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const SCOPE_SET = [
	"inventory.read",
	"inventory.write",
	"invoice.create",
	"invoice.read",
	"orders.read",
	"orders.write",
	"reports.read",
	"*",
];

/**
 * Generates a random IssueTokenOptions with a fresh key pair.
 * Returns a fast-check arbitrary.
 */
function arbitraryTokenOpts(): fc.Arbitrary<() => Promise<IssueTokenOptions>> {
	return fc
		.record({
			issuer: fc.stringMatching(/^agent:\/\/[a-z]{3,8}\/[a-z]{3,8}$/),
			subject: fc.stringMatching(/^agent:\/\/[a-z]{3,8}\/[a-z]{3,8}$/),
			scopes: fc.uniqueArray(fc.constantFrom(...SCOPE_SET), { minLength: 1, maxLength: 4 }),
			expiresInSeconds: fc.option(fc.integer({ min: 60, max: 86400 }), { nil: undefined }),
		})
		.map((vals) => async () => {
			const { privateKey } = await generateKeyPair();
			return {
				issuer: vals.issuer,
				subject: vals.subject,
				scopes: vals.scopes,
				expiresInSeconds: vals.expiresInSeconds ?? undefined,
				issuerPrivateKey: privateKey,
			};
		});
}

describe("token property-based tests", () => {
	it("serialization roundtrip: parseToken(serializeToken(token)) equals original", async () => {
		await fc.assert(
			fc.asyncProperty(arbitraryTokenOpts(), async (makeOpts) => {
				const opts = await makeOpts();
				const token = await createToken(opts);
				const parsed = parseToken(serializeToken(token));
				expect(parsed).toEqual(token);
			}),
			{ numRuns: 1000 },
		);
	});

	it("tokenId is always a valid UUID", async () => {
		await fc.assert(
			fc.asyncProperty(arbitraryTokenOpts(), async (makeOpts) => {
				const opts = await makeOpts();
				const token = await createToken(opts);
				expect(token.payload.tokenId).toMatch(UUID_REGEX);
			}),
			{ numRuns: 1000 },
		);
	});
});
