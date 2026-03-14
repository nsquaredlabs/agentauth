import * as fc from "fast-check";
import { describe, it } from "vitest";
import { generateKeyPair } from "../../src/core/crypto.js";
import { createDelegationLink, delegateToken, validateChain } from "../../src/core/delegation.js";
import { isSubset } from "../../src/core/scopes.js";
import { createToken } from "../../src/core/token.js";

// Valid scope examples for property testing
const VALID_SCOPES = [
	"inventory.read",
	"inventory.write",
	"orders.read",
	"orders.write",
	"payments.read",
	"payments.write",
	"reports.read",
	"audit.read",
];

const scopeArb = fc.subarray(VALID_SCOPES, { minLength: 1, maxLength: VALID_SCOPES.length });

describe("delegation property tests", () => {
	it("delegated token scopes are always a subset of parent scopes", async () => {
		await fc.assert(
			fc.asyncProperty(scopeArb, scopeArb, async (parentScopes, requestedScopes) => {
				// Filter requested scopes to be a subset of parent scopes
				const validRequested = requestedScopes.filter((s) => parentScopes.some((p) => p === s));
				if (validRequested.length === 0) return true; // skip trivial case

				const issuerKp = await generateKeyPair();
				const delegatorKp = await generateKeyPair();

				const token = await createToken({
					issuer: "agent://test/issuer",
					subject: "agent://test/delegator",
					scopes: parentScopes,
					issuerPrivateKey: issuerKp.privateKey,
				});

				const delegated = await delegateToken(
					token,
					"agent://test/delegate",
					validRequested,
					delegatorKp.privateKey,
				);

				return isSubset(delegated.payload.scopes, token.payload.scopes);
			}),
			{ numRuns: 1000 },
		);
	});

	it("delegateToken throws when scopes are not a subset", async () => {
		await fc.assert(
			fc.asyncProperty(fc.nat({ max: 5 }), async (_seed) => {
				const issuerKp = await generateKeyPair();
				const delegatorKp = await generateKeyPair();

				const token = await createToken({
					issuer: "agent://test/issuer",
					subject: "agent://test/delegator",
					scopes: ["inventory.read"],
					issuerPrivateKey: issuerKp.privateKey,
				});

				let threw = false;
				try {
					await delegateToken(
						token,
						"agent://test/delegate",
						["inventory.write"], // Not a subset of ["inventory.read"]
						delegatorKp.privateKey,
					);
				} catch {
					threw = true;
				}
				return threw;
			}),
			{ numRuns: 1000 },
		);
	});

	it("chain validation succeeds for correctly constructed chains of random depth 1-5", async () => {
		await fc.assert(
			fc.asyncProperty(fc.integer({ min: 1, max: 5 }), scopeArb, async (depth, rootScopes) => {
				// Generate agent ids and key pairs for depth+1 agents
				const agentIds = Array.from({ length: depth + 1 }, (_, i) => `agent://test/agent-${i}`);
				const keyPairs = await Promise.all(agentIds.map(() => generateKeyPair()));

				const keyMap = new Map(agentIds.map((id, i) => [id, keyPairs[i]]));

				const resolver = async (id: string): Promise<Uint8Array | null> => {
					return keyMap.get(id)?.publicKey ?? null;
				};

				// Build chain: each link narrows (or keeps equal) scopes
				const chain = [];
				const currentScopes = rootScopes;

				for (let i = 0; i < depth; i++) {
					const delegator = agentIds[i];
					const delegate = agentIds[i + 1];

					// Keep same scopes or use a subset (use the same scopes for simplicity)
					const link = await createDelegationLink({
						delegator,
						delegate,
						scopes: currentScopes,
						delegatorPrivateKey:
							keyMap.get(delegator)?.privateKey ??
							(() => {
								throw new Error(`Missing key for delegator ${delegator}`);
							})(),
					});

					chain.push(link);
					// scopes stay the same (valid — equal is allowed)
				}

				const result = await validateChain(chain, resolver, 5);
				return result.valid;
			}),
			{ numRuns: 1000 },
		);
	});
});
