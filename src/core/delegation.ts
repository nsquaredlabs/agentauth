import type {
	AgentToken,
	AgentTokenHeader,
	AgentTokenPayload,
	DelegationLink,
	VerificationError,
} from "../types.js";
import { AgentAuthErrorCode } from "../types.js";
import {
	base64urlDecode,
	base64urlEncode,
	encodeText,
	hashSha512,
	sign,
	verify,
} from "./crypto.js";
import { isSubset } from "./scopes.js";
import { getSigningInput } from "./token.js";

/**
 * Returns the canonical JSON string used for signing a delegation link.
 * Scopes are sorted for determinism.
 *
 * @param link - The delegation link fields (without signature).
 * @returns A canonical JSON string suitable for signing or verification.
 *
 * @example
 * const content = getDelegationSigningContent({ delegator, delegate, scopes, timestamp });
 */
export function getDelegationSigningContent(link: Omit<DelegationLink, "signature">): string {
	return JSON.stringify({
		delegator: link.delegator,
		delegate: link.delegate,
		scopes: [...link.scopes].sort(),
		timestamp: link.timestamp,
	});
}

/**
 * Creates and signs a single delegation link.
 *
 * The signing content is the canonical JSON of the link fields (scopes sorted),
 * hashed with SHA-512, then signed with Ed25519.
 *
 * @param opts - The delegator, delegate, scopes, and delegator private key.
 * @returns A promise resolving to a signed DelegationLink.
 *
 * @example
 * const link = await createDelegationLink({
 *   delegator: "agent://acme/orchestrator",
 *   delegate: "agent://acme/worker",
 *   scopes: ["inventory.read"],
 *   delegatorPrivateKey: privateKey,
 * });
 */
export async function createDelegationLink(opts: {
	delegator: string;
	delegate: string;
	scopes: string[];
	delegatorPrivateKey: Uint8Array;
}): Promise<DelegationLink> {
	const timestamp = Math.floor(Date.now() / 1000);
	const linkWithoutSig: Omit<DelegationLink, "signature"> = {
		delegator: opts.delegator,
		delegate: opts.delegate,
		scopes: opts.scopes,
		timestamp,
	};

	const content = getDelegationSigningContent(linkWithoutSig);
	const contentHash = await hashSha512(encodeText(content));
	const signatureBytes = await sign(contentHash, opts.delegatorPrivateKey);
	const signature = base64urlEncode(signatureBytes);

	return { ...linkWithoutSig, signature };
}

/**
 * Creates a new token by delegating from an existing one to a new subject.
 *
 * The new token's scopes must be a subset of the existing token's scopes.
 * A new delegation link is appended to the chain, signed by the delegator.
 *
 * @param existingToken - The source token to delegate from.
 * @param newSubject - The agentId of the new token's subject.
 * @param newScopes - The scopes to grant (must be subset of existingToken.payload.scopes).
 * @param delegatorPrivateKey - Private key of the delegator (existingToken.payload.subject).
 * @returns A promise resolving to the new delegated AgentToken.
 *
 * @throws {Error} If newScopes is not a subset of existingToken.payload.scopes.
 *
 * @example
 * const delegated = await delegateToken(token, "agent://acme/worker", ["inventory.read"], delegatorKey);
 */
export async function delegateToken(
	existingToken: AgentToken,
	newSubject: string,
	newScopes: string[],
	delegatorPrivateKey: Uint8Array,
): Promise<AgentToken> {
	if (!isSubset(newScopes, existingToken.payload.scopes)) {
		throw new Error(
			`Scope escalation: requested scopes [${newScopes.join(", ")}] are not a subset of token scopes [${existingToken.payload.scopes.join(", ")}]`,
		);
	}

	const delegator = existingToken.payload.subject;
	const newLink = await createDelegationLink({
		delegator,
		delegate: newSubject,
		scopes: newScopes,
		delegatorPrivateKey,
	});

	const header: AgentTokenHeader = existingToken.header;
	const issuedAt = Math.floor(Date.now() / 1000);
	const expiresAt = existingToken.payload.expiresAt;

	const payload: AgentTokenPayload = {
		tokenId: crypto.randomUUID(),
		issuer: existingToken.payload.issuer,
		subject: newSubject,
		...(existingToken.payload.audience !== undefined
			? { audience: existingToken.payload.audience }
			: {}),
		scopes: newScopes,
		delegationChain: [...existingToken.payload.delegationChain, newLink],
		issuedAt,
		expiresAt,
		...(existingToken.payload.notBefore !== undefined
			? { notBefore: existingToken.payload.notBefore }
			: {}),
		...(existingToken.payload.maxUses !== undefined
			? { maxUses: existingToken.payload.maxUses }
			: {}),
		...(existingToken.payload.ipRestrictions !== undefined
			? { ipRestrictions: existingToken.payload.ipRestrictions }
			: {}),
		...(existingToken.payload.metadata !== undefined
			? { metadata: existingToken.payload.metadata }
			: {}),
	};

	const partialToken: AgentToken = { header, payload, signature: "" };
	const signingInput = await getSigningInput(partialToken);
	const signatureBytes = await sign(signingInput, delegatorPrivateKey);
	const signature = base64urlEncode(signatureBytes);

	return { header, payload, signature };
}

/**
 * Validates a full delegation chain.
 *
 * Checks:
 * - Chain depth does not exceed maxDepth.
 * - Each link's signature is valid (delegator's key signs the canonical content).
 * - Consecutive links connect (link[N].delegate === link[N+1].delegator).
 * - Scopes narrow or stay equal at each step (link[N+1].scopes ⊆ link[N].scopes).
 * - Public key resolution succeeds for each delegator.
 *
 * Returns all errors found (does not short-circuit).
 *
 * @param chain - The delegation chain to validate.
 * @param resolvePublicKey - Async function to look up a delegator's public key by agentId.
 * @param maxDepth - Maximum allowed chain length.
 * @returns A promise resolving to an object with `valid` and `errors` array.
 *
 * @example
 * const result = await validateChain(chain, resolver, 5);
 * if (!result.valid) console.error(result.errors);
 */
export async function validateChain(
	chain: DelegationLink[],
	resolvePublicKey: (agentId: string) => Promise<Uint8Array | null>,
	maxDepth: number,
): Promise<{ valid: boolean; errors: VerificationError[] }> {
	const errors: VerificationError[] = [];

	if (chain.length === 0) {
		return { valid: true, errors: [] };
	}

	if (chain.length > maxDepth) {
		errors.push({
			code: AgentAuthErrorCode.CHAIN_TOO_DEEP,
			message: `Delegation chain length ${chain.length} exceeds maximum depth of ${maxDepth}`,
		});
		// Still check the rest
	}

	for (let i = 0; i < chain.length; i++) {
		const link = chain[i];
		if (!link) continue;

		// Resolve delegator public key
		const publicKey = await resolvePublicKey(link.delegator);
		if (publicKey === null) {
			errors.push({
				code: AgentAuthErrorCode.CHAIN_BROKEN,
				message: `Could not resolve public key for delegator "${link.delegator}" at chain link ${i}`,
				link: i,
			});
			// Cannot verify signature without the key, continue to next link
			continue;
		}

		// Verify signature
		const linkWithoutSig: Omit<DelegationLink, "signature"> = {
			delegator: link.delegator,
			delegate: link.delegate,
			scopes: link.scopes,
			timestamp: link.timestamp,
		};
		const content = getDelegationSigningContent(linkWithoutSig);
		const contentHash = await hashSha512(encodeText(content));
		let sigBytes: Uint8Array;
		try {
			sigBytes = base64urlDecode(link.signature);
		} catch {
			errors.push({
				code: AgentAuthErrorCode.CHAIN_LINK_INVALID,
				message: `Invalid signature encoding at chain link ${i}`,
				link: i,
			});
			continue;
		}

		const sigValid = await verify(contentHash, sigBytes, publicKey);
		if (!sigValid) {
			errors.push({
				code: AgentAuthErrorCode.CHAIN_LINK_INVALID,
				message: `Invalid signature at chain link ${i} for delegator "${link.delegator}"`,
				link: i,
			});
		}

		// Check consecutive link connectivity
		if (i < chain.length - 1) {
			const nextLink = chain[i + 1];
			if (!nextLink) continue;

			if (link.delegate !== nextLink.delegator) {
				errors.push({
					code: AgentAuthErrorCode.CHAIN_BROKEN,
					message: `Chain broken at link ${i}: delegate "${link.delegate}" does not match next delegator "${nextLink.delegator}"`,
					link: i,
				});
			}

			// Check scope narrowing: next link scopes must be subset of current link scopes
			if (!isSubset(nextLink.scopes, link.scopes)) {
				errors.push({
					code: AgentAuthErrorCode.SCOPE_ESCALATION,
					message: `Scope escalation at chain link ${i + 1}: scopes [${nextLink.scopes.join(", ")}] are not a subset of previous link scopes [${link.scopes.join(", ")}]`,
					link: i + 1,
				});
			}
		}
	}

	return { valid: errors.length === 0, errors };
}
