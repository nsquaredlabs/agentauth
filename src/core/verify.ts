import type {
	AgentToken,
	KeyResolver,
	VerificationError,
	VerificationResult,
	VerifyOptions,
} from "../types.js";
import { AgentAuthErrorCode, DEFAULT_CONFIG } from "../types.js";
import { base64urlDecode, verify as cryptoVerify } from "./crypto.js";
import { validateChain } from "./delegation.js";
import { scopeMatches } from "./scopes.js";
import { getSigningInput } from "./token.js";

/**
 * Verifies an AgentToken against a key resolver and optional verification options.
 *
 * Performs the following checks in order:
 * 1. Header structure (version, algorithm, type)
 * 2. Temporal bounds (issuedAt, expiresAt, notBefore) with clock skew tolerance
 * 3. Token lifetime does not exceed configured maximum
 * 4. Audience if required or provided in opts
 * 5. Token signature via issuer's public key
 * 6. Delegation chain validity
 * 7. Required scope presence
 *
 * Never throws — always returns a VerificationResult.
 *
 * @param token - The AgentToken to verify.
 * @param keyResolver - Resolver for looking up agent and org public keys.
 * @param opts - Optional verification options (audience, requiredScope, config overrides).
 * @returns A promise resolving to a VerificationResult with `valid`, errors, and warnings.
 *
 * @example
 * const result = await verify(token, keyResolver, { requiredScope: "inventory.read" });
 * if (!result.valid) console.error(result.errors);
 */
export async function verify(
	token: AgentToken,
	keyResolver: KeyResolver,
	opts?: VerifyOptions,
): Promise<VerificationResult> {
	const errors: VerificationError[] = [];
	const warnings: string[] = [];

	// Merge config
	const config = {
		...DEFAULT_CONFIG,
		...opts?.config,
		keyResolver,
	};

	// Guard against completely malformed tokens (tampered payload/header producing null/non-object)
	if (!token.header || typeof token.header !== "object") {
		return {
			valid: false,
			agentId: null,
			organizationId: null,
			scopes: [],
			delegationDepth: 0,
			expiresAt: 0,
			errors: [
				{
					code: AgentAuthErrorCode.TOKEN_MALFORMED,
					message: "Token header is missing or malformed",
				},
			],
			warnings: [],
		};
	}

	if (!token.payload || typeof token.payload !== "object") {
		return {
			valid: false,
			agentId: null,
			organizationId: null,
			scopes: [],
			delegationDepth: 0,
			expiresAt: 0,
			errors: [
				{
					code: AgentAuthErrorCode.TOKEN_MALFORMED,
					message: "Token payload is missing or malformed",
				},
			],
			warnings: [],
		};
	}

	// 1. Validate header
	if (
		token.header.version !== "agentauth-v0.1" ||
		token.header.algorithm !== "Ed25519" ||
		token.header.type !== "agent-token"
	) {
		errors.push({
			code: AgentAuthErrorCode.TOKEN_MALFORMED,
			message: `Invalid token header: expected version "agentauth-v0.1", algorithm "Ed25519", type "agent-token"`,
		});
	}

	// 2. Temporal bounds with clock skew
	const nowSec = Math.floor(Date.now() / 1000);
	const skew = config.clockSkewSeconds;

	// issuedAt must not be in the future (beyond skew tolerance)
	if (token.payload.issuedAt > nowSec + skew) {
		errors.push({
			code: AgentAuthErrorCode.TOKEN_MALFORMED,
			message: `Token issuedAt (${token.payload.issuedAt}) is too far in the future (now=${nowSec}, skew=${skew}s)`,
		});
	}

	// expiresAt must not be in the past (beyond skew tolerance)
	if (token.payload.expiresAt < nowSec - skew) {
		errors.push({
			code: AgentAuthErrorCode.TOKEN_EXPIRED,
			message: `Token expired at ${token.payload.expiresAt} (now=${nowSec})`,
		});
	}

	// notBefore: current time must be >= notBefore - skew
	if (token.payload.notBefore !== undefined && nowSec < token.payload.notBefore - skew) {
		errors.push({
			code: AgentAuthErrorCode.TOKEN_NOT_YET_VALID,
			message: `Token is not valid before ${token.payload.notBefore} (now=${nowSec})`,
		});
	}

	// 3. Token lifetime check
	const lifetime = token.payload.expiresAt - token.payload.issuedAt;
	if (lifetime > config.maxTokenLifetimeSeconds) {
		errors.push({
			code: AgentAuthErrorCode.TOKEN_MALFORMED,
			message: `Token lifetime ${lifetime}s exceeds maximum allowed ${config.maxTokenLifetimeSeconds}s`,
		});
	}

	// 4. Audience check
	const requiredAudience = opts?.audience;
	if (config.requireAudience && token.payload.audience === undefined) {
		errors.push({
			code: AgentAuthErrorCode.AUDIENCE_MISMATCH,
			message: "Token does not specify an audience, but requireAudience is true",
		});
	} else if (requiredAudience !== undefined) {
		if (token.payload.audience !== requiredAudience) {
			errors.push({
				code: AgentAuthErrorCode.AUDIENCE_MISMATCH,
				message: `Token audience "${token.payload.audience ?? "(none)"}" does not match required audience "${requiredAudience}"`,
			});
		}
	}

	// 5. Verify token signature
	// For delegated tokens, the token body is signed by the last delegator in the chain
	// (the agent who performed the delegation), not the original issuer.
	// For non-delegated tokens, it is signed by the issuer.
	const chain = Array.isArray(token.payload.delegationChain) ? token.payload.delegationChain : [];
	let signerAgentId: string;
	if (chain.length > 0) {
		const lastLink = chain[chain.length - 1];
		signerAgentId = lastLink ? lastLink.delegator : token.payload.issuer;
	} else {
		signerAgentId = token.payload.issuer;
	}

	const signerKeyStr = await keyResolver.resolveAgentKey(signerAgentId);
	if (signerKeyStr === null) {
		errors.push({
			code: AgentAuthErrorCode.UNKNOWN_ISSUER,
			message: `Could not resolve public key for token signer "${signerAgentId}"`,
		});
	} else {
		try {
			const signerPublicKey = base64urlDecode(signerKeyStr);
			const signingInput = await getSigningInput(token);
			const signatureBytes = base64urlDecode(token.signature);
			const sigValid = await cryptoVerify(signingInput, signatureBytes, signerPublicKey);
			if (!sigValid) {
				errors.push({
					code: AgentAuthErrorCode.INVALID_SIGNATURE,
					message: `Token signature is invalid for signer "${signerAgentId}"`,
				});
			}
		} catch {
			errors.push({
				code: AgentAuthErrorCode.INVALID_SIGNATURE,
				message: "Failed to verify token signature: invalid encoding or key format",
			});
		}
	}

	// 6. Validate delegation chain
	if (Array.isArray(token.payload.delegationChain) && token.payload.delegationChain.length > 0) {
		const resolvePublicKey = async (agentId: string): Promise<Uint8Array | null> => {
			const keyStr = await keyResolver.resolveAgentKey(agentId);
			if (keyStr === null) return null;
			try {
				return base64urlDecode(keyStr);
			} catch {
				return null;
			}
		};

		const chainResult = await validateChain(
			token.payload.delegationChain,
			resolvePublicKey,
			config.maxChainDepth,
		);

		for (const chainErr of chainResult.errors) {
			errors.push(chainErr);
		}
	}

	// 7. Required scope check
	if (opts?.requiredScope !== undefined) {
		const hasScope = token.payload.scopes.some((s) =>
			scopeMatches(s, opts.requiredScope as string),
		);
		if (!hasScope) {
			errors.push({
				code: AgentAuthErrorCode.INSUFFICIENT_SCOPE,
				message: `Token scopes [${token.payload.scopes.join(", ")}] do not include required scope "${opts.requiredScope}"`,
			});
		}
	}

	// Build warnings
	const expiresInSeconds = token.payload.expiresAt - nowSec;
	if (expiresInSeconds > 0 && expiresInSeconds <= 300) {
		warnings.push(`Token expires soon (in ${expiresInSeconds}s)`);
	}

	return {
		valid: errors.length === 0,
		agentId: token.payload.subject ?? null,
		organizationId: null,
		scopes: Array.isArray(token.payload.scopes) ? token.payload.scopes : [],
		delegationDepth: chain.length,
		expiresAt: token.payload.expiresAt ?? 0,
		errors,
		warnings,
	};
}

/**
 * Synchronously checks whether a token contains a scope that matches the required scope.
 *
 * Does not perform signature verification or expiry checks.
 * Use `verify()` for full verification.
 *
 * @param token - The AgentToken whose scopes to check.
 * @param requiredScope - The scope string that must be present or covered.
 * @returns `true` if any token scope matches the required scope, `false` otherwise.
 *
 * @example
 * const ok = verifyScope(token, "inventory.read");
 */
export function verifyScope(token: AgentToken, requiredScope: string): boolean {
	return token.payload.scopes.some((s) => scopeMatches(s, requiredScope));
}

/**
 * Validates only the delegation chain portion of a token.
 *
 * Checks chain depth, link signatures, connectivity, and scope narrowing.
 * Never throws — returns a VerificationResult with `valid: false` and errors on failure.
 *
 * @param token - The AgentToken whose delegation chain to validate.
 * @param keyResolver - Resolver for looking up delegator public keys.
 * @param maxChainDepth - Maximum allowed chain depth (default: DEFAULT_CONFIG.maxChainDepth).
 * @returns A promise resolving to a VerificationResult focused on chain validity.
 *
 * @example
 * const result = await verifyChain(token, keyResolver);
 * if (!result.valid) console.error(result.errors);
 */
export async function verifyChain(
	token: AgentToken,
	keyResolver: KeyResolver,
	maxChainDepth?: number,
): Promise<VerificationResult> {
	const depth = maxChainDepth ?? DEFAULT_CONFIG.maxChainDepth;

	const resolvePublicKey = async (agentId: string): Promise<Uint8Array | null> => {
		const keyStr = await keyResolver.resolveAgentKey(agentId);
		if (keyStr === null) return null;
		try {
			return base64urlDecode(keyStr);
		} catch {
			return null;
		}
	};

	const chainResult = await validateChain(token.payload.delegationChain, resolvePublicKey, depth);

	return {
		valid: chainResult.valid,
		agentId: token.payload.subject,
		organizationId: null,
		scopes: token.payload.scopes,
		delegationDepth: token.payload.delegationChain.length,
		expiresAt: token.payload.expiresAt,
		errors: chainResult.errors,
		warnings: [],
	};
}
