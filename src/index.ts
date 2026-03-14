/**
 * AgentAuth — OAuth-like delegated authorization for AI agent-to-agent interactions.
 *
 * @example
 * import { AgentAuth } from "agentauth";
 *
 * const { publicKey, privateKey } = await AgentAuth.generateKeyPair();
 * const identity = AgentAuth.createIdentity({ ... });
 * const token = await AgentAuth.issueToken({ ... });
 * const result = await AgentAuth.verify(token, keyResolver);
 */

// Re-export all types
export type {
	AgentIdentity,
	AgentToken,
	AgentTokenHeader,
	AgentTokenPayload,
	DelegationLink,
	VerificationResult,
	VerificationError,
	AuditReceipt,
	KeyResolver,
	AgentAuthConfig,
	IssueTokenOptions,
	CreateIdentityOptions,
	VerifyOptions,
} from "./types.js";
export { AgentAuthErrorCode, DEFAULT_CONFIG } from "./types.js";

// Import implementations
import { generateKeyPair } from "./core/crypto.js";
import { delegateToken } from "./core/delegation.js";
import { createIdentity, signIdentity, verifyIdentitySignature } from "./core/identity.js";
import { createToken, parseToken, serializeToken } from "./core/token.js";
import { verify, verifyChain, verifyScope } from "./core/verify.js";

/**
 * The AgentAuth namespace — the primary API surface for the library.
 */
export const AgentAuth = {
	generateKeyPair,
	createIdentity,
	signIdentity,
	verifyIdentitySignature,
	issueToken: createToken,
	delegateToken,
	serializeToken,
	parseToken,
	verify,
	verifyScope,
	verifyChain,
} as const;
