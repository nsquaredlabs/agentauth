/**
 * Agent Identity Document — establishes who an agent is.
 * Signed by the organization's root key.
 */
export interface AgentIdentity {
	/** Unique identifier in URI format: agent://{org}/{agent-name} */
	readonly agentId: string;
	/** Human-readable name */
	readonly name: string;
	/** Organization that owns/operates this agent */
	readonly organizationId: string;
	/** Ed25519 public key, base64-encoded */
	readonly publicKey: string;
	/** Declared capabilities, e.g. ["invoice.create", "inventory.read"] */
	readonly capabilities: string[];
	/** Unix timestamp — when this identity was issued */
	readonly issuedAt: number;
	/** Unix timestamp — when this identity expires */
	readonly expiresAt: number;
	/** Signature from the organization's root key over the identity fields */
	readonly organizationSignature: string;
}

/** Token header — fixed metadata */
export interface AgentTokenHeader {
	readonly version: "agentauth-v0.1";
	readonly algorithm: "Ed25519";
	readonly type: "agent-token";
}

/** Token payload — the claims */
export interface AgentTokenPayload {
	/** Unique token ID (UUIDv4) for revocation and audit */
	readonly tokenId: string;
	/** agentId of the issuing agent or org */
	readonly issuer: string;
	/** agentId of the authorized agent */
	readonly subject: string;
	/** agentId of the receiving agent (optional — restricts who can accept) */
	readonly audience?: string;
	/** What the subject is allowed to do */
	readonly scopes: string[];
	/** The delegation chain */
	readonly delegationChain: DelegationLink[];
	/** Unix timestamp — when issued */
	readonly issuedAt: number;
	/** Unix timestamp — when it expires */
	readonly expiresAt: number;
	/** Unix timestamp — optional earliest validity */
	readonly notBefore?: number;
	/** Max number of times this token can be used */
	readonly maxUses?: number;
	/** Optional network restrictions */
	readonly ipRestrictions?: string[];
	/** Arbitrary key-value pairs */
	readonly metadata?: Record<string, string>;
}

/** The core portable credential an agent presents */
export interface AgentToken {
	readonly header: AgentTokenHeader;
	readonly payload: AgentTokenPayload;
	/** Signature over the payload by the issuer */
	readonly signature: string;
}

/** A single link in a delegation chain */
export interface DelegationLink {
	/** agentId of who delegated */
	readonly delegator: string;
	/** agentId of who received the delegation */
	readonly delegate: string;
	/** Scopes at this point — must be subset of previous link */
	readonly scopes: string[];
	/** Unix timestamp of when this delegation was made */
	readonly timestamp: number;
	/** Signature by the delegator */
	readonly signature: string;
}

/** Result of token verification */
export interface VerificationResult {
	readonly valid: boolean;
	readonly agentId: string | null;
	readonly organizationId: string | null;
	readonly scopes: string[];
	readonly delegationDepth: number;
	readonly expiresAt: number;
	readonly errors: VerificationError[];
	readonly warnings: string[];
}

/** A single verification error */
export interface VerificationError {
	readonly code: AgentAuthErrorCode;
	readonly message: string;
	/** Which delegation link failed, if applicable */
	readonly link?: number;
}

/** All error codes */
export enum AgentAuthErrorCode {
	// Token errors
	TOKEN_EXPIRED = "TOKEN_EXPIRED",
	TOKEN_NOT_YET_VALID = "TOKEN_NOT_YET_VALID",
	TOKEN_MALFORMED = "TOKEN_MALFORMED",
	TOKEN_MAX_USES_EXCEEDED = "TOKEN_MAX_USES_EXCEEDED",
	// Signature errors
	INVALID_SIGNATURE = "INVALID_SIGNATURE",
	UNKNOWN_ISSUER = "UNKNOWN_ISSUER",
	// Scope errors
	INSUFFICIENT_SCOPE = "INSUFFICIENT_SCOPE",
	SCOPE_ESCALATION = "SCOPE_ESCALATION",
	// Chain errors
	CHAIN_TOO_DEEP = "CHAIN_TOO_DEEP",
	CHAIN_LINK_INVALID = "CHAIN_LINK_INVALID",
	CHAIN_BROKEN = "CHAIN_BROKEN",
	// Identity errors
	IDENTITY_EXPIRED = "IDENTITY_EXPIRED",
	ORG_SIGNATURE_INVALID = "ORG_SIGNATURE_INVALID",
	// Audience errors
	AUDIENCE_MISMATCH = "AUDIENCE_MISMATCH",
}

/** Immutable audit receipt for a verified transaction */
export interface AuditReceipt {
	readonly receiptId: string;
	readonly tokenId: string;
	readonly action: string;
	readonly result: "allowed" | "denied";
	readonly verifierAgentId: string;
	readonly requesterAgentId: string;
	readonly delegationDepth: number;
	readonly timestamp: number;
	readonly errors?: VerificationError[];
	readonly verifierSignature: string;
}

/** Pluggable key resolver interface */
export interface KeyResolver {
	resolveAgentKey(agentId: string): Promise<string | null>;
	resolveOrgKey(orgId: string): Promise<string | null>;
}

/** Library configuration */
export interface AgentAuthConfig {
	/** Maximum delegation chain depth (default: 5) */
	readonly maxChainDepth: number;
	/** Clock skew tolerance in seconds (default: 30) */
	readonly clockSkewSeconds: number;
	/** Whether to require audience field in tokens (default: false) */
	readonly requireAudience: boolean;
	/** Token max lifetime in seconds (default: 3600) */
	readonly maxTokenLifetimeSeconds: number;
	/** Whether to generate audit receipts automatically (default: true) */
	readonly autoAuditReceipts: boolean;
	/** Custom scope validator */
	readonly scopeValidator?: (scopes: string[]) => boolean;
	/** Public key resolver */
	readonly keyResolver: KeyResolver;
}

/** Options for issuing a token */
export interface IssueTokenOptions {
	readonly issuer: string;
	readonly subject: string;
	readonly audience?: string;
	readonly scopes: string[];
	readonly expiresInSeconds?: number;
	readonly notBefore?: number;
	readonly maxUses?: number;
	readonly ipRestrictions?: string[];
	readonly metadata?: Record<string, string>;
	readonly issuerPrivateKey: Uint8Array;
}

/** Options for creating an agent identity */
export interface CreateIdentityOptions {
	readonly agentId: string;
	readonly name: string;
	readonly organizationId: string;
	readonly publicKey: string;
	readonly capabilities: string[];
	readonly expiresInSeconds?: number;
}

/** Options for token verification */
export interface VerifyOptions {
	/** The agentId of the verifier (for audience checking) */
	readonly audience?: string;
	/** Required scope to check */
	readonly requiredScope?: string;
	/** Override config for this verification */
	readonly config?: Partial<AgentAuthConfig>;
}

/** Default configuration values */
export const DEFAULT_CONFIG: Omit<AgentAuthConfig, "keyResolver"> = {
	maxChainDepth: 5,
	clockSkewSeconds: 30,
	requireAudience: false,
	maxTokenLifetimeSeconds: 3600,
	autoAuditReceipts: true,
};
