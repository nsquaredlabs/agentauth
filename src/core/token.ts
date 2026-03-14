import type {
	AgentToken,
	AgentTokenHeader,
	AgentTokenPayload,
	IssueTokenOptions,
} from "../types.js";
import { base64urlDecode, base64urlEncode, encodeText, hashSha512, sign } from "./crypto.js";

/**
 * Builds the signing input (sha512 hash) for a token's header and payload.
 * The input is: sha512(base64url(header_json) + "." + base64url(payload_json))
 *
 * @param token - The AgentToken whose header and payload to hash.
 * @returns A promise resolving to the 64-byte SHA-512 digest used as the signing input.
 *
 * @example
 * const input = await getSigningInput(token);
 */
export async function getSigningInput(token: AgentToken): Promise<Uint8Array> {
	const headerB64 = base64urlEncode(encodeText(JSON.stringify(token.header)));
	const payloadB64 = base64urlEncode(encodeText(JSON.stringify(token.payload)));
	const signingString = `${headerB64}.${payloadB64}`;
	return hashSha512(encodeText(signingString));
}

/**
 * Creates a new signed AgentToken from the given options.
 *
 * @param opts - Token issuance options including issuer, subject, scopes, and private key.
 * @returns A promise resolving to a signed AgentToken object.
 *
 * @example
 * const token = await createToken({
 *   issuer: "agent://acme/orchestrator",
 *   subject: "agent://acme/worker",
 *   scopes: ["inventory.read"],
 *   issuerPrivateKey: privateKey,
 * });
 */
export async function createToken(opts: IssueTokenOptions): Promise<AgentToken> {
	const header: AgentTokenHeader = {
		version: "agentauth-v0.1",
		algorithm: "Ed25519",
		type: "agent-token",
	};

	const issuedAt = (Date.now() / 1000) | 0;
	const expiresInSeconds = opts.expiresInSeconds ?? 3600;
	const expiresAt = issuedAt + expiresInSeconds;

	const payload: AgentTokenPayload = {
		tokenId: crypto.randomUUID(),
		issuer: opts.issuer,
		subject: opts.subject,
		...(opts.audience !== undefined ? { audience: opts.audience } : {}),
		scopes: opts.scopes,
		delegationChain: [],
		issuedAt,
		expiresAt,
		...(opts.notBefore !== undefined ? { notBefore: opts.notBefore } : {}),
		...(opts.maxUses !== undefined ? { maxUses: opts.maxUses } : {}),
		...(opts.ipRestrictions !== undefined ? { ipRestrictions: opts.ipRestrictions } : {}),
		...(opts.metadata !== undefined ? { metadata: opts.metadata } : {}),
	};

	const partialToken = { header, payload, signature: "" };
	const signingInput = await getSigningInput(partialToken);
	const signatureBytes = await sign(signingInput, opts.issuerPrivateKey);
	const signature = base64urlEncode(signatureBytes);

	return { header, payload, signature };
}

/**
 * Serializes an AgentToken to its compact dot-separated string format.
 * Format: base64url(header_json).base64url(payload_json).signature
 *
 * @param token - The AgentToken to serialize.
 * @returns A compact string with three dot-separated base64url parts.
 *
 * @example
 * const tokenString = serializeToken(token);
 * // "eyJ2ZX...".eyJ0b2...".abc123..."
 */
export function serializeToken(token: AgentToken): string {
	const headerB64 = base64urlEncode(encodeText(JSON.stringify(token.header)));
	const payloadB64 = base64urlEncode(encodeText(JSON.stringify(token.payload)));
	return `${headerB64}.${payloadB64}.${token.signature}`;
}

/**
 * Parses a compact token string back into an AgentToken object.
 * Throws a descriptive error on malformed input.
 *
 * @param tokenString - The compact dot-separated token string.
 * @returns The parsed AgentToken object.
 *
 * @throws {Error} If the string is empty, has wrong number of parts, contains invalid base64url, or invalid JSON.
 *
 * @example
 * const token = parseToken(tokenString);
 */
export function parseToken(tokenString: string): AgentToken {
	if (!tokenString || tokenString.trim() === "") {
		throw new Error("Token string is empty");
	}

	const parts = tokenString.split(".");
	if (parts.length !== 3) {
		throw new Error(`Token must have exactly 3 dot-separated parts, got ${parts.length}`);
	}

	const [headerB64, payloadB64, signature] = parts as [string, string, string];

	let headerBytes: Uint8Array;
	let payloadBytes: Uint8Array;
	try {
		headerBytes = base64urlDecode(headerB64);
	} catch {
		throw new Error("Token header contains invalid base64url encoding");
	}

	try {
		payloadBytes = base64urlDecode(payloadB64);
	} catch {
		throw new Error("Token payload contains invalid base64url encoding");
	}

	let header: unknown;
	try {
		header = JSON.parse(new TextDecoder().decode(headerBytes));
	} catch {
		throw new Error("Token header contains invalid JSON");
	}

	let payload: unknown;
	try {
		payload = JSON.parse(new TextDecoder().decode(payloadBytes));
	} catch {
		throw new Error("Token payload contains invalid JSON");
	}

	return {
		header: header as AgentToken["header"],
		payload: payload as AgentToken["payload"],
		signature,
	};
}
