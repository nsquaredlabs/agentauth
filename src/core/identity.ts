import type { AgentIdentity, CreateIdentityOptions } from "../types.js";
import {
	base64urlDecode,
	base64urlEncode,
	encodeText,
	hashSha512,
	sign,
	verify,
} from "./crypto.js";

/**
 * Returns the canonical JSON string used for signing an identity document.
 * Capabilities are sorted alphabetically for determinism.
 *
 * @param identity - The identity document to produce the signing content for.
 * @returns A deterministic JSON string over the identity's signable fields.
 *
 * @example
 * const content = getIdentitySigningContent(identity);
 */
export function getIdentitySigningContent(identity: AgentIdentity): string {
	return JSON.stringify({
		agentId: identity.agentId,
		name: identity.name,
		organizationId: identity.organizationId,
		publicKey: identity.publicKey,
		capabilities: [...identity.capabilities].sort(),
		issuedAt: identity.issuedAt,
		expiresAt: identity.expiresAt,
	});
}

/**
 * Creates an unsigned agent identity document.
 * The returned identity has `organizationSignature` set to `""` and must be
 * signed with `signIdentity` before use.
 *
 * @param opts - Options for creating the identity.
 * @returns A new, unsigned `AgentIdentity`.
 * @throws If `agentId` does not start with `"agent://"`.
 *
 * @example
 * const identity = createIdentity({
 *   agentId: "agent://acme/invoicer",
 *   name: "Invoicer",
 *   organizationId: "acme",
 *   publicKey: "<base64url>",
 *   capabilities: ["invoice.create"],
 * });
 */
export function createIdentity(opts: CreateIdentityOptions): AgentIdentity {
	if (!opts.agentId.startsWith("agent://")) {
		throw new Error(`Invalid agentId "${opts.agentId}": must start with "agent://"`);
	}

	const now = Math.floor(Date.now() / 1000);
	const expiresInSeconds = opts.expiresInSeconds ?? 86400;

	return Object.freeze({
		agentId: opts.agentId,
		name: opts.name,
		organizationId: opts.organizationId,
		publicKey: opts.publicKey,
		capabilities: [...opts.capabilities],
		issuedAt: now,
		expiresAt: now + expiresInSeconds,
		organizationSignature: "",
	});
}

/**
 * Signs an identity document with the organization's Ed25519 private key.
 * Returns a new identity object with `organizationSignature` populated.
 *
 * @param identity - The unsigned (or previously signed) identity to sign.
 * @param orgPrivateKey - 32-byte Ed25519 private key of the organization.
 * @returns A new `AgentIdentity` with a valid `organizationSignature`.
 *
 * @example
 * const signed = await signIdentity(identity, orgPrivateKey);
 */
export async function signIdentity(
	identity: AgentIdentity,
	orgPrivateKey: Uint8Array,
): Promise<AgentIdentity> {
	const content = getIdentitySigningContent(identity);
	const hash = await hashSha512(encodeText(content));
	const signature = await sign(hash, orgPrivateKey);
	const encodedSig = base64urlEncode(signature);

	return Object.freeze({
		...identity,
		organizationSignature: encodedSig,
	});
}

/**
 * Verifies the organization signature on an identity document.
 * Returns `false` for any invalid or missing signature — never throws.
 *
 * @param identity - The signed identity document to verify.
 * @param orgPublicKey - 32-byte Ed25519 public key of the organization.
 * @returns A promise resolving to `true` if the signature is valid.
 *
 * @example
 * const valid = await verifyIdentitySignature(identity, orgPublicKey);
 */
export async function verifyIdentitySignature(
	identity: AgentIdentity,
	orgPublicKey: Uint8Array,
): Promise<boolean> {
	if (!identity.organizationSignature) {
		return false;
	}

	try {
		const content = getIdentitySigningContent(identity);
		const hash = await hashSha512(encodeText(content));
		const signature = base64urlDecode(identity.organizationSignature);
		return await verify(hash, signature, orgPublicKey);
	} catch {
		return false;
	}
}
