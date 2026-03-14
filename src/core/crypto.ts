import { createHash } from "node:crypto";
import * as ed from "@noble/ed25519";

// Set synchronous SHA-512 implementation required by @noble/ed25519 v2.x in Node.js
ed.etc.sha512Sync = (...msgs: Uint8Array[]) => {
	const hash = createHash("sha512");
	for (const msg of msgs) {
		hash.update(msg);
	}
	return new Uint8Array(hash.digest());
};

/**
 * A key pair consisting of a 32-byte Ed25519 private key and 32-byte public key.
 *
 * @example
 * const { publicKey, privateKey } = await generateKeyPair();
 */
export interface KeyPair {
	publicKey: Uint8Array;
	privateKey: Uint8Array;
}

/**
 * Generates a new Ed25519 key pair.
 *
 * @returns A promise resolving to an object with `publicKey` and `privateKey` as Uint8Arrays.
 *
 * @example
 * const { publicKey, privateKey } = await generateKeyPair();
 */
export async function generateKeyPair(): Promise<KeyPair> {
	const privateKey = ed.utils.randomPrivateKey();
	const publicKey = await ed.getPublicKey(privateKey);
	return { publicKey, privateKey };
}

/**
 * Signs a message with an Ed25519 private key.
 *
 * @param message - The raw bytes to sign.
 * @param privateKey - A 32-byte Ed25519 private key.
 * @returns A promise resolving to the 64-byte Ed25519 signature.
 *
 * @example
 * const sig = await sign(encodeText("hello"), privateKey);
 */
export async function sign(message: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
	return ed.sign(message, privateKey);
}

/**
 * Verifies an Ed25519 signature against a message and public key.
 * Never throws — returns false on any error.
 *
 * @param message - The raw bytes that were signed.
 * @param signature - The 64-byte signature to verify.
 * @param publicKey - The 32-byte Ed25519 public key.
 * @returns A promise resolving to true if the signature is valid, false otherwise.
 *
 * @example
 * const valid = await verify(encodeText("hello"), sig, publicKey);
 */
export async function verify(
	message: Uint8Array,
	signature: Uint8Array,
	publicKey: Uint8Array,
): Promise<boolean> {
	try {
		return await ed.verify(signature, message, publicKey);
	} catch {
		return false;
	}
}

/**
 * Encodes a Uint8Array to a base64url string (no padding).
 *
 * @param data - The bytes to encode.
 * @returns A base64url-encoded string without padding characters.
 *
 * @example
 * const encoded = base64urlEncode(new Uint8Array([1, 2, 3]));
 */
export function base64urlEncode(data: Uint8Array): string {
	const base64 = Buffer.from(data).toString("base64");
	return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

/**
 * Decodes a base64url string (with or without padding) to a Uint8Array.
 *
 * @param str - A base64url-encoded string.
 * @returns The decoded bytes.
 *
 * @example
 * const bytes = base64urlDecode("AQID");
 */
export function base64urlDecode(str: string): Uint8Array {
	// Restore standard base64 characters and padding
	const base64 = str
		.replace(/-/g, "+")
		.replace(/_/g, "/")
		.padEnd(str.length + ((4 - (str.length % 4)) % 4), "=");
	return new Uint8Array(Buffer.from(base64, "base64"));
}

/**
 * Encodes a string to UTF-8 bytes.
 *
 * @param str - Any UTF-8 string.
 * @returns The UTF-8 encoded bytes.
 *
 * @example
 * const bytes = encodeText("hello");
 */
export function encodeText(str: string): Uint8Array {
	return new TextEncoder().encode(str);
}

/**
 * Computes a SHA-512 hash of the given bytes using Node's built-in crypto.
 *
 * @param data - The bytes to hash.
 * @returns A promise resolving to the 64-byte SHA-512 digest.
 *
 * @example
 * const hash = await hashSha512(encodeText("hello"));
 */
export async function hashSha512(data: Uint8Array): Promise<Uint8Array> {
	const hash = createHash("sha512").update(data).digest();
	return new Uint8Array(hash);
}
