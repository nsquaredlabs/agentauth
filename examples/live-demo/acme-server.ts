/**
 * Acme Org Agent Server — port 3101
 *
 * Simulates an Acme organization's buyer agent. On startup it generates
 * org keys + agent keys and creates a signed identity. It exposes:
 *   GET /key/:agentId  — serve public keys for key discovery
 *   GET /request-quote — issue a token delegated to vendor/api and POST to vendor
 */

import express from "express";
import { AgentAuth } from "../../src/index.js";

function toBase64url(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("base64url");
}

export interface AcmeServerState {
	orgKeys: { publicKey: Uint8Array; privateKey: Uint8Array };
	agentKeys: { publicKey: Uint8Array; privateKey: Uint8Array };
	server: ReturnType<typeof express.application.listen>;
}

export async function startAcmeServer(): Promise<AcmeServerState> {
	console.log("\x1b[36m╔══════════════════════════════════════╗\x1b[0m");
	console.log("\x1b[36m║       ACME ORG — Starting up         ║\x1b[0m");
	console.log("\x1b[36m╚══════════════════════════════════════╝\x1b[0m");

	// Generate org and agent keys
	const orgKeys = await AgentAuth.generateKeyPair();
	const agentKeys = await AgentAuth.generateKeyPair();

	console.log("\x1b[32m✓\x1b[0m Org key pair generated");
	console.log(
		`    Public:  \x1b[90m${toBase64url(orgKeys.publicKey).slice(0, 10)}...\x1b[0m  (Ed25519, 32 bytes)`,
	);
	console.log(
		`    Private: \x1b[90m${toBase64url(orgKeys.privateKey).slice(0, 10)}...\x1b[0m  (Ed25519, 32 bytes)`,
	);
	console.log("\x1b[32m✓\x1b[0m Agent key pair generated (\x1b[33magent://acme/buyer\x1b[0m)");
	console.log(
		`    Public:  \x1b[90m${toBase64url(agentKeys.publicKey).slice(0, 10)}...\x1b[0m  (Ed25519, 32 bytes)`,
	);
	console.log(
		`    Private: \x1b[90m${toBase64url(agentKeys.privateKey).slice(0, 10)}...\x1b[0m  (Ed25519, 32 bytes)`,
	);

	// Create and sign agent identity
	const identity = AgentAuth.createIdentity({
		agentId: "agent://acme/buyer",
		name: "Acme Buyer Agent",
		organizationId: "acme",
		publicKey: toBase64url(agentKeys.publicKey),
		capabilities: ["inventory.read", "inventory.write"],
		expiresInSeconds: 86400,
	});

	const signedIdentity = await AgentAuth.signIdentity(identity, orgKeys.privateKey);
	console.log("\x1b[32m✓\x1b[0m Acme buyer identity signed by org key");
	console.log(`  agentId: \x1b[33m${signedIdentity.agentId}\x1b[0m`);

	// Key store: maps agentId/orgId -> base64url public key
	const keyStore = new Map<string, string>([
		["agent://acme/buyer", toBase64url(agentKeys.publicKey)],
		["acme", toBase64url(orgKeys.publicKey)],
	]);

	const app = express();
	app.use(express.json());

	// Serve public keys for key discovery
	// Agent IDs are URL-encoded in the path (e.g. agent%3A%2F%2Facme%2Fbuyer)
	app.get("/key/:agentId", (req, res) => {
		const agentId = decodeURIComponent(req.params.agentId ?? "");
		const key = keyStore.get(agentId);
		if (!key) {
			res.status(404).json({ error: `Key not found for ${agentId}` });
			return;
		}
		res.json({ agentId, publicKey: key });
	});

	// Request a quote from vendor: issue token and POST to vendor
	app.get("/request-quote", async (_req, res) => {
		console.log("\n\x1b[36m─── Acme: Requesting quote from Vendor ───\x1b[0m");

		try {
			// Issue a token scoped to inventory.read
			const token = await AgentAuth.issueToken({
				issuer: "agent://acme/buyer",
				subject: "agent://acme/buyer",
				scopes: ["inventory.read"],
				expiresInSeconds: 3600,
				issuerPrivateKey: agentKeys.privateKey,
			});
			console.log(
				`\x1b[32m✓\x1b[0m Issued token with scopes: \x1b[33m${token.payload.scopes.join(", ")}\x1b[0m`,
			);

			// Delegate token to vendor/api
			const delegated = await AgentAuth.delegateToken(
				token,
				"agent://vendor/api",
				["inventory.read"],
				agentKeys.privateKey,
			);
			console.log("\x1b[32m✓\x1b[0m Token delegated to: \x1b[33magent://vendor/api\x1b[0m");
			console.log(`  Delegation chain length: ${delegated.payload.delegationChain.length}`);

			const tokenStr = AgentAuth.serializeToken(delegated);
			console.log(`\x1b[32m✓\x1b[0m Token serialized (${tokenStr.length} chars)`);
			console.log("\x1b[36m→\x1b[0m Sending POST to http://localhost:3102/quote");

			// Send to vendor
			const vendorResp = await fetch("http://localhost:3102/quote", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Authorization: `AgentAuth ${tokenStr}`,
				},
				body: JSON.stringify({ item: "widget-A", quantity: 100 }),
			});

			const vendorData = await vendorResp.json();
			console.log(
				`\x1b[32m✓\x1b[0m Vendor responded with status: \x1b[33m${vendorResp.status}\x1b[0m`,
			);

			res.status(vendorResp.status).json({
				flow: "success",
				tokenScopes: delegated.payload.scopes,
				vendorResponse: vendorData,
			});
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			console.error(`\x1b[31m✗\x1b[0m Error: ${msg}`);
			res.status(500).json({ error: msg });
		}
	});

	// Request quote with insufficient scope (for failure scenario)
	app.get("/request-quote-write", async (_req, res) => {
		console.log("\n\x1b[33m─── Acme: Requesting write access (should fail) ───\x1b[0m");

		try {
			// Issue a token with only inventory.read
			const token = await AgentAuth.issueToken({
				issuer: "agent://acme/buyer",
				subject: "agent://acme/buyer",
				scopes: ["inventory.read"],
				expiresInSeconds: 3600,
				issuerPrivateKey: agentKeys.privateKey,
			});

			// Delegate to vendor — same as scenario 1
			const delegated = await AgentAuth.delegateToken(
				token,
				"agent://vendor/api",
				["inventory.read"],
				agentKeys.privateKey,
			);

			const tokenStr = AgentAuth.serializeToken(delegated);
			console.log("\x1b[33m!\x1b[0m Sending read-only token to write-protected endpoint");

			// Send delegated token to write-protected endpoint
			const vendorResp = await fetch("http://localhost:3102/quote-write", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Authorization: `AgentAuth ${tokenStr}`,
				},
				body: JSON.stringify({ item: "widget-A", quantity: 100 }),
			});

			const vendorData = await vendorResp.json();
			console.log(
				`\x1b[33m!\x1b[0m Vendor responded with status: \x1b[31m${vendorResp.status}\x1b[0m`,
			);

			res.status(vendorResp.status).json({
				flow: "scope-mismatch",
				tokenScopes: delegated.payload.scopes,
				vendorResponse: vendorData,
			});
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			console.error(`\x1b[31m✗\x1b[0m Error: ${msg}`);
			res.status(500).json({ error: msg });
		}
	});

	return new Promise((resolve) => {
		const server = app.listen(3101, () => {
			console.log("\x1b[32m✓\x1b[0m Acme server listening on \x1b[33mhttp://localhost:3101\x1b[0m");
			resolve({ orgKeys, agentKeys, server } as unknown as AcmeServerState);
		});
	});
}
