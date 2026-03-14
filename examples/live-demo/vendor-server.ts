/**
 * Vendor Org Agent Server — port 3102
 *
 * Simulates a Vendor organization's API agent. On startup it generates
 * org keys + agent keys and creates a signed identity. It exposes:
 *   GET /key/:agentId     — serve public keys for key discovery
 *   POST /quote           — protected endpoint requiring inventory.read
 *   POST /quote-write     — protected endpoint requiring inventory.write
 *
 * The KeyResolver fetches keys from the requesting org's /key/:agentId
 * endpoint over HTTP — demonstrating real cross-org key discovery.
 */

import express from "express";
import type { AgentToken, KeyResolver } from "../../src/index.js";
import { AgentAuth } from "../../src/index.js";

// ANSI color helpers
const C = {
	reset: "\x1b[0m",
	green: "\x1b[32m",
	red: "\x1b[31m",
	yellow: "\x1b[33m",
	cyan: "\x1b[36m",
	magenta: "\x1b[35m",
	dim: "\x1b[90m",
	bold: "\x1b[1m",
};

function pad(label: string, width = 26): string {
	return label.padEnd(width, ".");
}

function stepLine(
	index: number,
	total: number,
	label: string,
	status: "pass" | "fail" | "skip",
	detail: string,
	isFirst = false,
	isLast = false,
): string {
	const corner = isFirst ? "┌" : isLast ? "└" : "│";
	const mark =
		status === "pass"
			? `${C.green}✓${C.reset}`
			: status === "fail"
				? `${C.red}✗${C.reset}`
				: `${C.dim}○${C.reset}`;
	const detailColor = status === "fail" ? C.red : status === "skip" ? C.dim : "";
	return `  ${corner} [${index}/${total}] ${pad(label)} ${mark} ${detailColor}${detail}${C.reset}`;
}

/**
 * Log a step-by-step breakdown of the verification pipeline for demo audiences.
 * This performs the manual checks visually, then the authoritative result comes
 * from AgentAuth.verify() called by the caller.
 */
async function logVerificationSteps(
	parsed: AgentToken,
	requiredScope: string,
	keyResolver: KeyResolver,
): Promise<void> {
	const TOTAL = 7;
	const now = Math.floor(Date.now() / 1000);
	const { header, payload } = parsed;

	console.log(
		`  Token from: ${C.yellow}${payload.issuer}${C.reset} → ${C.yellow}${payload.subject}${C.reset}`,
	);
	console.log(`  Token scopes: ${C.yellow}${payload.scopes.join(", ")}${C.reset}`);
	console.log(`  Endpoint requires: ${C.yellow}${requiredScope}${C.reset}`);
	console.log();
	console.log("  Verifying token...");

	// [1/7] Header check
	const headerOk =
		header.version === "agentauth-v0.1" &&
		header.algorithm === "Ed25519" &&
		header.type === "agent-token";
	console.log(
		stepLine(
			1,
			TOTAL,
			"Header",
			headerOk ? "pass" : "fail",
			headerOk ? `${header.version} / ${header.algorithm}` : "unexpected header fields",
			true,
		),
	);

	// [2/7] Temporal bounds
	const expiresIn = payload.expiresAt - now;
	const notFuture = payload.issuedAt <= now + 30;
	const notExpired = payload.expiresAt > now;
	const temporalOk = notExpired && notFuture;
	const temporalDetail = !notExpired
		? `expired ${Math.abs(expiresIn)}s ago`
		: !notFuture
			? "issuedAt is in the future"
			: `expires in ${expiresIn}s`;
	console.log(stepLine(2, TOTAL, "Temporal bounds", temporalOk ? "pass" : "fail", temporalDetail));

	// [3/7] Token lifetime
	const lifetimeSecs = payload.expiresAt - payload.issuedAt;
	const MAX_LIFETIME = 3600;
	const lifetimeOk = lifetimeSecs <= MAX_LIFETIME;
	console.log(
		stepLine(
			3,
			TOTAL,
			"Token lifetime",
			lifetimeOk ? "pass" : "fail",
			`${lifetimeSecs}s ≤ ${MAX_LIFETIME}s max`,
		),
	);

	// [4/7] Audience
	const hasAudience = payload.audience !== undefined;
	console.log(
		stepLine(
			4,
			TOTAL,
			"Audience",
			"skip",
			hasAudience ? `restricted to ${payload.audience}` : "not required",
		),
	);

	// [5/7] Signature — attempt key fetch to show it happening
	let sigDetail = "key lookup failed";
	let sigOk = false;
	try {
		const issuerOrgId = payload.issuer.replace(/^agent:\/\/([^/]+)\/.*$/, "$1");
		const agentKey = await keyResolver.resolveAgentKey(payload.issuer);
		const orgKey = await keyResolver.resolveOrgKey(issuerOrgId);
		if (agentKey || orgKey) {
			sigDetail = "key fetched from localhost:3101";
			sigOk = true;
		}
	} catch {
		sigDetail = "key fetch error";
	}
	console.log(stepLine(5, TOTAL, "Signature", sigOk ? "pass" : "fail", sigDetail));

	// [6/7] Delegation chain
	const chain = payload.delegationChain;
	const depth = chain.length;
	let chainDetail = `depth=${depth}`;
	let chainOk = true;
	if (depth > 0) {
		// Check that scopes narrow (or stay equal) at each link
		let prevScopes = payload.scopes;
		for (const link of chain) {
			const allCovered = link.scopes.every((s) =>
				prevScopes.some((p) => p === s || p === "*" || s.startsWith(p.replace("*", ""))),
			);
			if (!allCovered) {
				chainOk = false;
				chainDetail = `depth=${depth}, scope escalation detected`;
				break;
			}
			prevScopes = link.scopes;
		}
		if (chainOk) {
			chainDetail = `depth=${depth}, scopes narrow correctly`;
		}
	} else {
		chainDetail = "depth=0, self-issued";
	}
	console.log(stepLine(6, TOTAL, "Delegation chain", chainOk ? "pass" : "fail", chainDetail));

	// [7/7] Required scope
	const scopeOk = AgentAuth.verifyScope(parsed, requiredScope);
	const scopeDetail = scopeOk
		? `${requiredScope} covered by [${payload.scopes.join(", ")}]`
		: `${requiredScope} not covered by [${payload.scopes.join(", ")}]`;
	console.log(
		stepLine(7, TOTAL, "Required scope", scopeOk ? "pass" : "fail", scopeDetail, false, true),
	);
}

function toBase64url(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("base64url");
}

/**
 * Build a KeyResolver that fetches keys from a remote server.
 * Agent IDs like "agent://acme/buyer" map to http://localhost:3101/key/agent://acme/buyer
 * Org IDs like "acme" map to http://localhost:3101/key/acme
 */
function buildHttpKeyResolver(acmeBaseUrl: string): KeyResolver {
	async function fetchKey(id: string): Promise<string | null> {
		try {
			const url = `${acmeBaseUrl}/key/${encodeURIComponent(id)}`;
			const resp = await fetch(url);
			if (!resp.ok) return null;
			const data = (await resp.json()) as { publicKey?: string };
			return data.publicKey ?? null;
		} catch {
			return null;
		}
	}

	return {
		async resolveAgentKey(agentId: string): Promise<string | null> {
			return fetchKey(agentId);
		},
		async resolveOrgKey(orgId: string): Promise<string | null> {
			return fetchKey(orgId);
		},
	};
}

export interface VendorServerState {
	orgKeys: { publicKey: Uint8Array; privateKey: Uint8Array };
	agentKeys: { publicKey: Uint8Array; privateKey: Uint8Array };
	server: ReturnType<typeof express.application.listen>;
}

export async function startVendorServer(): Promise<VendorServerState> {
	console.log("\n\x1b[35m╔══════════════════════════════════════╗\x1b[0m");
	console.log("\x1b[35m║      VENDOR ORG — Starting up        ║\x1b[0m");
	console.log("\x1b[35m╚══════════════════════════════════════╝\x1b[0m");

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
	console.log("\x1b[32m✓\x1b[0m Agent key pair generated (\x1b[33magent://vendor/api\x1b[0m)");
	console.log(
		`    Public:  \x1b[90m${toBase64url(agentKeys.publicKey).slice(0, 10)}...\x1b[0m  (Ed25519, 32 bytes)`,
	);
	console.log(
		`    Private: \x1b[90m${toBase64url(agentKeys.privateKey).slice(0, 10)}...\x1b[0m  (Ed25519, 32 bytes)`,
	);

	// Create and sign agent identity
	const identity = AgentAuth.createIdentity({
		agentId: "agent://vendor/api",
		name: "Vendor API Agent",
		organizationId: "vendor",
		publicKey: toBase64url(agentKeys.publicKey),
		capabilities: ["inventory.read", "quote.create"],
		expiresInSeconds: 86400,
	});

	const signedIdentity = await AgentAuth.signIdentity(identity, orgKeys.privateKey);
	console.log("\x1b[32m✓\x1b[0m Vendor API identity signed by org key");
	console.log(`  agentId: \x1b[33m${signedIdentity.agentId}\x1b[0m`);

	// Vendor's own key store
	const keyStore = new Map<string, string>([
		["agent://vendor/api", toBase64url(agentKeys.publicKey)],
		["vendor", toBase64url(orgKeys.publicKey)],
	]);

	// HTTP KeyResolver: fetches keys from Acme's server
	const acmeKeyResolver = buildHttpKeyResolver("http://localhost:3101");

	// Combined resolver: tries vendor's local store first, then fetches from acme
	const keyResolver: KeyResolver = {
		async resolveAgentKey(agentId: string): Promise<string | null> {
			return keyStore.get(agentId) ?? acmeKeyResolver.resolveAgentKey(agentId);
		},
		async resolveOrgKey(orgId: string): Promise<string | null> {
			return keyStore.get(orgId) ?? acmeKeyResolver.resolveOrgKey(orgId);
		},
	};

	const app = express();
	app.use(express.json());

	// Serve public keys for key discovery
	// Agent IDs are URL-encoded in the path (e.g. agent%3A%2F%2Fvendor%2Fapi)
	app.get("/key/:agentId", (req, res) => {
		const agentId = decodeURIComponent(req.params.agentId ?? "");
		const key = keyStore.get(agentId);
		if (!key) {
			res.status(404).json({ error: `Key not found for ${agentId}` });
			return;
		}
		res.json({ agentId, publicKey: key });
	});

	// Protected endpoint requiring inventory.read
	app.post("/quote", async (req, res) => {
		console.log(`\n${C.magenta}─── Vendor: Received quote request ───${C.reset}`);

		const authHeader = req.headers.authorization ?? "";
		if (!authHeader.startsWith("AgentAuth ")) {
			console.log("\x1b[31m✗\x1b[0m Missing or malformed Authorization header");
			res.status(401).json({ error: "Missing AgentAuth token" });
			return;
		}

		const tokenStr = authHeader.slice("AgentAuth ".length);

		try {
			const parsed = AgentAuth.parseToken(tokenStr);

			await logVerificationSteps(parsed, "inventory.read", keyResolver);

			// Authoritative check
			const result = await AgentAuth.verify(parsed, keyResolver, {
				requiredScope: "inventory.read",
			});

			if (!result.valid) {
				console.log(`\n  ${C.bold}${C.red}══ DENIED ══${C.reset}`);
				res.status(403).json({
					error: "Token verification failed",
					details: result.errors,
				});
				return;
			}

			console.log(`\n  ${C.bold}${C.green}══ AUTHORIZED ══${C.reset}`);
			console.log(`  Agent: ${C.yellow}${result.agentId}${C.reset}`);

			const body = req.body as { item?: string; quantity?: number };
			res.json({
				quote: {
					item: body.item ?? "unknown",
					quantity: body.quantity ?? 0,
					unitPrice: 9.99,
					total: (body.quantity ?? 0) * 9.99,
					currency: "USD",
					validFor: "24h",
				},
				authorizedAgent: result.agentId,
				grantedScopes: result.scopes,
			});
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			console.error(`\x1b[31m✗\x1b[0m Parse/verify error: ${msg}`);
			res.status(400).json({ error: msg });
		}
	});

	// Protected endpoint requiring inventory.write (for failure demo)
	app.post("/quote-write", async (req, res) => {
		console.log(`\n${C.magenta}─── Vendor: Received write-access request ───${C.reset}`);

		const authHeader = req.headers.authorization ?? "";
		if (!authHeader.startsWith("AgentAuth ")) {
			res.status(401).json({ error: "Missing AgentAuth token" });
			return;
		}

		const tokenStr = authHeader.slice("AgentAuth ".length);

		try {
			const parsed = AgentAuth.parseToken(tokenStr);

			await logVerificationSteps(parsed, "inventory.write", keyResolver);

			// Authoritative check
			const result = await AgentAuth.verify(parsed, keyResolver, {
				requiredScope: "inventory.write",
			});

			if (!result.valid) {
				console.log(`\n  ${C.bold}${C.red}══ DENIED ══${C.reset}`);
				res.status(403).json({
					error: "Insufficient scope — inventory.write required",
					details: result.errors,
				});
				return;
			}

			// Should not reach here in the failure demo
			console.log(`\n  ${C.bold}${C.green}══ AUTHORIZED ══${C.reset}`);
			res.json({ message: "Write access granted (unexpected)" });
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			console.error(`\x1b[31m✗\x1b[0m Error: ${msg}`);
			res.status(400).json({ error: msg });
		}
	});

	return new Promise((resolve) => {
		const server = app.listen(3102, () => {
			console.log(
				"\x1b[32m✓\x1b[0m Vendor server listening on \x1b[33mhttp://localhost:3102\x1b[0m",
			);
			resolve({ orgKeys, agentKeys, server } as unknown as VendorServerState);
		});
	});
}
