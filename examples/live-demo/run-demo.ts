/**
 * AgentAuth Live Demo Orchestrator
 *
 * Starts Acme (port 3101) and Vendor (port 3102) servers, runs a successful
 * cross-org agent auth flow, then a failing flow (scope mismatch), and shuts down.
 *
 * Usage:
 *   npx tsx examples/live-demo/run-demo.ts
 */

import { startAcmeServer } from "./acme-server.js";
import { startVendorServer } from "./vendor-server.js";

function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

async function main() {
	console.log("\n\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m");
	console.log("\x1b[1m\x1b[37m       AgentAuth Live Cross-Org Demo                \x1b[0m");
	console.log("\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m\n");

	// Start both servers concurrently
	const [acme, vendor] = await Promise.all([startAcmeServer(), startVendorServer()]);

	// Give servers a moment to fully initialize
	await sleep(100);

	console.log("\n\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m");
	console.log("\x1b[1m\x1b[32m  SCENARIO 1: Successful cross-org auth flow        \x1b[0m");
	console.log("\x1b[37m  Acme buyer requests a quote (inventory.read ✓)     \x1b[0m");
	console.log("\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m");

	try {
		const resp1 = await fetch("http://localhost:3101/request-quote");
		const data1 = await resp1.json();

		if (resp1.ok) {
			console.log("\n\x1b[1m\x1b[32m✓ SCENARIO 1 PASSED — Quote received!\x1b[0m");
			console.log("  Quote details:");
			const quote = (data1 as { vendorResponse?: { quote?: Record<string, unknown> } })
				.vendorResponse?.quote;
			if (quote) {
				for (const [k, v] of Object.entries(quote)) {
					console.log(`    \x1b[33m${k}\x1b[0m: ${v}`);
				}
			}
		} else {
			console.log(`\n\x1b[31m✗ SCENARIO 1 FAILED — status ${resp1.status}\x1b[0m`);
			console.log(JSON.stringify(data1, null, 2));
		}
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err);
		console.error(`\x1b[31m✗ SCENARIO 1 ERROR: ${msg}\x1b[0m`);
	}

	await sleep(200);

	console.log("\n\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m");
	console.log("\x1b[1m\x1b[33m  SCENARIO 2: Failing flow — scope mismatch         \x1b[0m");
	console.log("\x1b[37m  Acme sends read-only token to write endpoint       \x1b[0m");
	console.log("\x1b[37m  Expected: 403 Forbidden                            \x1b[0m");
	console.log("\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m");

	try {
		const resp2 = await fetch("http://localhost:3101/request-quote-write");
		const data2 = await resp2.json();

		if (resp2.status === 403) {
			console.log("\n\x1b[1m\x1b[32m✓ SCENARIO 2 PASSED — Correctly rejected with 403!\x1b[0m");
			const vendorResp = (data2 as { vendorResponse?: { error?: string } }).vendorResponse;
			if (vendorResp?.error) {
				console.log(`  Error: \x1b[31m${vendorResp.error}\x1b[0m`);
			}
		} else {
			console.log(
				`\n\x1b[31m✗ SCENARIO 2 UNEXPECTED — status ${resp2.status} (expected 403)\x1b[0m`,
			);
			console.log(JSON.stringify(data2, null, 2));
		}
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err);
		console.error(`\x1b[31m✗ SCENARIO 2 ERROR: ${msg}\x1b[0m`);
	}

	await sleep(100);

	// Shutdown
	console.log("\n\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m");
	console.log("\x1b[37m  Shutting down servers...                          \x1b[0m");
	console.log("\x1b[1m\x1b[37m════════════════════════════════════════════════════\x1b[0m\n");

	await Promise.all([
		new Promise<void>((resolve, reject) =>
			acme.server.close((err) => (err ? reject(err) : resolve())),
		),
		new Promise<void>((resolve, reject) =>
			vendor.server.close((err) => (err ? reject(err) : resolve())),
		),
	]);

	console.log("\x1b[32m✓\x1b[0m Acme server stopped");
	console.log("\x1b[32m✓\x1b[0m Vendor server stopped");
	console.log("\n\x1b[1m\x1b[32mDemo complete.\x1b[0m\n");
	process.exit(0);
}

main().catch((err) => {
	console.error("\x1b[31mFatal error:\x1b[0m", err);
	process.exit(1);
});
