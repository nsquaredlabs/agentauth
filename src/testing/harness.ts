import { expect } from "vitest";
import { generateKeyPair } from "../core/crypto.js";
import { base64urlEncode } from "../core/crypto.js";
import { delegateToken } from "../core/delegation.js";
import { createIdentity, signIdentity } from "../core/identity.js";
import { createToken } from "../core/token.js";
import { verify } from "../core/verify.js";
import type { AgentToken, KeyResolver, VerificationResult } from "../types.js";

export interface ScenarioSetup {
	organizations: { id: string; name: string }[];
	agents: { id: string; org: string; capabilities: string[] }[];
}

export interface ScenarioStep {
	action: "issue_token" | "delegate_token" | "verify_token";
	// For issue_token:
	issuer?: string;
	subject?: string;
	scopes?: string[];
	token_var?: string;
	// For delegate_token:
	source_token?: string;
	delegator?: string;
	delegate?: string;
	// For verify_token:
	token?: string;
	presenter?: string;
	required_scope?: string;
	// Expected outcome:
	expect: "success" | { valid: boolean; delegationDepth?: number; error?: string };
}

export interface Scenario {
	name: string;
	description: string;
	setup: ScenarioSetup;
	steps: ScenarioStep[];
}

interface HarnessState {
	orgKeys: Map<string, { publicKey: Uint8Array; privateKey: Uint8Array }>;
	agentKeys: Map<string, { publicKey: Uint8Array; privateKey: Uint8Array }>;
	keyResolver: KeyResolver;
	tokens: Map<string, AgentToken>;
}

async function buildState(setup: ScenarioSetup): Promise<HarnessState> {
	const orgKeys = new Map<string, { publicKey: Uint8Array; privateKey: Uint8Array }>();
	const agentKeys = new Map<string, { publicKey: Uint8Array; privateKey: Uint8Array }>();
	const agentPublicKeys = new Map<string, string>(); // agentId -> base64url pubkey

	// Generate org key pairs
	for (const org of setup.organizations) {
		const kp = await generateKeyPair();
		orgKeys.set(org.id, kp);
	}

	// Generate agent key pairs and create signed identities
	for (const agent of setup.agents) {
		const kp = await generateKeyPair();
		agentKeys.set(agent.id, kp);
		const pubKeyB64 = base64urlEncode(kp.publicKey);
		agentPublicKeys.set(agent.id, pubKeyB64);

		// Create and sign the identity
		const identity = createIdentity({
			agentId: agent.id,
			name: agent.id,
			organizationId: agent.org,
			publicKey: pubKeyB64,
			capabilities: agent.capabilities,
		});

		const orgKp = orgKeys.get(agent.org);
		if (!orgKp) {
			throw new Error(`Organization "${agent.org}" not found in setup`);
		}
		await signIdentity(identity, orgKp.privateKey);
	}

	const keyResolver: KeyResolver = {
		async resolveAgentKey(agentId: string): Promise<string | null> {
			return agentPublicKeys.get(agentId) ?? null;
		},
		async resolveOrgKey(orgId: string): Promise<string | null> {
			const kp = orgKeys.get(orgId);
			return kp ? base64urlEncode(kp.publicKey) : null;
		},
	};

	return {
		orgKeys,
		agentKeys,
		keyResolver,
		tokens: new Map(),
	};
}

function getExpectation(step: ScenarioStep): {
	valid: boolean;
	delegationDepth?: number;
	error?: string;
} {
	if (step.expect === "success") {
		return { valid: true };
	}
	return step.expect;
}

/**
 * Runs a scenario end-to-end. Each step is executed in order.
 * Tokens are stored in a map by their `token_var` name (defaulting to "last").
 *
 * @param scenario - The scenario to run.
 */
export async function runScenario(scenario: Scenario): Promise<void> {
	const state = await buildState(scenario.setup);
	let lastToken: AgentToken | null = null;

	for (let stepIdx = 0; stepIdx < scenario.steps.length; stepIdx++) {
		const step = scenario.steps[stepIdx];
		if (!step) continue;

		if (step.action === "issue_token") {
			const issuerAgentId = step.issuer;
			const subjectAgentId = step.subject;
			const scopes = step.scopes ?? [];

			if (!issuerAgentId) throw new Error(`Step ${stepIdx}: issue_token requires issuer`);
			if (!subjectAgentId) throw new Error(`Step ${stepIdx}: issue_token requires subject`);

			// Issuer may be an agent or an org root. Try agent key first.
			let issuerPrivateKey = state.agentKeys.get(issuerAgentId)?.privateKey;
			if (!issuerPrivateKey) {
				issuerPrivateKey = state.orgKeys.get(issuerAgentId)?.privateKey;
			}
			if (!issuerPrivateKey) {
				throw new Error(`Step ${stepIdx}: No private key found for issuer "${issuerAgentId}"`);
			}

			const token = await createToken({
				issuer: issuerAgentId,
				subject: subjectAgentId,
				scopes,
				issuerPrivateKey,
			});

			const varName = step.token_var ?? "last";
			state.tokens.set(varName, token);
			lastToken = token;
		} else if (step.action === "delegate_token") {
			const sourceTokenVar = step.source_token ?? "last";
			const sourceToken = state.tokens.get(sourceTokenVar) ?? lastToken;

			if (!sourceToken) throw new Error(`Step ${stepIdx}: No source token found for delegation`);
			if (!step.delegate) throw new Error(`Step ${stepIdx}: delegate_token requires delegate`);
			if (!step.scopes) throw new Error(`Step ${stepIdx}: delegate_token requires scopes`);

			// The delegator is the current subject of the source token
			const delegatorId = sourceToken.payload.subject;
			const delegatorPrivateKey = state.agentKeys.get(delegatorId)?.privateKey;
			if (!delegatorPrivateKey) {
				throw new Error(`Step ${stepIdx}: No private key found for delegator "${delegatorId}"`);
			}

			const delegated = await delegateToken(
				sourceToken,
				step.delegate,
				step.scopes,
				delegatorPrivateKey,
			);

			const varName = step.token_var ?? "last";
			state.tokens.set(varName, delegated);
			lastToken = delegated;
		} else if (step.action === "verify_token") {
			const tokenVar = step.token ?? "last";
			const tokenToVerify = state.tokens.get(tokenVar) ?? lastToken;

			if (!tokenToVerify) throw new Error(`Step ${stepIdx}: No token found to verify`);

			const expected = getExpectation(step);

			let result: VerificationResult;
			try {
				result = await verify(tokenToVerify, state.keyResolver, {
					requiredScope: step.required_scope,
				});
			} catch (err) {
				if (!expected.valid) {
					// Threw an error and we expected invalid — pass
					return;
				}
				throw err;
			}

			expect(
				result.valid,
				`Step ${stepIdx} (verify_token): expected valid=${expected.valid}, errors=${JSON.stringify(result.errors)}`,
			).toBe(expected.valid);

			if (expected.delegationDepth !== undefined) {
				expect(
					result.delegationDepth,
					`Step ${stepIdx}: expected delegationDepth=${expected.delegationDepth}`,
				).toBe(expected.delegationDepth);
			}

			if (expected.error !== undefined && !result.valid) {
				const hasError = result.errors.some(
					(e) => e.code === expected.error || e.message.includes(expected.error as string),
				);
				expect(
					hasError,
					`Step ${stepIdx}: expected error code/message "${expected.error}" in errors: ${JSON.stringify(result.errors)}`,
				).toBe(true);
			}
		}
	}
}
