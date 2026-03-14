import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { isSubset, narrowScopes, scopeMatches } from "../../src/core/scopes";

/**
 * Arbitrary for valid lowercase scope segment: [a-z][a-z0-9-]*
 */
const segmentArb = fc
	.tuple(
		fc.constantFrom(...("abcdefghijklmnopqrstuvwxyz".split("") as string[])),
		fc.stringOf(
			fc.constantFrom(...("abcdefghijklmnopqrstuvwxyz0123456789-".split("") as string[])),
			{ minLength: 0, maxLength: 8 },
		),
	)
	.map(([first, rest]) => first + rest);

/** Arbitrary for a concrete (non-wildcard) scope like resource.action */
const concreteScopeArb = fc
	.tuple(segmentArb, segmentArb)
	.map(([resource, action]) => `${resource}.${action}`);

/** Arbitrary for a resource wildcard scope like resource.* */
const resourceWildcardArb = segmentArb.map((resource) => `${resource}.*`);

/** Arbitrary for any valid scope string */
const anyScopeArb = fc.oneof(concreteScopeArb, resourceWildcardArb, fc.constant("*"));

/** Arbitrary for a non-empty array of valid scopes */
const scopeArrayArb = fc.array(anyScopeArb, { minLength: 1, maxLength: 6 });

describe("scopes property tests", () => {
	it("isSubset(child, parent) where child ⊆ parent always returns true", () => {
		fc.assert(
			fc.property(scopeArrayArb, (parentScopes) => {
				// Pick a non-empty subset of the parent scopes array
				const childScopes = parentScopes.slice(0, Math.ceil(parentScopes.length / 2));
				// Every child scope is literally present in parent, so isSubset must be true
				return isSubset(childScopes, parentScopes);
			}),
			{ numRuns: 1000 },
		);
	});

	it("isSubset is reflexive: isSubset(scopes, scopes) === true", () => {
		fc.assert(
			fc.property(scopeArrayArb, (scopes) => {
				return isSubset(scopes, scopes);
			}),
			{ numRuns: 1000 },
		);
	});

	it("narrowScopes result is always a subset of parentScopes", () => {
		fc.assert(
			fc.property(scopeArrayArb, scopeArrayArb, (parentScopes, requestedScopes) => {
				const narrowed = narrowScopes(parentScopes, requestedScopes);
				return isSubset(narrowed, parentScopes);
			}),
			{ numRuns: 1000 },
		);
	});

	it("narrowScopes result is always a subset of requestedScopes (by content)", () => {
		fc.assert(
			fc.property(scopeArrayArb, scopeArrayArb, (parentScopes, requestedScopes) => {
				const narrowed = narrowScopes(parentScopes, requestedScopes);
				// Every element in narrowed must appear in requestedScopes
				return narrowed.every((s) => requestedScopes.includes(s));
			}),
			{ numRuns: 1000 },
		);
	});

	it("scopeMatches is reflexive for concrete scopes", () => {
		fc.assert(
			fc.property(concreteScopeArb, (scope) => {
				return scopeMatches(scope, scope);
			}),
			{ numRuns: 1000 },
		);
	});

	it("* always satisfies any valid scope", () => {
		fc.assert(
			fc.property(anyScopeArb, (required) => {
				return scopeMatches("*", required);
			}),
			{ numRuns: 1000 },
		);
	});

	it("resource.* satisfies any concrete scope with the same resource", () => {
		fc.assert(
			fc.property(segmentArb, segmentArb, (resource, action) => {
				const wildcard = `${resource}.*`;
				const concrete = `${resource}.${action}`;
				return scopeMatches(wildcard, concrete);
			}),
			{ numRuns: 1000 },
		);
	});
});
