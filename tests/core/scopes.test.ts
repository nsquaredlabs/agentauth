import { describe, expect, it } from "vitest";
import {
	isSubset,
	narrowScopes,
	parseScope,
	scopeMatches,
	validateScopes,
} from "../../src/core/scopes";

describe("parseScope", () => {
	it("parses a basic resource.action scope", () => {
		expect(parseScope("inventory.read")).toEqual({ resource: "inventory", action: "read" });
	});

	it("parses the global wildcard *", () => {
		expect(parseScope("*")).toEqual({ resource: "*", action: "*" });
	});

	it("parses a resource wildcard resource.*", () => {
		expect(parseScope("inventory.*")).toEqual({ resource: "inventory", action: "*" });
	});

	it("parses hyphenated segments", () => {
		expect(parseScope("order-items.read")).toEqual({ resource: "order-items", action: "read" });
	});

	it("throws on an empty string", () => {
		expect(() => parseScope("")).toThrow();
	});

	it("throws on a.b.c (three segments)", () => {
		expect(() => parseScope("a.b.c")).toThrow();
	});

	it("throws on uppercase resource", () => {
		expect(() => parseScope("Inventory.read")).toThrow();
	});

	it("throws on uppercase action", () => {
		expect(() => parseScope("inventory.Read")).toThrow();
	});

	it("throws on a scope starting with a digit", () => {
		expect(() => parseScope("1nventory.read")).toThrow();
	});
});

describe("scopeMatches", () => {
	it("exact match returns true", () => {
		expect(scopeMatches("inventory.read", "inventory.read")).toBe(true);
	});

	it("* matches any required scope", () => {
		expect(scopeMatches("*", "inventory.read")).toBe(true);
		expect(scopeMatches("*", "orders.write")).toBe(true);
		expect(scopeMatches("*", "*")).toBe(true);
	});

	it("resource.* matches resource.action", () => {
		expect(scopeMatches("inventory.*", "inventory.read")).toBe(true);
		expect(scopeMatches("inventory.*", "inventory.write")).toBe(true);
	});

	it("resource.* matches resource.*", () => {
		expect(scopeMatches("inventory.*", "inventory.*")).toBe(true);
	});

	it("does not match different resources", () => {
		expect(scopeMatches("orders.read", "inventory.read")).toBe(false);
		expect(scopeMatches("inventory.*", "orders.read")).toBe(false);
	});

	it("specific scope does NOT cover a wildcard required scope", () => {
		expect(scopeMatches("inventory.read", "inventory.*")).toBe(false);
	});

	it("specific scope does not match a different action", () => {
		expect(scopeMatches("inventory.read", "inventory.write")).toBe(false);
	});
});

describe("isSubset", () => {
	it("exact subset returns true", () => {
		expect(isSubset(["inventory.read"], ["inventory.read", "orders.write"])).toBe(true);
	});

	it("wildcard parent covers children", () => {
		expect(isSubset(["inventory.read", "inventory.write"], ["inventory.*"])).toBe(true);
	});

	it("global wildcard parent covers all children", () => {
		expect(isSubset(["inventory.read", "orders.delete"], ["*"])).toBe(true);
	});

	it("not a subset returns false", () => {
		expect(isSubset(["orders.write"], ["inventory.read"])).toBe(false);
	});

	it("empty childScopes is always a valid subset", () => {
		expect(isSubset([], ["inventory.*"])).toBe(true);
		expect(isSubset([], [])).toBe(true);
	});

	it("non-empty child with empty parent returns false", () => {
		expect(isSubset(["inventory.read"], [])).toBe(false);
	});
});

describe("validateScopes", () => {
	it("accepts valid scopes", () => {
		expect(validateScopes(["inventory.read", "orders.write", "*", "items.*"])).toBe(true);
	});

	it("accepts hyphenated segments", () => {
		expect(validateScopes(["order-items.read"])).toBe(true);
	});

	it("rejects uppercase letters", () => {
		expect(validateScopes(["Inventory.read"])).toBe(false);
	});

	it("rejects scopes with spaces", () => {
		expect(validateScopes(["inventory read"])).toBe(false);
	});

	it("rejects empty strings", () => {
		expect(validateScopes([""])).toBe(false);
	});

	it("rejects three-part scopes", () => {
		expect(validateScopes(["a.b.c"])).toBe(false);
	});

	it("returns true for an empty array", () => {
		expect(validateScopes([])).toBe(true);
	});
});

describe("narrowScopes", () => {
	it("full overlap returns all requested scopes", () => {
		expect(
			narrowScopes(["inventory.read", "inventory.write"], ["inventory.read", "inventory.write"]),
		).toEqual(["inventory.read", "inventory.write"]);
	});

	it("partial overlap returns only covered scopes", () => {
		expect(narrowScopes(["inventory.*"], ["inventory.read", "orders.write"])).toEqual([
			"inventory.read",
		]);
	});

	it("no overlap returns empty array", () => {
		expect(narrowScopes(["orders.read"], ["inventory.read"])).toEqual([]);
	});

	it("wildcard parent covers all requested scopes", () => {
		expect(narrowScopes(["*"], ["inventory.read", "orders.write", "items.delete"])).toEqual([
			"inventory.read",
			"orders.write",
			"items.delete",
		]);
	});

	it("empty requestedScopes returns empty array", () => {
		expect(narrowScopes(["inventory.*"], [])).toEqual([]);
	});
});
