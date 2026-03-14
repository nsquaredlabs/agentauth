/**
 * Scope parsing and validation for AgentAuth.
 *
 * Scopes follow the `{resource}.{action}` pattern.
 * Special forms:
 *  - `*`           — matches everything
 *  - `resource.*`  — matches all actions on a resource
 *  - `resource.action` — matches exactly one action on a resource
 */

const SEGMENT_RE = /^[a-z][a-z0-9-]*$/;

/**
 * Parses a scope string into its resource and action components.
 *
 * @example
 * parseScope("inventory.read")  // => { resource: "inventory", action: "read" }
 * parseScope("inventory.*")     // => { resource: "inventory", action: "*" }
 * parseScope("*")               // => { resource: "*", action: "*" }
 *
 * @throws {Error} If the scope string is not a valid format.
 */
export function parseScope(scope: string): { resource: string; action: string } {
	if (scope === "*") {
		return { resource: "*", action: "*" };
	}

	const parts = scope.split(".");

	if (parts.length !== 2) {
		throw new Error(
			`Invalid scope format: "${scope}". Expected "*", "resource.*", or "resource.action".`,
		);
	}

	const [resource, action] = parts as [string, string];

	if (!SEGMENT_RE.test(resource)) {
		throw new Error(`Invalid scope resource segment: "${resource}". Must match [a-z][a-z0-9-]*.`);
	}

	if (action !== "*" && !SEGMENT_RE.test(action)) {
		throw new Error(
			`Invalid scope action segment: "${action}". Must be "*" or match [a-z][a-z0-9-]*.`,
		);
	}

	return { resource, action };
}

/**
 * Determines whether `scope` satisfies `required`.
 *
 * Rules:
 * - `*` satisfies any required scope.
 * - `resource.*` satisfies `resource.action` for any action, and `resource.*`.
 * - `resource.action` satisfies only exactly `resource.action`.
 * - A specific scope does NOT satisfy a wildcard required scope (e.g.
 *   `resource.read` does not satisfy `resource.*`).
 *
 * @example
 * scopeMatches("*", "inventory.read")       // => true
 * scopeMatches("inventory.*", "inventory.read") // => true
 * scopeMatches("inventory.read", "inventory.*") // => false
 * scopeMatches("inventory.read", "inventory.read") // => true
 */
export function scopeMatches(scope: string, required: string): boolean {
	if (scope === "*") {
		return true;
	}

	const parsedScope = parseScope(scope);
	const parsedRequired = parseScope(required);

	if (parsedScope.resource !== parsedRequired.resource) {
		return false;
	}

	if (parsedScope.action === "*") {
		// resource.* covers resource.action and resource.*
		return true;
	}

	// resource.action covers only exactly resource.action (not resource.*)
	return parsedScope.action === parsedRequired.action;
}

/**
 * Checks whether every scope in `childScopes` is satisfied by at least one
 * scope in `parentScopes`.
 *
 * An empty `childScopes` array is always a valid subset.
 *
 * @example
 * isSubset(["inventory.read"], ["inventory.*"])   // => true
 * isSubset(["inventory.read"], ["orders.write"])  // => false
 * isSubset([], ["inventory.*"])                   // => true
 */
export function isSubset(childScopes: string[], parentScopes: string[]): boolean {
	return childScopes.every((child) => parentScopes.some((parent) => scopeMatches(parent, child)));
}

/**
 * Validates that all scopes in the array conform to the allowed format.
 *
 * Valid scopes are: `*`, `resource.*`, or `resource.action` where resource
 * and action are `[a-z][a-z0-9-]*`.
 *
 * @example
 * validateScopes(["inventory.read", "*"])  // => true
 * validateScopes(["Inventory.Read"])       // => false
 */
export function validateScopes(scopes: string[]): boolean {
	return scopes.every((scope) => {
		try {
			parseScope(scope);
			return true;
		} catch {
			return false;
		}
	});
}

/**
 * Returns the subset of `requestedScopes` that are covered by `parentScopes`.
 *
 * Useful during delegation to compute the effective scopes granted.
 *
 * @example
 * narrowScopes(["inventory.*"], ["inventory.read", "orders.write"])
 * // => ["inventory.read"]
 */
export function narrowScopes(parentScopes: string[], requestedScopes: string[]): string[] {
	return requestedScopes.filter((requested) =>
		parentScopes.some((parent) => scopeMatches(parent, requested)),
	);
}
