import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "vitest";
import { parse as parseYaml } from "yaml";
import type { Scenario } from "../../src/testing/harness.js";
import { runScenario } from "../../src/testing/harness.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const scenariosDir = join(__dirname, "../../src/testing/scenarios");

function loadScenario(filename: string): Scenario {
	const raw = readFileSync(join(scenariosDir, filename), "utf8");
	return parseYaml(raw) as Scenario;
}

const scenarioFiles = [
	"basic-same-org.yaml",
	"basic-cross-org.yaml",
	"delegation-3-deep.yaml",
	"delegation-max-depth.yaml",
	"delegation-exceed-depth.yaml",
];

describe("Scenario tests", () => {
	for (const file of scenarioFiles) {
		const scenario = loadScenario(file);
		it(scenario.name, async () => {
			await runScenario(scenario);
		});
	}
});
