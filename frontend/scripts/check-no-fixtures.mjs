// Fails if dashboard source contains hard-coded result data instead of API data.
// Heuristics: sample/fixture/mock identifiers, data-pack letter IDs, literal accuracy or cost figures.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const banned = [
  /\b(mockData|sampleData|fixtures?|dummyData|fakeData)\b/i,
  /\bDOC-\d{3}\b/,
  /\bTEST-(?:CLM|MBR)-\d+/,
  /\b\d{1,2}\/12\b/, // "12/12"-style accuracy literals
  /\$0\.0\d{3,}/, // literal dollar costs
];
const findings = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path);
    else if (/\.(tsx?|css)$/.test(name)) {
      readFileSync(path, "utf8").split("\n").forEach((line, i) => {
        for (const re of banned) if (re.test(line)) findings.push(`${path}:${i + 1} matches ${re}`);
      });
    }
  }
};
walk("src");
if (findings.length) {
  console.error(findings.join("\n"));
  process.exit(1);
}
console.log("no hard-coded fixture data found in src/");
