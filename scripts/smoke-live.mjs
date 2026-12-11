#!/usr/bin/env node
/**
 * Live smoke test against https://secu.tools/api/first-14kb for secu.tools.
 * Proves zero-dependency compatibility with the live production API contract.
 */
import {
  DEFAULT_ENDPOINT,
  checkFirst14kb,
  evaluatePolicy,
  extractOutputs,
  formatReportMarkdown,
} from '../src/core.mjs';

const target = process.argv[2] || 'secu.tools';

const result = await checkFirst14kb({
  url: target,
  endpoint: DEFAULT_ENDPOINT,
  followSuggestedDomain: true,
  timeoutMs: 15_000,
});

if (!result.ok) {
  console.error(`Smoke check failed (${result.code}): ${result.error}`);
  process.exit(1);
}

const outputs = extractOutputs(result);
const policy = evaluatePolicy(result, 'fail');
const markdown = formatReportMarkdown(result);

console.log('=== Parsed Outputs ===');
console.log(JSON.stringify(outputs, null, 2));
console.log('\n=== Policy (fail-on: fail) ===');
console.log(JSON.stringify(policy, null, 2));
console.log('\n=== Formatted Markdown ===');
console.log(markdown);

if (policy.shouldFail) {
  process.exit(1);
}
