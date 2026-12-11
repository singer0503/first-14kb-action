/**
 * GitHub Action entrypoint (node20, zero runtime dependencies).
 */
import fs from 'node:fs';
import {
  DEFAULT_ENDPOINT,
  DEFAULT_TIMEOUT_MS,
  checkFirst14kb,
  escapeWorkflowCommandData,
  evaluatePolicy,
  extractOutputs,
  formatGithubOutput,
  formatReportMarkdown,
  upsertPrComment,
} from './core.mjs';

function getInput(name, defaultValue = '') {
  const upper = name.toUpperCase();
  const raw =
    process.env[`INPUT_${upper}`] ??
    process.env[`INPUT_${upper.replace(/-/g, '_')}`] ??
    '';
  const trimmed = raw.trim();
  return trimmed || defaultValue;
}

function parseBool(value, defaultValue = true) {
  if (!value) return defaultValue;
  const lower = value.trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(lower)) return true;
  if (['false', '0', 'no', 'off'].includes(lower)) return false;
  return defaultValue;
}

function emitAnnotation(level, message) {
  const safe = escapeWorkflowCommandData(message);
  process.stdout.write(`::${level}::${safe}\n`);
}

function detectPrNumber() {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!eventPath || !fs.existsSync(eventPath)) return null;
  try {
    const payload = JSON.parse(fs.readFileSync(eventPath, 'utf8'));
    if (typeof payload?.pull_request?.number === 'number') {
      return payload.pull_request.number;
    }
    if (payload?.issue?.pull_request && typeof payload?.issue?.number === 'number') {
      return payload.issue.number;
    }
  } catch {
    return null;
  }
  return null;
}

async function run() {
  const url = getInput('url');
  const endpoint = getInput('endpoint', DEFAULT_ENDPOINT);
  const failOn = getInput('fail-on', 'fail');
  const commentPr = parseBool(getInput('comment-pr', 'true'), true);
  const githubToken = getInput('github-token', process.env.GITHUB_TOKEN || '');
  const followSuggestedDomain = parseBool(getInput('follow-suggested-domain', 'true'), true);
  const timeoutMsRaw = Number(getInput('timeout-ms', String(DEFAULT_TIMEOUT_MS)));
  const timeoutMs = Number.isFinite(timeoutMsRaw) && timeoutMsRaw > 0 ? timeoutMsRaw : DEFAULT_TIMEOUT_MS;

  const result = await checkFirst14kb({
    url,
    endpoint,
    followSuggestedDomain,
    timeoutMs,
  });

  const markdown = formatReportMarkdown(result);
  const outputs = extractOutputs(result);
  const policy = evaluatePolicy(result, failOn);

  // Write GITHUB_OUTPUT (newline-safe heredoc format)
  const outputPath = process.env.GITHUB_OUTPUT;
  if (outputPath) {
    fs.appendFileSync(outputPath, formatGithubOutput(outputs), 'utf8');
  }

  // Write GITHUB_STEP_SUMMARY
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    fs.appendFileSync(summaryPath, `${markdown}\n`, 'utf8');
  }

  // Print concise log summary
  process.stdout.write(`${markdown}\n`);

  // Upsert PR comment when running on a pull request
  if (commentPr) {
    const prNumber = detectPrNumber();
    const repository = process.env.GITHUB_REPOSITORY || '';
    const [owner, repo] = repository.split('/');
    if (prNumber && owner && repo && githubToken) {
      try {
        const commentRes = await upsertPrComment({
          token: githubToken,
          owner,
          repo,
          prNumber,
          body: markdown,
          apiBaseUrl: process.env.GITHUB_API_URL || 'https://api.github.com',
        });
        emitAnnotation(
          'notice',
          `PR #${prNumber} comment ${commentRes.action} (id ${commentRes.commentId}).`
        );
      } catch (err) {
        emitAnnotation(
          'warning',
          `Unable to upsert PR #${prNumber} comment (check pull-requests: write permission): ${err?.message || String(err)}`
        );
      }
    }
  }

  emitAnnotation(policy.annotationLevel, policy.reason);

  if (policy.shouldFail) {
    process.exitCode = 1;
  }
}

run().catch((err) => {
  emitAnnotation('error', `Unhandled first-14kb-action error: ${err?.message || String(err)}`);
  process.exitCode = 1;
});
