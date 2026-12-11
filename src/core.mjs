/**
 * Zero-dependency core logic for first-14kb-action.
 * Targets the live secu.tools First 14 KiB API (GET /api/first-14kb?domain=<host>).
 */
import crypto from 'node:crypto';

export const COMMENT_MARKER = '<!-- secu-tools-first-14kb -->';
export const DEFAULT_ENDPOINT = 'https://secu.tools/api/first-14kb';
export const DEFAULT_TIMEOUT_MS = 15_000;
export const ACTION_USER_AGENT =
  'first-14kb-action/1.0 (+https://github.com/singer0503/first-14kb-action)';

const BLOCKED_EXACT_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'broadcasthost',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const BLOCKED_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.home.arpa',
  '.arpa',
  '.lan',
  '.corp',
  '.home',
  '.intranet',
];

/**
 * Verified secu.tools /fix/... guides mapped to live /api/first-14kb finding & error codes.
 */
export const FIX_GUIDE_BY_CODE = Object.freeze({
  canonical_missing: {
    label: 'Canonical tag guide',
    url: 'https://secu.tools/fix/canonical-tag-mismatch-trailing-slash',
  },
  canonical_in_body: {
    label: 'Canonical tag guide',
    url: 'https://secu.tools/fix/canonical-tag-mismatch-trailing-slash',
  },
  canonical_beyond_14kb: {
    label: 'Canonical tag guide',
    url: 'https://secu.tools/fix/canonical-tag-mismatch-trailing-slash',
  },
  http_status: {
    label: 'Soft 404 & HTTP status fix',
    url: 'https://secu.tools/fix/soft-404-error-fix',
  },
  h1_missing: {
    label: 'Soft 404 & missing content fix',
    url: 'https://secu.tools/fix/soft-404-error-fix',
  },
  main_text_missing: {
    label: 'Soft 404 & missing content fix',
    url: 'https://secu.tools/fix/soft-404-error-fix',
  },
  CROSS_ORIGIN_REDIRECT: {
    label: 'www / apex 301 redirect guide',
    url: 'https://secu.tools/fix/www-to-non-www-301-redirect-cloudflare',
  },
  TOO_MANY_REDIRECTS: {
    label: 'Redirect loop fix',
    url: 'https://secu.tools/fix/http-to-https-redirect-loop',
  },
  TLS_FAILED: {
    label: 'TLS 1.3 setup guide',
    url: 'https://secu.tools/fix/tls-1-3-nginx-cloudflare-setup',
  },
});

export function buildReportUrl(domain) {
  if (!domain) return 'https://secu.tools/tools/first-14kb';
  return `https://secu.tools/tools/first-14kb?domain=${encodeURIComponent(domain)}`;
}

/**
 * Normalize a user-supplied URL or bare hostname into the bare public FQDN
 * expected by GET /api/first-14kb?domain=<host>.
 */
export function normalizeDomain(rawInput) {
  const trimmed = String(rawInput ?? '').trim();
  if (!trimmed) {
    return { ok: false, code: 'EMPTY_INPUT', error: 'Input "url" must not be empty.' };
  }
  if (/[\s\u0000-\u001f\u007f]/.test(trimmed)) {
    return {
      ok: false,
      code: 'INVALID_URL',
      error: 'Input "url" must not contain whitespace or control characters.',
    };
  }

  let prepared = trimmed;
  if (!/^https?:\/\//i.test(trimmed)) {
    const schemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    if (schemeMatch) {
      return {
        ok: false,
        code: 'INVALID_SCHEME',
        error: `Unsupported protocol "${schemeMatch[1].toLowerCase()}:". Only http:// and https:// are supported.`,
      };
    }
    const authority = trimmed.split(/[/?#]/, 1)[0];
    if (authority.startsWith('[') || authority.split(':').length - 1 > 1) {
      return {
        ok: false,
        code: 'RAW_IP_NOT_ALLOWED',
        error: 'Raw IPv6 literals are not supported. Provide a public domain name.',
      };
    }
    if (authority.includes(':') && !/^[a-z0-9.-]+:\d+$/i.test(authority)) {
      return {
        ok: false,
        code: 'INVALID_SCHEME',
        error: 'Malformed URL or unsupported protocol. Provide a domain or https:// URL.',
      };
    }
    prepared = `https://${trimmed}`;
  }

  let parsed;
  try {
    parsed = new URL(prepared);
  } catch {
    return { ok: false, code: 'INVALID_URL', error: `Invalid URL or hostname: "${trimmed}".` };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ok: false,
      code: 'INVALID_SCHEME',
      error: `Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.`,
    };
  }
  if (parsed.username || parsed.password) {
    return {
      ok: false,
      code: 'CREDENTIALS_NOT_ALLOWED',
      error: 'Embedded credentials in URLs are not allowed.',
    };
  }
  if (parsed.port) {
    const allowedPort =
      (parsed.protocol === 'http:' && parsed.port === '80') ||
      (parsed.protocol === 'https:' && parsed.port === '443');
    if (!allowedPort) {
      return {
        ok: false,
        code: 'PORT_NOT_ALLOWED',
        error: `Non-standard port ":${parsed.port}" is not supported by /api/first-14kb.`,
      };
    }
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || hostname.length > 253) {
    return { ok: false, code: 'INVALID_HOSTNAME', error: 'Invalid or empty hostname.' };
  }

  if (
    BLOCKED_EXACT_HOSTS.has(hostname) ||
    BLOCKED_HOST_SUFFIXES.some((suffix) => hostname.endsWith(suffix))
  ) {
    return {
      ok: false,
      code: 'LOCAL_OR_INTERNAL_HOST',
      error: `Host "${hostname}" is local or internal and cannot be probed.`,
    };
  }

  if (
    hostname.includes(':') ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) ||
    /^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$/.test(hostname)
  ) {
    return {
      ok: false,
      code: 'RAW_IP_NOT_ALLOWED',
      error: 'Raw IP addresses are not supported. Provide a public domain name.',
    };
  }

  const labels = hostname.split('.');
  if (labels.length < 2) {
    return {
      ok: false,
      code: 'SINGLE_LABEL_HOST',
      error: `Single-label hostname "${hostname}" is not a public domain.`,
    };
  }

  const labelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (labels.some((label) => !labelRe.test(label))) {
    return {
      ok: false,
      code: 'INVALID_HOSTNAME',
      error: `Hostname "${hostname}" contains invalid DNS label characters.`,
    };
  }

  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) {
    return { ok: false, code: 'INVALID_HOSTNAME', error: `Invalid top-level domain ".${tld}".` };
  }

  const inputHadPath = parsed.pathname !== '/' || Boolean(parsed.search);
  return { ok: true, domain: hostname, inputHadPath };
}

export function buildEndpointUrl(endpoint, domain) {
  const target = new URL(endpoint || DEFAULT_ENDPOINT);
  target.searchParams.set('domain', domain);
  return target.toString();
}

export function parseRetryAfterSeconds(headers, body) {
  if (
    body &&
    typeof body.retry_after_seconds === 'number' &&
    Number.isFinite(body.retry_after_seconds) &&
    body.retry_after_seconds >= 0
  ) {
    return Math.ceil(body.retry_after_seconds);
  }
  const headerVal = headers?.get?.('retry-after');
  if (!headerVal) return null;
  const asNum = Number(headerVal.trim());
  if (Number.isFinite(asNum) && asNum >= 0) return Math.ceil(asNum);
  const asDate = Date.parse(headerVal);
  if (Number.isFinite(asDate)) {
    return Math.max(0, Math.ceil((asDate - Date.now()) / 1000));
  }
  return null;
}

async function fetchProbeOnce({ endpoint, domain, timeoutMs, fetchImpl }) {
  const requestUrl = buildEndpointUrl(endpoint, domain);
  const controller = new AbortController();
  const ms = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const timer = setTimeout(() => controller.abort(), ms);

  let resp;
  try {
    resp = await fetchImpl(requestUrl, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': ACTION_USER_AGENT,
      },
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    const isTimeout = err?.name === 'AbortError' || err?.name === 'TimeoutError';
    return {
      ok: false,
      kind: isTimeout ? 'timeout' : 'network_error',
      status: null,
      code: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR',
      error: isTimeout
        ? `Request to ${endpoint} timed out after ${ms} ms.`
        : `Network error calling ${endpoint}: ${err?.message || String(err)}`,
      domain,
      reportUrl: buildReportUrl(domain),
    };
  }

  let body = null;
  try {
    const text = await resp.text();
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  } finally {
    clearTimeout(timer);
  }

  const isObj = body !== null && typeof body === 'object' && !Array.isArray(body);

  if (resp.status === 429 || (isObj && body.code === 'RATE_LIMITED')) {
    const retryAfterSeconds = parseRetryAfterSeconds(resp.headers, isObj ? body : null);
    return {
      ok: false,
      kind: 'rate_limited',
      status: resp.status,
      code: 'RATE_LIMITED',
      retryAfterSeconds,
      error:
        (isObj && typeof body.error === 'string' && body.error) ||
        'Rate limit reached on /api/first-14kb.',
      domain,
      reportUrl: buildReportUrl(domain),
    };
  }

  if (!resp.ok) {
    return {
      ok: false,
      kind: 'api_error',
      status: resp.status,
      code: (isObj && typeof body.code === 'string' && body.code) || `HTTP_${resp.status}`,
      error:
        (isObj && typeof body.error === 'string' && body.error) ||
        `API returned HTTP ${resp.status}.`,
      suggestedDomain:
        isObj && typeof body.suggested_domain === 'string' ? body.suggested_domain.trim() : null,
      location: isObj && typeof body.location === 'string' ? body.location : null,
      domain,
      reportUrl: buildReportUrl(domain),
    };
  }

  if (!isObj || typeof body.verdict !== 'string' || typeof body.domain !== 'string') {
    return {
      ok: false,
      kind: 'api_error',
      status: resp.status,
      code: 'INVALID_RESPONSE',
      error: 'API returned HTTP 200 with an unexpected JSON payload.',
      domain,
      reportUrl: buildReportUrl(domain),
    };
  }

  return {
    ok: true,
    kind: 'ok',
    status: resp.status,
    domain: body.domain,
    data: body,
    reportUrl: buildReportUrl(body.domain),
  };
}

/**
 * Execute a First 14 KiB check with optional single-hop follow on 422 CROSS_ORIGIN_REDIRECT.
 */
export async function checkFirst14kb({
  url,
  endpoint = DEFAULT_ENDPOINT,
  followSuggestedDomain = true,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  fetchImpl = globalThis.fetch,
}) {
  const normalized = normalizeDomain(url);
  if (!normalized.ok) {
    return {
      ok: false,
      kind: 'invalid_input',
      status: null,
      code: normalized.code,
      error: normalized.error,
      domain: '',
      reportUrl: buildReportUrl(''),
      redirectFollow: null,
      inputHadPath: false,
    };
  }

  const first = await fetchProbeOnce({
    endpoint,
    domain: normalized.domain,
    timeoutMs,
    fetchImpl,
  });

  if (
    !first.ok &&
    followSuggestedDomain &&
    first.status === 422 &&
    first.code === 'CROSS_ORIGIN_REDIRECT' &&
    first.suggestedDomain
  ) {
    const nextNorm = normalizeDomain(first.suggestedDomain);
    if (nextNorm.ok && nextNorm.domain !== normalized.domain) {
      const second = await fetchProbeOnce({
        endpoint,
        domain: nextNorm.domain,
        timeoutMs,
        fetchImpl,
      });
      return {
        ...second,
        redirectFollow: {
          from: normalized.domain,
          to: nextNorm.domain,
          location: first.location,
        },
        inputHadPath: normalized.inputHadPath,
      };
    }
  }

  return {
    ...first,
    redirectFollow: null,
    inputHadPath: normalized.inputHadPath,
  };
}

/**
 * Decide exit status and GitHub annotation level from result + fail-on policy.
 */
export function evaluatePolicy(result, rawFailOn = 'fail') {
  const failOn = String(rawFailOn || 'fail').trim().toLowerCase();
  if (!['fail', 'warn', 'never'].includes(failOn)) {
    return {
      shouldFail: true,
      annotationLevel: 'error',
      reason: `Invalid fail-on value "${rawFailOn}". Expected one of: fail, warn, never.`,
    };
  }

  if (result.ok) {
    const verdict = String(result.data.verdict || '').toLowerCase();
    if (verdict === 'fail') {
      return {
        shouldFail: failOn === 'fail' || failOn === 'warn',
        annotationLevel: failOn === 'never' ? 'warning' : 'error',
        reason: `First 14 KiB check failed for ${result.data.domain} (verdict: fail).`,
      };
    }
    if (verdict === 'warn') {
      return {
        shouldFail: failOn === 'warn',
        annotationLevel: failOn === 'warn' ? 'error' : 'warning',
        reason: `First 14 KiB check returned warnings for ${result.data.domain} (verdict: warn).`,
      };
    }
    return {
      shouldFail: false,
      annotationLevel: 'notice',
      reason: `First 14 KiB check passed for ${result.data.domain} (verdict: pass).`,
    };
  }

  if (result.kind === 'rate_limited') {
    const retryNote =
      result.retryAfterSeconds !== null
        ? ` Retry after ${result.retryAfterSeconds}s.`
        : '';
    return {
      shouldFail: failOn === 'warn',
      annotationLevel: 'warning',
      reason: `Rate limited by /api/first-14kb (HTTP 429).${retryNote} ${result.error}`.trim(),
    };
  }

  return {
    shouldFail: failOn !== 'never',
    annotationLevel: failOn === 'never' ? 'warning' : 'error',
    reason: `First 14 KiB check failed (${result.code}): ${result.error}`,
  };
}

export function extractOutputs(result) {
  if (!result.ok) {
    return {
      verdict: result.kind === 'rate_limited' ? 'rate_limited' : 'error',
      'status-code': result.status !== null && result.status !== undefined ? String(result.status) : '',
      'http-version': '',
      'compressed-bytes': '',
      'title-in-14kb': 'false',
      'canonical-in-14kb': 'false',
      'report-url': result.reportUrl || buildReportUrl(result.domain),
    };
  }

  const d = result.data;
  return {
    verdict: String(d.verdict ?? ''),
    'status-code': d.status !== null && d.status !== undefined ? String(d.status) : '',
    'http-version': String(d.protocol ?? ''),
    'compressed-bytes':
      typeof d.compressed_bytes === 'number' && Number.isFinite(d.compressed_bytes)
        ? String(d.compressed_bytes)
        : '',
    'title-in-14kb': String(Boolean(d.title?.within_14kb)),
    'canonical-in-14kb': String(Boolean(d.canonical?.within_14kb)),
    'report-url': result.reportUrl || buildReportUrl(d.domain),
  };
}

function formatKiB(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return 'N/A';
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

function escapeMdCell(str) {
  return String(str ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

function truncateText(str, max = 72) {
  const clean = escapeMdCell(str);
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max - 1)}…`;
}

function formatOffsetRange(landmark) {
  if (!landmark || !landmark.found) return '—';
  if (typeof landmark.start_byte === 'number' && typeof landmark.end_byte === 'number') {
    return `${landmark.start_byte.toLocaleString('en-US')}–${landmark.end_byte.toLocaleString('en-US')} B (${formatKiB(landmark.end_byte)})`;
  }
  if (typeof landmark.start_byte === 'number') {
    return `${landmark.start_byte.toLocaleString('en-US')} B (${formatKiB(landmark.start_byte)})`;
  }
  return '—';
}

function formatWindowStatus(landmark) {
  if (!landmark || !landmark.found) return '`N/A`';
  return landmark.within_14kb ? '`PASS`' : '`MISS`';
}

const FOOTER_LINE =
  'Checked with [secu.tools First 14 KiB Ruler](https://secu.tools/tools/first-14kb) · Need 100-page crawl & white-label client audits? [secu.tools Pro](https://secu.tools/support)';

/**
 * Render a clean Swiss Observatory Markdown report suitable for PR comments and Job Summaries.
 */
export function formatReportMarkdown(result) {
  const lines = [COMMENT_MARKER];

  if (!result.ok) {
    const label = result.kind === 'rate_limited' ? 'RATE LIMITED' : 'ERROR';
    lines.push(`### First 14 KiB Check · \`${label}\``);
    lines.push('');
    lines.push(`- **Target:** \`${result.domain || 'unknown'}\``);
    lines.push(`- **Code:** \`${result.code}\`${result.status ? ` (HTTP ${result.status})` : ''}`);
    lines.push(`- **Detail:** ${escapeMdCell(result.error)}`);
    if (result.kind === 'rate_limited' && result.retryAfterSeconds !== null) {
      lines.push(`- **Retry-After:** ${result.retryAfterSeconds}s`);
    }
    const guide = FIX_GUIDE_BY_CODE[result.code];
    if (guide) {
      lines.push(`- **Fix guide:** [${guide.label}](${guide.url})`);
    }
    lines.push('');
    lines.push('---');
    lines.push(FOOTER_LINE);
    return lines.join('\n');
  }

  const d = result.data;
  const threshold = typeof d.threshold_bytes === 'number' ? d.threshold_bytes : 14_336;
  const verdictUpper = String(d.verdict || 'unknown').toUpperCase();
  const reportUrl = result.reportUrl || buildReportUrl(d.domain);

  lines.push(`### First 14 KiB Check · \`${verdictUpper}\` · \`${d.domain}\``);
  lines.push('');

  if (result.redirectFollow) {
    const redirectGuide = FIX_GUIDE_BY_CODE.CROSS_ORIGIN_REDIRECT;
    lines.push(
      `> Cross-origin redirect followed once: \`${result.redirectFollow.from}\` -> \`${result.redirectFollow.to}\`` +
        (result.redirectFollow.location ? ` (\`${result.redirectFollow.location}\`)` : '') +
        `. See [${redirectGuide.label}](${redirectGuide.url}).`
    );
    lines.push('');
  }

  if (result.inputHadPath) {
    lines.push(
      `> Note: \`/api/first-14kb\` inspects the origin root (\`https://${d.domain}/\`).`
    );
    lines.push('');
  }

  const wireSummary =
    typeof d.compressed_bytes === 'number'
      ? `${d.compressed_bytes.toLocaleString('en-US')} B (${formatKiB(d.compressed_bytes)} ${d.content_encoding || 'compressed'})`
      : 'uncompressed';
  const headPct =
    typeof d.head_bytes === 'number' ? Math.round((d.head_bytes / threshold) * 100) : null;

  lines.push(
    `**Target:** [${d.final_url || d.url}](${reportUrl}) · ` +
      `**HTTP:** \`${d.status}\` (\`${d.protocol || 'unknown'}\`) · ` +
      `**HTML:** ${d.total_bytes?.toLocaleString('en-US') ?? 'N/A'} B (${formatKiB(d.total_bytes)}) · ` +
      `**Wire:** ${wireSummary}`
  );
  lines.push('');

  lines.push('| Element | Byte Offset | Inside 14 KiB | Details |');
  lines.push('| :--- | :--- | :---: | :--- |');
  lines.push(
    `| \`<title>\` | ${formatOffsetRange(d.title)} | ${formatWindowStatus(d.title)} | ${d.title?.found ? truncateText(d.title.text_preview) : 'Not found'} |`
  );
  lines.push(
    `| \`<link rel="canonical">\` | ${formatOffsetRange(d.canonical)} | ${formatWindowStatus(d.canonical)} | ${d.canonical?.found ? `\`${truncateText(d.canonical.href)}\`` : 'Not found'} |`
  );
  if (d.meta_description && typeof d.meta_description === 'object') {
    lines.push(
      `| \`meta description\` | ${formatOffsetRange(d.meta_description)} | ${formatWindowStatus(d.meta_description)} | ${d.meta_description.found ? truncateText(d.meta_description.text_preview || d.meta_description.content) : 'Not found'} |`
    );
  }
  lines.push(
    `| \`<h1>\` | ${formatOffsetRange(d.first_h1)} | ${formatWindowStatus(d.first_h1)} | ${d.first_h1?.found ? truncateText(d.first_h1.text_preview) : 'Not found'} |`
  );
  if (d.viewport && typeof d.viewport === 'object') {
    lines.push(
      `| \`meta viewport\` | ${formatOffsetRange(d.viewport)} | ${formatWindowStatus(d.viewport)} | ${d.viewport.found ? truncateText(d.viewport.content || 'Present') : 'Not found'} |`
    );
  }
  lines.push(
    `| First main text | ${formatOffsetRange(d.first_main_text)} | ${formatWindowStatus(d.first_main_text)} | ${d.first_main_text?.found ? truncateText(d.first_main_text.text_preview) : 'Not found'} |`
  );
  if (typeof d.head_bytes === 'number') {
    const headOk = d.head_bytes <= threshold;
    lines.push(
      `| \`</head>\` boundary | 0–${d.head_bytes.toLocaleString('en-US')} B (${formatKiB(d.head_bytes)}) | ${headOk ? '`PASS`' : '`MISS`'} | ${headPct}% of 14 KiB window |`
    );
  }

  const inlineScriptBefore = d.inline_script_bytes_before_h1;
  const inlineStyleBefore = d.inline_style_bytes_before_h1;
  if (typeof inlineScriptBefore === 'number' || typeof inlineStyleBefore === 'number') {
    lines.push('');
    lines.push(
      `**Inline bytes before \`<h1>\`:** ` +
        `\`<script>\` ${formatKiB(inlineScriptBefore ?? 0)} · ` +
        `\`<style>\` ${formatKiB(inlineStyleBefore ?? 0)} · ` +
        `**Budget:** ${threshold.toLocaleString('en-US')} B uncompressed HTML`
    );
  }

  const findings = Array.isArray(d.findings) ? d.findings : [];
  const noteworthy = findings.filter((f) => f.severity === 'fail' || f.severity === 'warn');
  const displayFindings = noteworthy.length > 0 ? noteworthy : findings.slice(0, 5);

  if (displayFindings.length > 0) {
    lines.push('');
    lines.push('**Findings**');
    for (const f of displayFindings) {
      const sev = String(f.severity || 'info').toUpperCase();
      const guide = FIX_GUIDE_BY_CODE[f.code];
      const fixSuffix = guide ? ` ([${guide.label}](${guide.url}))` : '';
      lines.push(`- \`${sev}\` **${escapeMdCell(f.title)}:** ${escapeMdCell(f.message)}${fixSuffix}`);
    }
  }

  lines.push('');
  lines.push('---');
  lines.push(FOOTER_LINE);
  return lines.join('\n');
}

/**
 * Format key/value pairs for GITHUB_OUTPUT using collision-safe heredoc delimiters,
 * preventing newline or delimiter injection.
 */
export function formatGithubOutput(outputs, delimiterFactory = null) {
  const chunks = [];
  for (const [key, rawVal] of Object.entries(outputs)) {
    if (!/^[A-Za-z0-9_-]+$/.test(key)) {
      throw new Error(`Invalid GitHub output key: "${key}"`);
    }
    const val = String(rawVal ?? '');
    let delimiter = delimiterFactory ? delimiterFactory() : `ghadelim_${crypto.randomBytes(12).toString('hex')}`;
    while (val.includes(delimiter)) {
      delimiter = `ghadelim_${crypto.randomBytes(12).toString('hex')}`;
    }
    chunks.push(`${key}<<${delimiter}\n${val}\n${delimiter}\n`);
  }
  return chunks.join('');
}

/**
 * Escape a string for GitHub Actions workflow command annotations (::error::, ::warning::, ::notice::).
 */
export function escapeWorkflowCommandData(value) {
  return String(value ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function parseNextLink(linkHeader) {
  if (!linkHeader) return null;
  const parts = linkHeader.split(',');
  for (const part of parts) {
    const match = part.match(/<([^>]+)>\s*;\s*rel="next"/i);
    if (match) return match[1];
  }
  return null;
}

/**
 * Upsert a single PR comment containing COMMENT_MARKER via GitHub REST API (zero dependencies).
 */
export async function upsertPrComment({
  token,
  owner,
  repo,
  prNumber,
  body,
  apiBaseUrl = 'https://api.github.com',
  fetchImpl = globalThis.fetch,
}) {
  const base = apiBaseUrl.replace(/\/+$/, '');
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': ACTION_USER_AGENT,
    'Content-Type': 'application/json',
  };

  let nextUrl = `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${prNumber}/comments?per_page=100`;
  let existingComment = null;

  for (let page = 0; page < 10 && nextUrl; page += 1) {
    const listResp = await fetchImpl(nextUrl, { method: 'GET', headers });
    if (!listResp.ok) {
      throw new Error(`GitHub API list comments failed with HTTP ${listResp.status}`);
    }
    const comments = await listResp.json();
    if (Array.isArray(comments)) {
      existingComment = comments.find(
        (c) => typeof c?.body === 'string' && c.body.includes(COMMENT_MARKER)
      );
      if (existingComment) break;
    }
    nextUrl = parseNextLink(listResp.headers?.get?.('link'));
  }

  if (existingComment) {
    const patchUrl = `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/comments/${existingComment.id}`;
    const patchResp = await fetchImpl(patchUrl, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ body }),
    });
    if (!patchResp.ok) {
      throw new Error(`GitHub API update comment failed with HTTP ${patchResp.status}`);
    }
    const updated = await patchResp.json();
    return { action: 'updated', commentId: updated.id, htmlUrl: updated.html_url || null };
  }

  const postUrl = `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${prNumber}/comments`;
  const postResp = await fetchImpl(postUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({ body }),
  });
  if (!postResp.ok) {
    throw new Error(`GitHub API create comment failed with HTTP ${postResp.status}`);
  }
  const created = await postResp.json();
  return { action: 'created', commentId: created.id, htmlUrl: created.html_url || null };
}
