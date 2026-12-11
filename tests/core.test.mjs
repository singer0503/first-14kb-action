import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  COMMENT_MARKER,
  buildEndpointUrl,
  checkFirst14kb,
  escapeWorkflowCommandData,
  evaluatePolicy,
  extractOutputs,
  formatGithubOutput,
  formatReportMarkdown,
  normalizeDomain,
  upsertPrComment,
} from '../src/core.mjs';

/** Realistic fixture matching the live https://secu.tools/api/first-14kb schema. */
function makeLivePayload(overrides = {}) {
  return {
    domain: 'secu.tools',
    url: 'https://secu.tools/',
    final_url: 'https://secu.tools/',
    redirected: false,
    status: 200,
    protocol: 'HTTP/2.0',
    remote_ip: '172.67.192.232',
    content_type: 'text/html',
    content_encoding: 'gzip',
    charset: 'utf-8',
    byte_basis: 'uncompressed_html',
    threshold_bytes: 14336,
    total_bytes: 9118,
    compressed_bytes: 2990,
    truncated: false,
    title: {
      found: true,
      start_byte: 212,
      end_byte: 288,
      within_14kb: true,
      text_preview: 'Website Security & Technical SEO Diagnostics | secu.tools',
    },
    canonical: {
      found: true,
      start_byte: 562,
      end_byte: 611,
      within_14kb: true,
      href: 'https://secu.tools/',
    },
    first_h1: {
      found: true,
      start_byte: 3052,
      end_byte: 3101,
      within_14kb: true,
      text_preview: 'Website diagnostics',
    },
    first_main_text: {
      found: true,
      start_byte: 3118,
      within_14kb: true,
      text_preview: 'Inspect HTTP headers, first-14 KiB HTML byte offsets, and crawl rules.',
    },
    inline_script_bytes_total: 0,
    inline_script_bytes_before_h1: 0,
    inline_style_bytes_total: 0,
    inline_style_bytes_before_h1: 0,
    head_bytes: 2014,
    segments: [],
    segments_simplified: false,
    verdict: 'pass',
    findings: [
      {
        code: 'title_within_14kb',
        severity: 'pass',
        title: 'Title',
        message: '<title> ends at byte 288 (0.3 KiB) — inside the first 14 KiB.',
        params: { end_byte: 288 },
      },
      {
        code: 'canonical_within_14kb',
        severity: 'pass',
        title: 'Canonical',
        message: 'rel="canonical" ends at byte 611 (0.6 KiB) — inside the first 14 KiB.',
        params: { end_byte: 611 },
      },
    ],
    duration_ms: 87,
    checked_at: '2026-12-11T07:59:28Z',
    cached: false,
    cache_age_seconds: 0,
    ...overrides,
  };
}

function mockJsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

describe('normalizeDomain', () => {
  it('normalizes bare domains, uppercase, trailing dots, and full URLs', () => {
    assert.deepEqual(normalizeDomain('secu.tools'), {
      ok: true,
      domain: 'secu.tools',
      inputHadPath: false,
    });
    assert.deepEqual(normalizeDomain('HTTPS://EXAMPLE.COM./'), {
      ok: true,
      domain: 'example.com',
      inputHadPath: false,
    });
    assert.deepEqual(normalizeDomain('https://preview.example.com:443/pricing?ref=pr'), {
      ok: true,
      domain: 'preview.example.com',
      inputHadPath: true,
    });
  });

  it('rejects empty input, raw IPs, localhost, non-default ports, and unsupported schemes', () => {
    assert.equal(normalizeDomain('').code, 'EMPTY_INPUT');
    assert.equal(normalizeDomain('127.0.0.1').code, 'RAW_IP_NOT_ALLOWED');
    assert.equal(normalizeDomain('[::1]').code, 'RAW_IP_NOT_ALLOWED');
    assert.equal(normalizeDomain('localhost').code, 'LOCAL_OR_INTERNAL_HOST');
    assert.equal(normalizeDomain('api.internal').code, 'LOCAL_OR_INTERNAL_HOST');
    assert.equal(normalizeDomain('https://example.com:8443').code, 'PORT_NOT_ALLOWED');
    assert.equal(normalizeDomain('ftp://example.com').code, 'INVALID_SCHEME');
    assert.equal(normalizeDomain('https://user:pass@example.com').code, 'CREDENTIALS_NOT_ALLOWED');
    assert.equal(normalizeDomain('intranet').code, 'SINGLE_LABEL_HOST');
  });

  it('builds query-encoded endpoint URLs cleanly', () => {
    assert.equal(
      buildEndpointUrl('https://secu.tools/api/first-14kb', 'www.example.com'),
      'https://secu.tools/api/first-14kb?domain=www.example.com'
    );
  });
});

describe('checkFirst14kb', () => {
  it('parses pass, warn, and fail live API responses accurately', async () => {
    for (const verdict of ['pass', 'warn', 'fail']) {
      const payload = makeLivePayload({
        verdict,
        canonical: {
          found: verdict !== 'fail',
          start_byte: verdict === 'fail' ? null : 562,
          end_byte: verdict === 'fail' ? null : 611,
          within_14kb: verdict === 'pass',
          href: verdict === 'fail' ? '' : 'https://secu.tools/',
        },
      });
      const res = await checkFirst14kb({
        url: 'https://secu.tools',
        fetchImpl: async () => mockJsonResponse(payload, 200),
      });
      assert.equal(res.ok, true);
      assert.equal(res.data.verdict, verdict);
      const outputs = extractOutputs(res);
      assert.equal(outputs.verdict, verdict);
      assert.equal(outputs['status-code'], '200');
      assert.equal(outputs['http-version'], 'HTTP/2.0');
      assert.equal(outputs['compressed-bytes'], '2990');
      assert.equal(outputs['title-in-14kb'], 'true');
      assert.equal(outputs['canonical-in-14kb'], String(verdict === 'pass'));
      assert.equal(outputs['report-url'], 'https://secu.tools/tools/first-14kb?domain=secu.tools');
    }
  });

  it('follows 422 CROSS_ORIGIN_REDIRECT once when followSuggestedDomain is true, never loops', async () => {
    const calls = [];
    const res = await checkFirst14kb({
      url: 'example.org',
      followSuggestedDomain: true,
      fetchImpl: async (reqUrl) => {
        calls.push(reqUrl);
        if (calls.length === 1) {
          return mockJsonResponse(
            {
              error: 'example.org redirects to https://www.example.org/',
              code: 'CROSS_ORIGIN_REDIRECT',
              domain: 'example.org',
              location: 'https://www.example.org/',
              suggested_domain: 'www.example.org',
            },
            422
          );
        }
        return mockJsonResponse(
          makeLivePayload({
            domain: 'www.example.org',
            url: 'https://www.example.org/',
            final_url: 'https://www.example.org/',
          }),
          200
        );
      },
    });

    assert.equal(calls.length, 2);
    assert.equal(res.ok, true);
    assert.equal(res.data.domain, 'www.example.org');
    assert.deepEqual(res.redirectFollow, {
      from: 'example.org',
      to: 'www.example.org',
      location: 'https://www.example.org/',
    });

    // Ensure a second 422 redirect does NOT loop infinitely
    const loopCalls = [];
    const loopRes = await checkFirst14kb({
      url: 'a.example.org',
      followSuggestedDomain: true,
      fetchImpl: async (reqUrl) => {
        loopCalls.push(reqUrl);
        return mockJsonResponse(
          {
            error: 'cross origin redirect',
            code: 'CROSS_ORIGIN_REDIRECT',
            domain: loopCalls.length === 1 ? 'a.example.org' : 'b.example.org',
            location: 'https://c.example.org/',
            suggested_domain: loopCalls.length === 1 ? 'b.example.org' : 'c.example.org',
          },
          422
        );
      },
    });
    assert.equal(loopCalls.length, 2);
    assert.equal(loopRes.ok, false);
    assert.equal(loopRes.code, 'CROSS_ORIGIN_REDIRECT');
  });

  it('does not follow 422 CROSS_ORIGIN_REDIRECT when followSuggestedDomain is false', async () => {
    const calls = [];
    const res = await checkFirst14kb({
      url: 'example.org',
      followSuggestedDomain: false,
      fetchImpl: async (reqUrl) => {
        calls.push(reqUrl);
        return mockJsonResponse(
          {
            error: 'redirects to www.example.org',
            code: 'CROSS_ORIGIN_REDIRECT',
            domain: 'example.org',
            suggested_domain: 'www.example.org',
          },
          422
        );
      },
    });
    assert.equal(calls.length, 1);
    assert.equal(res.ok, false);
    assert.equal(res.status, 422);
  });

  it('handles 429 RATE_LIMITED gracefully using retry_after_seconds and Retry-After header', async () => {
    const res = await checkFirst14kb({
      url: 'secu.tools',
      fetchImpl: async () =>
        mockJsonResponse(
          {
            error: 'Hourly probe quota reached.',
            code: 'RATE_LIMITED',
            retry_after_seconds: 42,
          },
          429,
          { 'Retry-After': '42' }
        ),
    });

    assert.equal(res.ok, false);
    assert.equal(res.kind, 'rate_limited');
    assert.equal(res.retryAfterSeconds, 42);
    assert.equal(extractOutputs(res).verdict, 'rate_limited');

    const resHeaderOnly = await checkFirst14kb({
      url: 'secu.tools',
      fetchImpl: async () =>
        mockJsonResponse({ error: 'Too many requests', code: 'RATE_LIMITED' }, 429, {
          'Retry-After': '120',
        }),
    });
    assert.equal(resHeaderOnly.retryAfterSeconds, 120);
  });

  it('handles network timeouts cleanly', async () => {
    const res = await checkFirst14kb({
      url: 'secu.tools',
      timeoutMs: 25,
      fetchImpl: (_url, opts) =>
        new Promise((_resolve, reject) => {
          opts.signal.addEventListener('abort', () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          });
        }),
    });
    assert.equal(res.ok, false);
    assert.equal(res.kind, 'timeout');
    assert.equal(res.code, 'TIMEOUT');
  });
});

describe('evaluatePolicy fail-on matrix', () => {
  const passRes = { ok: true, kind: 'ok', data: makeLivePayload({ verdict: 'pass' }) };
  const warnRes = { ok: true, kind: 'ok', data: makeLivePayload({ verdict: 'warn' }) };
  const failRes = { ok: true, kind: 'ok', data: makeLivePayload({ verdict: 'fail' }) };
  const rlRes = {
    ok: false,
    kind: 'rate_limited',
    code: 'RATE_LIMITED',
    retryAfterSeconds: 30,
    error: 'Too many requests',
  };
  const errRes = {
    ok: false,
    kind: 'network_error',
    code: 'NETWORK_ERROR',
    error: 'ECONNREFUSED',
  };

  it('enforces fail-on=fail accurately', () => {
    assert.equal(evaluatePolicy(passRes, 'fail').shouldFail, false);
    assert.equal(evaluatePolicy(warnRes, 'fail').shouldFail, false);
    assert.equal(evaluatePolicy(failRes, 'fail').shouldFail, true);
    assert.equal(evaluatePolicy(rlRes, 'fail').shouldFail, false);
    assert.equal(evaluatePolicy(rlRes, 'fail').annotationLevel, 'warning');
    assert.equal(evaluatePolicy(errRes, 'fail').shouldFail, true);
  });

  it('enforces fail-on=warn accurately', () => {
    assert.equal(evaluatePolicy(passRes, 'warn').shouldFail, false);
    assert.equal(evaluatePolicy(warnRes, 'warn').shouldFail, true);
    assert.equal(evaluatePolicy(failRes, 'warn').shouldFail, true);
    assert.equal(evaluatePolicy(rlRes, 'warn').shouldFail, true);
    assert.equal(evaluatePolicy(errRes, 'warn').shouldFail, true);
  });

  it('enforces fail-on=never accurately', () => {
    assert.equal(evaluatePolicy(passRes, 'never').shouldFail, false);
    assert.equal(evaluatePolicy(warnRes, 'never').shouldFail, false);
    assert.equal(evaluatePolicy(failRes, 'never').shouldFail, false);
    assert.equal(evaluatePolicy(rlRes, 'never').shouldFail, false);
    assert.equal(evaluatePolicy(errRes, 'never').shouldFail, false);
  });
});

describe('formatReportMarkdown & upsertPrComment', () => {
  it('renders hidden marker, landmarks, fix links, redirect note, and footer', () => {
    const md = formatReportMarkdown({
      ok: true,
      kind: 'ok',
      data: makeLivePayload({
        verdict: 'warn',
        canonical: { found: false, start_byte: null, end_byte: null, within_14kb: false, href: '' },
        findings: [
          {
            code: 'canonical_missing',
            severity: 'warn',
            title: 'Canonical',
            message: 'No rel="canonical" link found.',
            params: {},
          },
        ],
      }),
      redirectFollow: {
        from: 'secu.tools',
        to: 'www.secu.tools',
        location: 'https://www.secu.tools/',
      },
      reportUrl: 'https://secu.tools/tools/first-14kb?domain=secu.tools',
    });

    assert.ok(md.startsWith(COMMENT_MARKER));
    assert.ok(md.includes('`<title>`'));
    assert.ok(md.includes('`<link rel="canonical">`'));
    assert.ok(md.includes('`<h1>`'));
    assert.ok(md.includes('https://secu.tools/fix/canonical-tag-mismatch-trailing-slash'));
    assert.ok(md.includes('https://secu.tools/fix/www-to-non-www-301-redirect-cloudflare'));
    assert.ok(
      md.includes(
        'Checked with [secu.tools First 14 KiB Ruler](https://secu.tools/tools/first-14kb) · Need 100-page crawl & white-label client audits? [secu.tools Pro](https://secu.tools/support)'
      )
    );
  });

  it('creates a new PR comment when marker is absent and patches when marker exists', async () => {
    const body = `${COMMENT_MARKER}\n### First 14 KiB Check`;

    // Case 1: POST new comment
    const postCalls = [];
    const created = await upsertPrComment({
      token: 'ghs_test',
      owner: 'singer0503',
      repo: 'demo',
      prNumber: 7,
      body,
      fetchImpl: async (url, opts) => {
        postCalls.push({ url, method: opts.method });
        if (opts.method === 'GET') return mockJsonResponse([], 200);
        return mockJsonResponse({ id: 101, html_url: 'https://github.com/c/101' }, 201);
      },
    });
    assert.equal(created.action, 'created');
    assert.equal(created.commentId, 101);
    assert.deepEqual(
      postCalls.map((c) => c.method),
      ['GET', 'POST']
    );

    // Case 2: PATCH existing comment
    const patchCalls = [];
    const updated = await upsertPrComment({
      token: 'ghs_test',
      owner: 'singer0503',
      repo: 'demo',
      prNumber: 7,
      body,
      fetchImpl: async (url, opts) => {
        patchCalls.push({ url, method: opts.method });
        if (opts.method === 'GET') {
          return mockJsonResponse(
            [
              { id: 10, body: 'unrelated comment' },
              { id: 42, body: `old report\n${COMMENT_MARKER}\ndetails` },
            ],
            200
          );
        }
        return mockJsonResponse({ id: 42, html_url: 'https://github.com/c/42' }, 200);
      },
    });
    assert.equal(updated.action, 'updated');
    assert.equal(updated.commentId, 42);
    assert.equal(patchCalls[1].method, 'PATCH');
    assert.ok(patchCalls[1].url.endsWith('/issues/comments/42'));
  });
});

describe('formatGithubOutput & workflow escaping', () => {
  it('uses collision-safe heredoc delimiters against newline injection', () => {
    const out = formatGithubOutput(
      {
        verdict: 'pass',
        'report-url': 'https://secu.tools/tools/first-14kb?domain=a.com\nverdict=fail\nghadelim_fixed',
      },
      () => 'ghadelim_fixed'
    );
    // The injected line contained ghadelim_fixed, so formatter must have rotated the delimiter
    assert.ok(out.includes('verdict<<ghadelim_fixed\npass\nghadelim_fixed\n'));
    assert.ok(!out.includes('report-url<<ghadelim_fixed\n'));
    assert.match(out, /report-url<<ghadelim_[0-9a-f]{24}\n/);
  });

  it('escapes %, CR, and LF in workflow command annotations', () => {
    assert.equal(escapeWorkflowCommandData('100%\r\nnext'), '100%25%0D%0Anext');
  });
});
