# First 14 KiB Check (`first-14kb-action`)

[![First 14 KiB](https://secu.tools/badge/first-14kb/secu.tools.svg)](https://secu.tools/tools/first-14kb?domain=secu.tools)
[![Security Headers](https://secu.tools/badge/headers/secu.tools.svg)](https://secu.tools/tools/security-headers-checker?domain=secu.tools)
[![AI Visibility](https://secu.tools/badge/ai-visibility/secu.tools.svg)](https://secu.tools/ai-visibility?domain=secu.tools)

Zero-dependency GitHub Action (`node20`) that inspects any public domain or preview deployment against the [secu.tools First 14 KiB Ruler API](https://secu.tools/tools/first-14kb) (`https://secu.tools/api/first-14kb`), verifies whether `<title>`, `<link rel="canonical">`, `<h1>`, first main body text, and `</head>` fit inside the initial **14,336-byte** TCP congestion window, writes a GitHub Job Summary, and idempotently upserts a single PR comment.

> **Tip:** Embed the same live, edge-cached badges for your own domain by replacing `secu.tools` in `https://secu.tools/badge/first-14kb/<your-domain>.svg`, `https://secu.tools/badge/headers/<your-domain>.svg`, or `https://secu.tools/badge/ai-visibility/<your-domain>.svg` — powered by [secu.tools](https://secu.tools).

## Why First 14 KiB Matters

TCP slow-start (`IW10`) delivers roughly 14 KiB in the first network round trip after the TLS handshake. When oversized inline `<script>`, `<style>`, or `<head>` markup pushes `<title>`, `<link rel="canonical">`, or `<h1>` beyond byte `14,336`, browsers and search crawlers wait for extra round trips before discovering document identity and primary content.

## Usage

```yaml
name: First 14 KiB Check

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  first-14kb:
    runs-on: ubuntu-latest
    steps:
      - name: Check First 14 KiB HTML window
        id: first14kb
        uses: singer0503/first-14kb-action@v1
        with:
          url: https://example.com
          fail-on: fail
          comment-pr: true
          follow-suggested-domain: true
```

## Inputs

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `url` | Yes | — | Public domain or URL to inspect (e.g. `https://example.com` or `example.com`). Normalized to the origin hostname probed by `/api/first-14kb`. |
| `endpoint` | No | `https://secu.tools/api/first-14kb` | First 14 KiB API endpoint URL. |
| `fail-on` | No | `fail` | Exit-code policy: `fail` (exit 1 on `verdict: fail` or hard error), `warn` (exit 1 on `fail`, `warn`, `429`, or error), or `never` (always exit 0). |
| `comment-pr` | No | `true` | Upsert a single PR comment marked with `<!-- secu-tools-first-14kb -->`. |
| `github-token` | No | `${{ github.token }}` | Token used solely for PR comment upsert via the GitHub REST API. |
| `follow-suggested-domain` | No | `true` | If `/api/first-14kb` returns `422 CROSS_ORIGIN_REDIRECT` with `suggested_domain` (for example `example.org` -> `www.example.org`), automatically re-check `suggested_domain` once and note the redirect. |
| `timeout-ms` | No | `15000` | HTTP request timeout in milliseconds. |

## Outputs

| Output | Example | Description |
| :--- | :--- | :--- |
| `verdict` | `pass` | Overall verdict: `pass`, `warn`, `fail`, `rate_limited`, or `error`. |
| `status-code` | `200` | HTTP status code observed on the probed page. |
| `http-version` | `HTTP/2.0` | Negotiated HTTP protocol version. |
| `compressed-bytes` | `2990` | Wire-compressed gzip byte count (empty if uncompressed). |
| `title-in-14kb` | `true` | Whether `<title>` completes at or before byte `14,336`. |
| `canonical-in-14kb` | `true` | Whether `<link rel="canonical">` completes at or before byte `14,336`. |
| `report-url` | `https://secu.tools/tools/first-14kb?domain=secu.tools` | Direct interactive report link on `secu.tools`. |

## Edge-Case Behavior

- **Cross-origin redirects (`422 CROSS_ORIGIN_REDIRECT`):** When `follow-suggested-domain: true`, the action performs at most one automatic follow-up check against `suggested_domain` and documents the redirect in the PR comment with a link to the [www / apex redirect guide](https://secu.tools/fix/www-to-non-www-301-redirect-cloudflare).
- **Rate limits (`429 RATE_LIMITED`):** Reads `retry_after_seconds` and the `Retry-After` header, emits a clear GitHub `::warning::` annotation, sets `verdict=rate_limited`, and never crashes (passes under `fail-on: fail` or `never`; fails only under `fail-on: warn`).
- **Zero runtime dependencies:** Uses Node 20's built-in `fetch` and `node:crypto` — no `node_modules` bundle or transitive supply-chain footprint.
- **Output safety:** Writes `GITHUB_OUTPUT` using collision-safe random heredoc delimiters to prevent newline injection.

## Local Development & Verification

```sh
# Run unit test suite (Node 20+)
npm test

# Run live production smoke test against https://secu.tools/api/first-14kb
npm run smoke
```

## Live Security, Email/DMARC & Managed Hosting

Run free instant diagnostics for HTTP security headers, SPF/DKIM/DMARC mail auth, AI-crawler visibility, and First-14 KiB SEO at [secu.tools](https://secu.tools).
Need hands-off Cloudflare edge hardening, managed AI/web-app hosting, or a production launch sprint? Explore [Hitzp Managed Hosting](https://hitzp.com/services/managed-hosting).

## License

[MIT](./LICENSE)

---

Checked with [secu.tools First 14 KiB Ruler](https://secu.tools/tools/first-14kb) · Need 100-page crawl & white-label client audits? [secu.tools Pro](https://secu.tools/support)
