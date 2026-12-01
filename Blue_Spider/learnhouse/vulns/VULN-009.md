# VULN-009 — Next.js image optimizer allows all remote hosts (`remotePatterns: **`) → SSRF / open image proxy

- **Severity:** Medium
- **CVSS 3.1:** 6.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L` (blind/semi-blind SSRF + open proxy + DoS)
- **Confidence:** 7/10 (misconfig CONFIRMED; exact fetch behavior of the Next 16 optimizer against private IPs is NEEDS_MANUAL for stage 10)
- **Raw finding:** F-10
- **Category:** SSRF (CWE-918) / open proxy
- **Location:** `apps/web/next.config.js:95-106`
- **Status:** CONFIRMED misconfig; LIKELY SSRF, reachable unauthenticated.

## Description

The Next.js image optimizer is configured to fetch from **any** host over both schemes:

```js
// apps/web/next.config.js:95-106
images: { remotePatterns: [
  { protocol: 'http',  hostname: '**' },
  { protocol: 'https', hostname: '**' },
] }
```
`sharp ^0.35.0` is present and the optimizer is active. `/_next/image?url=…&w=…&q=…` is unauthenticated (nginx routes `/` and `/_next/*` to Next.js `:8000`). With `hostname:'**'` the server will fetch attacker-chosen URLs, including cloud metadata / internal services. Next 16's optimizer ships no default private-IP blocklist, so the request is made server-side.

## Root cause

`remotePatterns` is set to the wildcard `**` for both `http` and `https`, defeating the entire purpose of the allowlist and turning the optimizer into an unauthenticated server-side fetcher of arbitrary URLs.

## Reproduce steps

```bash
# Blind/semi-blind SSRF — internal/metadata reachability via status/latency:
curl -s -o /dev/null -w '%{http_code} %{time_total}\n' \
  "https://TARGET/_next/image?url=http://169.254.169.254/latest/meta-data/&w=64&q=75"
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://TARGET/_next/image?url=http://127.0.0.1:9000/api/v1/health&w=64&q=75"
# Open proxy / bandwidth-amplification DoS:
curl -s -o /dev/null "https://TARGET/_next/image?url=https://attacker/large.jpg&w=3840&q=100"
```

## Exploitation scenario

- **Access needed:** unauthenticated.
- **Gain:** (1) blind/semi-blind SSRF — probe internal host/port reachability from response codes/latency, potentially reach the cloud metadata endpoint; (2) open image proxy — fetch arbitrary remote content through the server (IP masking, hotlinking); (3) large-image processing DoS. Direct body exfiltration is bounded because non-image responses fail `sharp` processing, but reachability/probing and proxying are real.

## Impact assessment

Server-side request forgery primitive plus an open proxy, reachable with no auth. This is the one SSRF surface that bypasses the app's otherwise-exemplary Python `ssrf_guard` (which covers webhooks/link-preview/custom-domains) entirely, because the image optimizer is in the Next.js layer. In a cloud deployment the metadata-endpoint angle is the most serious; on this bare-Docker host the internal-service probing and open-proxy/DoS angles apply.

## Suggested fix

Restrict `remotePatterns` to the actual media/CDN hostnames the product serves images from (e.g. the configured content-delivery/S3 host and any avatar CDN). Never use `hostname:'**'`. If truly dynamic hosts are required, front the optimizer with an allowlist/SSRF filter that blocks RFC-1918, loopback, link-local (`169.254.0.0/16`), and IPv4-mapped IPv6 ranges.
