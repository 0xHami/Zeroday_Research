# VULN-038 — No edge security response headers (no HSTS / X-Frame-Options / CSP / Referrer-Policy / X-Content-Type-Options)

- **Severity:** Low on its own, but it is the **force-multiplier** for the XSS findings: the absent `Content-Security-Policy: script-src 'self'` is what leaves VULN-001/002/035/036 uncontained (→ account takeover).
- **CVSS 3.1:** 3.1 — `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N`
- **Confidence:** 9/10 (whole nginx config read; zero `add_header`)
- **Raw finding:** F-21
- **Category:** Missing hardening / security misconfiguration (OWASP Secure Headers; CWE-693, CWE-1021)
- **Location:** `docker/nginx.conf` (entire file — single `server` block, `listen 80`, no `add_header` directive anywhere)
- **Status:** CONFIRMED, reachable in this deployment.

## Description

The shipped nginx edge (the single ingress in front of web/api/collab) emits **no** security response headers. Reading the whole `docker/nginx.conf`, there are zero `add_header` directives; every `location` sets only upstream *request* headers (`proxy_set_header`) plus timeout/buffer tuning, and the server terminates plain HTTP on port 80:

```nginx
# docker/nginx.conf:1-8
server {
    listen 80;
    listen [::]:80;
    server_name localhost;
    client_max_body_size 6G;

    # Increase header buffer size
    large_client_header_buffers 4 32k;
```

None of the following browser-directed headers is present anywhere in the config:
- `Content-Security-Policy` (no `script-src`, no `frame-ancestors`)
- `X-Frame-Options`
- `Strict-Transport-Security` (HSTS)
- `Referrer-Policy`
- `X-Content-Type-Options: nosniff`

The Next.js layer sets a `frame-ancestors` directive for a few routes (`next.config.js`), but there is **no `script-src` CSP anywhere** in the stack — confirmed as cross-cutting fact #5.

## Why it's a vulnerability

Missing hardening headers is Low by itself, but here it directly amplifies higher-severity findings:
- **No `script-src` CSP** ⇒ nothing contains the reachable XSS (VULN-001 Markdown, VULN-002 profile `href`, VULN-035/036 URL sinks). An injected script can read the JS-readable access token and mint a fresh Bearer via `/api/auth/refresh`, turning any XSS into account takeover. A single `Content-Security-Policy: script-src 'self'` at the edge would blunt all of them.
- **No `X-Frame-Options`/CSP `frame-ancestors`** on most routes ⇒ clickjacking.
- **No HSTS** ⇒ TLS-stripping/downgrade on a TLS-fronted deployment.
- **No `Referrer-Policy`** ⇒ the reset-code-in-URL (VULN-033) and other sensitive URLs leak via `Referer`.
- **No `X-Content-Type-Options`** at the edge ⇒ MIME-sniffing risk for any content the app serves without an explicit type.

## Reproduction steps

1. Inspect the response headers from the edge:
   ```bash
   curl -sI http://localhost:29562/ | grep -iE 'content-security-policy|x-frame-options|strict-transport-security|referrer-policy|x-content-type-options'
   ```
   → no matches: none of these headers is returned.
2. Cross-reference with any XSS finding (e.g. VULN-001): because there is no `script-src`, an injected `onerror`/`javascript:` handler executes unconstrained and can exfiltrate the token.

## Impact & CVSS 3.1

Directly enables clickjacking, referrer leakage, and TLS downgrade, and — most importantly — removes the one control (CSP `script-src`) that would contain the app's reachable XSS. Scored Low as a standalone hardening gap. **CVSS 3.1 (`AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N`)** — the concrete harm is realized in combination with other findings.

## Prerequisites

- None. Applies to every response from the edge.

## Suggested fix

Add the standard header set at the nginx edge (once, applied to all locations), e.g.:
```nginx
add_header Content-Security-Policy "script-src 'self'; object-src 'none'; base-uri 'self'" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;   # when TLS-fronted
```
Tune `script-src`/`frame-ancestors` to the app's real needs (the embed routes legitimately need `frame-ancestors *`; scope that to those locations rather than globally).
