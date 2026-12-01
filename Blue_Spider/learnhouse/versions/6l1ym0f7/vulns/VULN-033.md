# VULN-033 — Password-reset code delivered in the URL query string (Referer/history leak, mitigated)

- **Severity:** Low — the reset code is placed in the URL query string (CWE-598), leakable via Referer/history/proxy logs; substantially mitigated by one-time use, a 1-hour TTL, and IP rate-limiting.
- **CVSS 3.1:** 3.1 — `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-42
- **Category:** Sensitive information in URL / query string (CWE-598)
- **Location:** `apps/api/src/services/users/emails.py:479-481` (org reset URL), `:524-526` (platform reset URL); mitigations `apps/api/src/services/users/password_reset.py:82-90,140,288,306,450`
- **Status:** CONFIRMED, reachable in this deployment.

## Description

Both reset-email builders embed the reset code as a query parameter of the reset link:

```python
# apps/api/src/services/users/emails.py:479-481 (org) and :524-526 (platform) — identical
safe_email = quote(str(email), safe='')
safe_code_param = quote(generated_reset_code, safe='')
reset_url = f"{base_url}/reset?email={safe_email}&resetCode={safe_code_param}"
```

Placing a bearer-like secret in a URL query string exposes it wherever URLs are logged or forwarded: the browser `Referer` header when the `/reset` page loads third-party resources, browser history, shared links, and intermediary/proxy access logs. This is the classic CWE-598 (sensitive data in the query string) pattern.

The exposure is materially reduced by three real controls verified in `password_reset.py`: the code is **one-time use** (deleted after a successful reset — `:306` org, `:450` platform), has a **1-hour TTL** (`:140`) enforced at redemption (`:288`), and reset *requests* are **IP rate-limited** (10 per 30-minute window before any lookup — `:82-90`), plus a router-level `check_password_reset_rate_limit`. So a leaked-but-unused code is only useful within the hour and only once.

## Why it's a vulnerability

The reset code is effectively a temporary credential; delivering it in the URL rather than a POST body or an opaque path segment broadens the set of places it can leak (Referer, history, logs) beyond the recipient's inbox. If any page under `/reset` loads an off-site resource, the full code can leak to that third party via `Referer` (the app also sets no `Referrer-Policy` — see VULN-038). The mitigations keep this Low rather than eliminating it.

## Reproduction steps

1. Trigger a reset: `POST http://localhost:29562/api/v1/auth/password-reset` with `{"email":"victim@example.com","org_slug":"default"}`.
2. Inspect the delivered email; the link is `http://localhost:29562/reset?email=victim%40example.com&resetCode=<CODE>` — the code is in the query string.
3. Demonstrate the leak channel: if the `/reset` page references any external asset, the request carries `Referer: http://localhost:29562/reset?email=…&resetCode=<CODE>` (absent a `Referrer-Policy`), exposing the code to the third party.

## Impact & CVSS 3.1

A time-boxed, one-time reset code can leak through Referer/history/logs; an attacker who captures it within the 1-hour window and before use can complete the reset (account takeover). The layered mitigations make live exploitation hard. **CVSS 3.1 (`AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`)** — AC:H (must capture a live code in-window), UI:R.

## Prerequisites

- The attacker must observe the reset URL (via Referer/shared history/proxy logs) within the 1-hour TTL and before the legitimate user redeems it. No account/flag.

## Suggested fix

Deliver the reset code in a POST body or as an opaque, single-use path segment rather than a query parameter; set `Referrer-Policy: no-referrer` on the `/reset` route (and globally — VULN-038); keep the existing one-time/TTL/rate-limit controls.
