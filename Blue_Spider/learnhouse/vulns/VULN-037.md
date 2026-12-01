# VULN-037 — CSRF Origin-check middleware defined but never registered (dead code; SameSite-mitigated)

- **Severity:** Low — a defense-in-depth control (`CSRFProtectionMiddleware`) exists but is never wired into the app, so Origin validation is inactive; CSRF is already mitigated by `SameSite=Lax; Secure` cookies.
- **CVSS 3.1:** 3.1 — `AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`
- **Confidence:** 9/10 (grep-confirmed the class is never added outside tests)
- **Raw finding:** F-19
- **Category:** Cross-Site Request Forgery / missing protection mechanism (CWE-352)
- **Location:** `apps/api/src/security/csrf.py:33-47` (class defined); `apps/api/app.py:150-155` (middleware registration block — the class is absent)
- **Status:** CONFIRMED, reachable (the control is simply inactive).

## Description

The codebase ships a CSRF middleware that validates the `Origin` header on state-changing requests:

```python
# apps/api/src/security/csrf.py:33-47
class CSRFProtectionMiddleware(BaseHTTPMiddleware):
    """Middleware that validates Origin header on state-changing requests. ..."""
    def __init__(self, app):
        super().__init__(app)
        config = get_learnhouse_config()
        self.allowed_origins = config.hosting_config.allowed_origins
        self.allowed_regexp = config.hosting_config.allowed_regexp
        self.development_mode = config.general_config.development_mode
```

But it is **never registered**. The application's middleware block wires only CORS, GZip, and the EE hook:

```python
# apps/api/app.py:150-155
# Middleware
configure_cors(app)
app.add_middleware(SelectiveGZipMiddleware, minimum_size=1000, compresslevel=6)
register_ee_middlewares(app)
```

A repo-wide search confirms `CSRFProtectionMiddleware` appears only at its definition (`csrf.py:33`) and in `tests/security/test_csrf.py` — `app.py` never imports it, and `register_ee_middlewares` (`core/ee_hooks.py`) returns early in non-SaaS and references no CSRF class. So the Origin check is dead code at runtime; cross-site request protection rests entirely on cookie attributes.

## Why it's a vulnerability

The developers wrote an Origin-validation control clearly intended to run — and even wrote tests for it — but the wiring was omitted, so the app is missing a layer it appears to have. CSRF protection therefore depends solely on the `LH_access`/`LH_refresh` cookies being `SameSite=Lax; Secure`. `SameSite=Lax` does block cross-site cookie attachment on the dangerous methods (POST/PUT/DELETE) for cross-origin form/script requests, so practical CSRF is largely prevented today — but if the cookie posture ever regresses (e.g. `SameSite=None` for an embedding scenario), or a browser doesn't enforce Lax, there is no Origin backstop. This is a defense-in-depth gap, not a live exploit.

## Reproduction steps

This is an absent-control finding; there is no positive HTTP exploit in the shipped configuration (SameSite=Lax blocks the classic CSRF). Demonstrate the gap statically:
1. Confirm the class exists: `grep -rn CSRFProtectionMiddleware targets/learnhouse/apps/api/src` → only `security/csrf.py:33` (+ tests).
2. Confirm it is never wired: inspect `apps/api/app.py:150-155` — only `configure_cors`, `SelectiveGZipMiddleware`, `register_ee_middlewares`; no `app.add_middleware(CSRFProtectionMiddleware)` anywhere.
3. Send a state-changing request with a forged/foreign `Origin` header and a valid cookie → it is not rejected on Origin grounds (only SameSite/authn govern it).

## Impact & CVSS 3.1

No live CSRF while cookies stay `SameSite=Lax; Secure`; the risk is the missing second layer should that posture regress. **CVSS 3.1 (`AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`)** — AC:H because a live attack requires the SameSite mitigation to be absent/bypassed.

## Prerequisites

- Would matter only if `SameSite` protection is weakened (e.g. cookies set `SameSite=None`) or on a client that ignores SameSite. No flag today.

## Suggested fix

Register the middleware — `app.add_middleware(CSRFProtectionMiddleware)` in `app.py` — so Origin validation runs alongside the SameSite cookie protection (belt-and-braces). Verify the allowed-origins/regexp config is correct for the single-tenant host.
