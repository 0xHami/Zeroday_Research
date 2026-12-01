# VULN-034 — verify-email auto-sign-in skips the org login-method policy (mitigated by a fail-open per-request re-check)

- **Severity:** Low — the verify-email endpoint mints a session without the door-level `enforce_login_auth_method` its siblings apply; mitigated because the policy is re-checked per request and defaults fail-open, and the path is narrow.
- **CVSS 3.1:** 3.1 — `AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`
- **Confidence:** 8/10
- **Raw finding:** F-67
- **Category:** Authentication-policy bypass (CWE-287, CWE-863)
- **Location:** `apps/api/src/routers/auth.py:1172-1192` (`api_verify_email`); siblings that DO enforce at `:570-573` (login), `:694-696` (OAuth), `:1010-1015` (magic link), `routers/users.py:172-174` (signup); re-check `apps/api/src/services/orgs/auth_policy.py:145-146,184-195,278-285`
- **Status:** CONFIRMED (missing call); mitigated / low reachability.

## Description

`api_verify_email` issues a full session (auth cookies + returned tokens) after verifying the email token, but — unlike every other session-minting entry point — it does **not** call `enforce_login_auth_method` first:

```python
# apps/api/src/routers/auth.py:1179-1192  (api_verify_email)
issue = await issue_session_or_challenge(
    db_session, user, amr=AUTH_METHOD_MAGIC_LOGIN,
    org_id=verified_org.id if verified_org else None)
if issue.mfa_required:
    return {"message": message, "mfa_required": True, "mfa_token": issue.mfa_token}
set_auth_cookies(response, issue.access_token, issue.refresh_token, request)
```

The other four paths gate on the org's allowed login methods before minting: password login (`auth.py:570-573`), Google OAuth (`:694-696`), magic link (`:1010-1015`), and password signup (`routers/users.py:172-174`) all call `enforce_login_auth_method(db_session, org_id, <method>)`. `api_verify_email` is the lone session-minter that omits it, so an org that restricts login methods (e.g. "SSO only, no magic/password") can still be entered by driving the verify-email flow to auto-sign-in.

Two things keep this Low. First, the session is stamped `amr=magic_login`, and a **per-request** gate `enforce_org_auth_policy` (`auth_policy.py:278-285`) re-evaluates the policy on subsequent requests — so if the org restricts methods and disallows magic_login, later requests are caught. Second, policy evaluation is explicitly **fail-open** (`auth_policy.py:184-195`, docstring `:21-23`: "an evaluation error must never take down access") and is a no-op for orgs that haven't configured restrictions — which is the default. Reachability is also narrow: the attacker needs the change-email → resend-verification → verify sequence for the target account.

## Why it's a vulnerability

An org's login-method policy is an authentication boundary (e.g. "only SSO may create sessions here"). One session-minting path bypasses the door-level enforcement of that boundary, relying entirely on a downstream per-request re-check that is fail-open by design. If the per-request policy is misconfigured, errors out, or a code path skips it, the verify-email path becomes an unpoliced way to obtain a session with a method the org disallowed.

## Reproduction steps

1. Configure org `default` to restrict login methods so that magic/password sign-in is not allowed (SSO-only posture).
2. For a target account, drive the verify-email flow (change email / resend verification), then hit the verify endpoint with the emailed token:
   ```http
   POST http://localhost:29562/api/v1/auth/verify-email
   Content-Type: application/json

   {"token":"<verification_token>","org_uuid":"<org_uuid>"}
   ```
3. Observe that a session is minted (`LH_access`/`LH_refresh` set) without the login-method policy having been enforced at issue time — whereas `POST /auth/login` for the same org would be refused by `enforce_login_auth_method`.

## Impact & CVSS 3.1

A session with a disallowed auth method can be issued, subject to the fail-open per-request re-check catching it later. Bounded, mitigated, narrow path. **CVSS 3.1 (`AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`)** — AC:H (specific flow + restrictive org config), low impact.

## Prerequisites

- An org that configures a restrictive login-method policy (default is unrestricted → no effect). Ability to drive the target's verify-email flow. No admin.

## Suggested fix

Call `enforce_login_auth_method(db_session, org_id, AUTH_METHOD_MAGIC_LOGIN)` in `api_verify_email` before `set_auth_cookies`, matching login/OAuth/magic-link/signup, so the policy is enforced at issue time rather than only by the fail-open per-request re-check.
