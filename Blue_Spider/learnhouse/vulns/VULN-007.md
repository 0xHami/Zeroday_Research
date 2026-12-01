# VULN-007 — Admin-API email-swap account takeover (+ destructive `anonymize_user`) via an over-privileged token

- **Severity:** High (impact) — **precondition-gated:** requires possession of any org API token
- **CVSS 3.1:** 8.5 — `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` (PR:L = possession of any org API token; A:H via `anonymize_user`)
- **Confidence:** 8/10 (code path confirmed; reachability conditioned on an admin-minted token existing)
- **Raw finding:** F-02 (enabled by VULN-010/F-13's token-rights-blindness)
- **Category:** Broken authorization / privilege escalation → account takeover (CWE-639, CWE-863)
- **Location:** `apps/api/src/services/admin/admin.py:1940-1999` (`update_user_profile`), `:2439-2512` (`anonymize_user`); routes `apps/api/src/routers/admin.py` `PATCH /{org_slug}/users/{user_id}`, `POST .../anonymize`
- **Status:** CONFIRMED code defect; reachable in this deployment **only if an org API token exists** (confused-deputy).

## Description

The headless Admin API's `update_user_profile` treats `email` as a normal updatable field and guards only org membership — it does **not** reset `email_verified` and does **not** call the impersonation guard its siblings use:

```python
# apps/api/src/services/admin/admin.py
:1934-1937  _USER_UPDATABLE_FIELDS = {... "email" ...}
:1948       user = await _get_user_in_org(db, org_id, user_id)     # membership only
:1984-1986  setattr(user, "email", new_email)                      # email_verified NOT reset
```
`anonymize_user` (`:2439-2512`) has the same org-only guard and scrubs the **global** `User` row (email/username/password) + invalidates sessions.

The sibling impersonation guard `_check_token_can_impersonate` (`:133`, refuses superadmin and Admin/Maintainer targets) is called by `issue_user_token` / `issue_magic_link` / `change_user_role` but **not** by `update_user_profile` / `anonymize_user`. And per VULN-010 no admin handler consults the token's `rights`. In OSS the `_resolve_org_slug` "Pro plan" gate (`:87-93`) is bypassed (`plan_meets_requirement(..., "pro")` returns True in OSS), so any valid org API token qualifies regardless of plan or configured scope.

**Precondition (from cross-cutting verification):** org API tokens are mintable **only by an Admin/superadmin** (`api_tokens.py:123` gates on `roles.action_create`, which Maintainer/User lack). So this is a *confused-deputy* escalation — a token deliberately scoped narrow (e.g. `courses:read`) for a third-party integration, or a leaked token, becomes able to take over member accounts including a member-superadmin.

## Root cause

`update_user_profile`/`anonymize_user` omit `_check_token_can_impersonate` (unlike their siblings) and never consult the token's `rights` (VULN-010), while `email` is updatable and `email_verified` is not forced false. The token's scope, validated at creation, is not enforced at use.

## Reproduce steps

1. Obtain any org API token `lh_…` for the org (in OSS any plan; in practice minted by an admin — the threat model is a scoped/leaked integration token).
2. Swap a privileged member's email:
   ```http
   PATCH /api/v1/admin/{org_slug}/users/{victim_id}
   Authorization: Bearer lh_...
   Content-Type: application/json

   {"email":"attacker@evil.example"}
   ```
3. Trigger password reset / magic-login for `attacker@evil.example` in that org → the credential is mailed to the attacker.
4. Log in as the victim (org Admin, or member-superadmin) → takeover crossing the very boundary `_check_token_can_impersonate` exists to protect.
5. (Optional destructive) `POST /api/v1/admin/{org_slug}/users/{victim_id}/anonymize` irreversibly scrubs the victim's global account.

## Exploitation scenario

- **Access needed:** possession of any org API token (a narrowly-scoped or leaked one suffices — rights are not enforced here).
- **Gain:** org-Admin and platform-**superadmin** (if a member) account takeover; `anonymize_user` gives irreversible cross-member destructive lockout.

## Impact assessment

High impact (privileged/superadmin ATO + destructive account scrub) but gated on a token existing — so its practical severity depends on whether the org issued API tokens to integrations/third parties. This is the flagship consequence of VULN-010 (token-rights-blindness); the same class recurs in VULN-011/F-37 (Zapier) and VULN-022/F-56 (discussion moderation).

## Suggested fix

- Call `_check_token_can_impersonate(target_user, org_id, db)` at the top of `update_user_profile` and `anonymize_user`.
- On email change, force `email_verified=False`/`email_verified_at=None` (match the interactive path) and invalidate outstanding verification/reset tokens.
- Enforce the token's `rights` bucket on every `/admin/*` operation (VULN-010) rather than only at creation.
