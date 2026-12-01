# VULN-010 — Admin API ignores the token's `rights` scopes (over-privileged / leaked tokens)

- **Severity:** Medium
- **CVSS 3.1:** 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` (PR:L = possession of any org API token)
- **Confidence:** 9/10
- **Raw finding:** F-13 (root of the token-rights-blind class: VULN-007/F-02, VULN-011/F-37, VULN-022/F-56)
- **Category:** Broken function-level authorization / token-scope bypass (CWE-863)
- **Location:** `apps/api/src/routers/admin.py` + `apps/api/src/services/admin/admin.py` (all handlers); token rights validated at creation only in `apps/api/src/services/api_tokens/api_tokens.py`
- **Status:** CONFIRMED; reachable given an org API token.

## Description

Every `/api/v1/admin/*` handler gates on `_require_api_token` + `_resolve_org_slug` (org match + a "Pro plan" check) and `_get_user_in_org` — and **no handler consults `token_user.rights`**. Token rights are validated at *creation* (`api_tokens.py`, e.g. `validate_rights_structure`) precisely so scope is meaningful, but they are never enforced at *use*. In OSS the "Pro plan" gate in `_resolve_org_slug` (`admin.py:87-93`) is additionally a no-op (`plan_meets_requirement(..., "pro")` returns True in non-SaaS). So a token minted with, say, `courses:read` can invoke every admin operation: provision/enroll users, `change_user_role`, award/revoke certificates, `export_user_data` (PII), `anonymize_user`, `issue_user_token`, and the email-swap of VULN-007.

Contrast the routers that *do* enforce token rights — Zapier is *supposed* to (but doesn't, VULN-011), while usergroups/assignments/search/webhooks correctly call `authorization_verify_api_token_permissions`.

## Root cause

The admin router family relies solely on org-match + membership + a (OSS-void) plan check and omits the per-operation `rights` enforcement that the token model is designed around. Scope is validated at creation and then ignored.

## Reproduce steps

1. With any org API token (minted by an admin; in OSS the plan gate is void):
   ```http
   POST /api/v1/admin/{org_slug}/users        # provision a user with a token scoped only to courses:read
   Authorization: Bearer lh_...
   ```
   → succeeds despite the token lacking any user-management right.

## Exploitation scenario

- **Access needed:** possession of any valid org API token (a deliberately narrow one, or a leaked one).
- **Gain:** the token acts with the full authority of the admin API — the enabling condition for VULN-007 (email-swap ATO + `anonymize_user`).

## Impact assessment

Any narrowly-scoped or leaked token becomes omnipotent over the org's members and content. The blast radius is defined by what admin.py exposes (PII export, account destruction, role changes, token issuance). Reachability presupposes an admin issued a token, so this is a confused-deputy / defense-in-depth failure rather than a plain-user escalation — but it is exactly the property a scoped third-party integration token relies on.

## Suggested fix

Enforce the relevant `rights` bucket per admin operation via `authorization_verify_api_token_permissions` (mirroring the usergroups/assignments/search/webhooks routers). Fail closed when the token lacks the specific right. Do not rely on the org-match + plan check as the only gate.
