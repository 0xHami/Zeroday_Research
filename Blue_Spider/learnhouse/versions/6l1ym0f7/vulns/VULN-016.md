# VULN-016 — Unauthenticated disclosure of the organization config (security posture, plan, overrides)

- **Severity:** Low–Medium
- **CVSS 3.1:** 5.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-35
- **Category:** Information exposure (CWE-200) — security-posture recon
- **Location:** `apps/api/src/services/orgs/orgs.py:56-77` (`_build_org_read_with_resolved`), `:80-144` (`get_organization_by_uuid`/`by_slug`), `:2082-2083` (the `read` no-op)
- **Status:** CONFIRMED, reachable unauthenticated on the `default` org.

## Description

The public org-read endpoints serialize the **entire** stored config dict to anyone:

```python
# apps/api/src/services/orgs/orgs.py
:2082-2083  # rbac_check("read", ...) short-circuits: `if action == "read": return True`  (documented as NOT an authorization gate)
:56-77      _build_org_read_with_resolved(...)  # serializes the full org_config.config + resolved_features into OrganizationRead.config
```
`get_organization_by_slug` (`:108-144`) and `_by_uuid` (`:80-105`) call this after the no-op read check, so the response includes `admin_toggles.security` — `require_2fa`, `require_2fa_grace_days`, `require_2fa_enabled_at`, `allowed_auth_methods` (`db/organization_config.py:142-166`) — plus `overrides` (comp-grant notes), `plan`, feature toggles, and full `customization`. The routers admit anonymous (`get_non_api_token_user` → `AnonymousUser`, not rejected).

**Tempering (correction to raw finding):** `organization_config` holds **no credentials** — there are no SMTP/OAuth/API-key fields in the model — so this leaks security *posture* + plan + overrides, not secrets. `allowed_auth_methods` is also legitimately needed by the anonymous login UI. Hence Low–Medium, narrower than "config secrets."

## Root cause

The public org read serializes the whole config via a single `OrganizationRead` model with no public/member projection split, behind a `rbac_check("read")` that is intentionally a no-op — exactly the pattern the code's own comment warns against for non-public org data.

## Reproduce steps

```bash
curl -s https://TARGET/api/v1/orgs/slug/default | jq '.config.config.admin_toggles.security, .config.config.plan, .config.config.overrides'
```

## Exploitation scenario

- **Access needed:** none (unauthenticated); only the public org slug.
- **Gain:** an attacker reads the org's exact auth posture (e.g. *password enabled + `require_2fa:false`* → a prime credential-stuffing target, especially chained with VULN-008's rate-limit bypass), session-sharing policy, plan, and internal override notes.

## Impact assessment

A cross-tenant/cross-org recon primitive and a targeting aid for the auth-abuse chain (VULN-008 + F-15/F-16). Not credential disclosure. Directly contradicts the codebase's own guidance ("Never guard org-scoped data that is not public … config secrets … with `rbac_check(..., 'read', ...)`").

## Suggested fix

Return only the public subset the signup/landing UI needs (branding, customization, signup mode/fields, `allowed_auth_methods` if required for the login UI); strip `admin_toggles.security`, `overrides`, `plan` and other internal keys for non-members via a dedicated public projection model distinct from the member/admin one.
