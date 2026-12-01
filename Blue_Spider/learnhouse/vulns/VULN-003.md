# VULN-003 — Vertical privilege escalation: Maintainer → Admin via the role-assignment endpoint

- **Severity:** High
- **CVSS 3.1:** 7.2 — `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` (PR:H because a Maintainer is an elevated, but explicitly non-admin, role)
- **Confidence:** 9/10 (full code path confirmed)
- **Raw finding:** F-01 (root cause shared with VULN-012/F-39)
- **Category:** Broken function-level authorization / vertical privesc (CWE-269)
- **Location:** `apps/api/src/security/rbac/rbac.py:450-457`; sink `apps/api/src/services/orgs/users.py:764` (`update_user_role`)
- **Status:** CONFIRMED, reachable in this deployment.

## Description

The org-scoped authorization primitive `authorization_verify_based_on_org_admin_status` decides "is this caller an org admin?" purely from **role membership**, never consulting the role's granular `rights`:

```python
# apps/api/src/security/rbac/rbac.py:450-457
... .where(UserOrganization.role_id.in_(ADMIN_OR_MAINTAINER_ROLE_IDS)) ...
```
`ADMIN_OR_MAINTAINER_ROLE_IDS = {1, 2}` (`security/rbac/constants.py`). Every org write action routes its authorization through this gate via the org `rbac_check` (`apps/api/src/services/orgs/orgs.py`), so a **Maintainer (role 2)** passes the same `"update"`/`"delete"` gate as an Admin (role 1).

But the seeded Maintainer role is explicitly *not* an org administrator. From `apps/api/src/services/setup/setup.py:148-217` (`name="Maintainer" … description="Mid-level manager, wide permissions but no platform control"`):
```python
organizations=Permission(action_create=False, action_read=True, action_update=False, action_delete=False),  # :188-193
roles=Permission(action_create=False, action_read=True, action_update=False, action_delete=False),           # :212-217
```
These granular denials (`organizations.action_update=False`, `roles.action_update=False`) are exactly what should stop a Maintainer from managing members' roles or org settings — but the `{1,2}`-membership shortcut never reads them.

The role-assignment sink then trusts an arbitrary target role:
```python
# apps/api/src/services/orgs/users.py  (update_user_role, ~:764)
:794  await rbac_check(request, org.org_uuid, current_user, "update", db_session)   # Maintainer passes
      # role resolved GLOBALLY by uuid, no grantability/scope check
:834-835  user_org.role_id = role_id     # assigns role_global_admin (id 1)
```
The only adjacent guards do not stop promotion: the last-admin guard (`:808-816`) blocks *demotion* of the sole admin but explicitly allows promotion, and the seat-limit backstop `enforce_admin_seat_limit_for_role_change` (`:832`) is a **no-op in OSS** (`check_admin_seat_limit` returns early on `_is_non_saas()`, `security/features_utils/usage.py:778-779`).

## Root cause

`authorization_verify_based_on_org_admin_status` equates `role_id ∈ {1,2}` with "org admin" and never consults the granular `organizations`/`roles` rights, so a Maintainer — whose role is seeded with `organizations.action_update=False` and `roles.action_update=False` — clears every org-admin authorization check. `update_user_role` compounds this by resolving the target role globally with no check that the caller may grant it.

## Reproduce steps

1. Authenticate as an org Maintainer (role 2) of org `{org_id}`, user id `{own_id}`.
2. Promote yourself to Admin:
   ```http
   PUT /api/v1/orgs/{org_id}/users/{own_id}/role/role_global_admin
   Cookie: LH_access=<maintainer JWT>
   ```
   → `{"detail":"User role updated"}`.
3. On the next request the session role cache is invalidated; the caller is now Admin (role 1) of the org.

## Exploitation scenario

- **Role needed:** org Maintainer (role 2) — a role the product defines as having no org/role-management authority.
- **Steps/gain:** a single `PUT …/role/role_global_admin` promotes the Maintainer to Admin. From Admin, the same `{1,2}`-only gate already let the Maintainer (and now trivially the Admin) delete the org (`delete_org`), wipe content (`wipe_org_content`), remove members (VULN-012/F-39), and set `org.scripts` — arbitrary `<script>` injected on every org page (org-wide stored XSS via F-32).

## Impact assessment

Complete collapse of the Admin/Maintainer trust boundary: any Maintainer becomes a full org Admin and can destroy or take over the organization and all its content and members. Chains with VULN-012 (a Maintainer first removes all co-admins) and with the XSS findings (org-wide `org.scripts` injection, or stealing a superadmin's session to reach platform superadmin). This is the single most impactful reachable, no-precondition privilege escalation in the audit.

## Suggested fix

- In `update_user_role`, require the caller to actually hold `roles.action_update` (or restrict to `ADMIN_ROLE_ID`), refuse to assign a role the caller does not itself hold, and refuse a `TYPE_GLOBAL` admin/maintainer role unless the caller is an admin/superadmin.
- More broadly, fix the root cause: `authorization_verify_based_on_org_admin_status` should consult the granular `organizations`/`roles` rights rather than treating `{1,2}` as admin — this also closes VULN-012/F-39 and the Maintainer half of the org-config setters.
