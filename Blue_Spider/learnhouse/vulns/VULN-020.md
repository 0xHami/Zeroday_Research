# VULN-020 — `POST /usergroups/` grants any org member (missing `usergroups.action_create` enforcement)

- **Severity:** Low — a broken-function-level-authorization contract gap; impact is limited to orphan empty usergroups because the add-members step re-checks the right.
- **CVSS 3.1:** 4.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`
- **Confidence:** 9/10 (full path confirmed)
- **Raw finding:** F-53
- **Category:** Broken function-level authorization / missing authorization (CWE-862)
- **Location:** `apps/api/src/services/users/usergroups.py:137-148` (`create_usergroup`); `apps/api/src/security/rbac/rbac.py:202-204` and `:477-494` (`authorization_verify_based_on_roles_and_authorship`)
- **Status:** CONFIRMED, reachable in this deployment.

## Description

`create_usergroup` enforces only org **membership** and then calls the local `rbac_check` with **no `org_id`**, which routes the check away from the granular permission path:

```python
# apps/api/src/services/users/usergroups.py:137-148
await require_org_membership(
    resolve_acting_user_id(current_user), usergroup_create.org_id, db_session)
# RBAC check
await rbac_check(
    request, usergroup_uuid="usergroup_X", current_user=current_user,
    action="create", db_session=db_session)          # org_id defaults to None
```

With `org_id=None`, the helper falls into `authorization_verify_based_on_roles_and_authorship` instead of `require_org_role_permission(..., "usergroups", "action_create")`. That function treats *any* create as authored:

```python
# apps/api/src/security/rbac/rbac.py:202-204  (author-create shortcut)
if action == "create":
    return True  # Allow creation if user is authenticated
```
```python
# apps/api/src/security/rbac/rbac.py:477-494  (…roles_and_authorship)
isAuthor = await authorization_verify_if_user_is_author(request, user_id, action, element_uuid, db_session)
...
if isAuthor or isRole:
    return True     # granted before usergroups.action_create is ever consulted
```

So the only real gate on creation is `require_org_membership` — a default role-4 user, whose seeded role has `usergroups.action_create=False`, still creates usergroups. The compensating detail that keeps this Low: `add_users_to_usergroup` passes `org_id=usergroup.org_id` into `rbac_check`, correctly routing to `require_org_role_permission`, so the attacker cannot **populate** the group they just created. Contrast `create_role` (`services/roles/roles.py:34-58`), which requires an `org_id` and calls `require_org_role_permission(..., "roles", "action_create")` — the pattern `create_usergroup` should have followed.

## Why it's a vulnerability

The product models a `usergroups.action_create` permission and denies it to the base member role, expressing an explicit trust boundary ("ordinary members may not create usergroups"). The create path silently ignores that boundary because it passes the check through the authorship shortcut rather than the org-role permission. It is a broken-access-control contract violation even though the reachable damage is modest.

## Reproduction steps

1. Create/önboard an ordinary member (default role 4) in org `default` on `http://localhost:29562` (self-signup, or admin-provision a non-privileged user).
2. As that member, create a usergroup:
   ```http
   POST http://localhost:29562/api/v1/usergroups/
   Cookie: LH_access=<member JWT>
   Content-Type: application/json

   {"name":"orphan","description":"x","org_id":1}
   ```
   **Expected:** 403 (member lacks `usergroups.action_create`). **Actual:** 201 / usergroup created.
3. Confirm the boundary that *is* enforced: `POST /api/v1/usergroups/{ug_id}/users` (add members) → 403, because that path passes `org_id` and hits `require_org_role_permission`.

## Impact & CVSS 3.1

Integrity/clutter only: an unprivileged member can spawn arbitrary empty usergroups (admin-console noise, potential confusion in cohort management) but cannot add members or lock content to them. **CVSS 4.3 (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`)** — network, low complexity, low privilege, limited integrity impact, no confidentiality/availability.

## Prerequisites

- Any authenticated org member (the lowest role). No admin, no special flag; communities/usergroups features are available in OSS.

## Suggested fix

Pass `org_id=usergroup_create.org_id` into `rbac_check` in `create_usergroup` (as `add_users_to_usergroup` already does and as `create_role` does), so the check routes to `require_org_role_permission("usergroups","action_create")` and fails closed for members lacking the right.
