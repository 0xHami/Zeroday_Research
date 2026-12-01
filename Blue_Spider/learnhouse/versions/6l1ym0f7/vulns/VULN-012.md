# VULN-012 — `DELETE /orgs/{org_id}/users/all` has no last-admin guard → a Maintainer removes every other admin

- **Severity:** Medium
- **CVSS 3.1:** 6.5 — `AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H` (PR:H = Maintainer; availability/governance)
- **Confidence:** 9/10
- **Raw finding:** F-39 (shares VULN-003/F-01's `{1,2}==admin` root cause)
- **Category:** Broken function-level authorization + missing last-admin invariant (CWE-269)
- **Location:** `apps/api/src/services/orgs/users.py:714-761` (`remove_all_users_from_org`)
- **Status:** CONFIRMED, reachable in this deployment.

## Description

The bulk member-removal service is gated on the org `rbac_check(..., "delete", ...)` (`:737`), which — via `authorization_verify_based_on_org_admin_status` — passes for `role_id ∈ {1,2}`, i.e. **Maintainer as well as Admin** (same root cause as VULN-003). It preserves only the caller (`keep_user_id = resolve_acting_user_id(current_user)`, `:740`) and deletes all other `UserOrganization` rows with **no "keep at least one admin" check** — unlike its siblings `remove_user_from_org` (`:570-580`) and `remove_batch_users_from_org` (`:681-687`), which both protect the last admin. The route's OpenAPI doc claims "Admin only" (`routers/orgs/orgs.py:331-343`), which the code does not enforce.

## Root cause

Two defects compound: (1) the `{1,2}`-membership authorization treats Maintainer as admin (VULN-003 root cause), and (2) this endpoint uniquely omits the last-admin guard its siblings apply.

## Reproduce steps

```http
DELETE /api/v1/orgs/{org_id}/users/all
Cookie: LH_access=<maintainer JWT>
```
→ every other member (including all Admins) is removed; the Maintainer is left as the sole privileged member.

## Exploitation scenario

- **Role needed:** org Maintainer (role 2).
- **Gain:** destructive removal of all co-admins and members, leaving the Maintainer alone — who then self-promotes to Admin via VULN-003 (`PUT …/role/role_global_admin`) to consolidate a full org takeover.

## Impact assessment

Availability + governance: a Maintainer can decapitate the org's administration and take sole control. Chains tightly with VULN-003 (remove co-admins, then self-promote). Bounded to a single org (no cross-tenant reach in this deployment).

## Suggested fix

Apply the same last-admin guard the sibling removers use (refuse to delete the final admin), and restrict this endpoint to `ADMIN_ROLE_ID` — plus fix the underlying `{1,2}==admin` equivalence in `authorization_verify_based_on_org_admin_status` (VULN-003).
