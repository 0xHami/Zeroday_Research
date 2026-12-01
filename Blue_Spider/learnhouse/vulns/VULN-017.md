# VULN-017 — `POST /trail/start` trusts body-supplied `user_id`/`org_id` (BOLA write / mass assignment)

- **Severity:** Low–Medium
- **CVSS 3.1:** 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L` (integrity/pollution write, not disclosure)
- **Confidence:** 9/10
- **Raw finding:** F-12
- **Category:** BOLA write / mass assignment (CWE-639)
- **Location:** `apps/api/src/services/trail/trail.py:104-139` (`create_user_trail`); model `apps/api/src/db/trails.py:8-34`; route `apps/api/src/routers/trail.py:33`
- **Status:** CONFIRMED, reachable in this deployment.

## Description

`TrailCreate` exposes both `org_id` and `user_id` (`db/trails.py:8-14, 33-34`), and `create_user_trail` inserts the body verbatim:

```python
# apps/api/src/services/trail/trail.py  (create_user_trail)
:116-117  # duplicate check keyed on the CALLER: Trail.user_id == user.id  (so it never matches a spoofed victim id)
:127  Trail.model_validate(trail_object)     # carries body user_id
:131  # org_id re-assigned from body; user_id NEVER overridden to user.id
```
There is no `require_org_membership` and no RBAC check on the route (only `require_courses_feature` + authentication). The dedup check keys on the caller's id, so it never matches when a victim `user_id` is supplied — the row is always inserted, repeatably.

## Root cause

The handler binds `user_id`/`org_id` straight from the request body instead of forcing `user_id = user.id` and verifying org membership; `TrailCreate` should not expose those fields.

## Reproduce steps

```http
POST /api/v1/trail/start
Cookie: LH_access=<any authenticated user>
Content-Type: application/json

{"org_id": <any_org>, "user_id": <victim_id>}
```
→ creates a Trail row owned by the victim, in an org the attacker isn't a member of, repeatable (no unique constraint — see F-63).

## Exploitation scenario

- **Access needed:** any authenticated user.
- **Gain:** create duplicate/foreign-owned enrollment containers → fragments a victim's progress reads (`.first()` picks one row), injects cross-org rows, and enables DB bloat. **Not** data disclosure — the sensitive child writes (`add_activity_to_trail`, `add_course_to_trail`) still call `check_resource_access`, so this is confined to the empty Trail container.

## Impact assessment

Data-integrity/pollution and minor cross-org row injection; bounded (no read/entitlement gain). Overlaps the missing-unique-constraint family (F-17/F-63).

## Suggested fix

Set `trail.user_id = user.id` (ignore the body), call `require_org_membership(user.id, org_id)`, remove `user_id`/`org_id` from `TrailCreate`, and add a unique constraint on `(user_id, org_id)`.
