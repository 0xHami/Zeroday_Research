# VULN-021 — Course CONTRIBUTOR can publish/unpublish a course (`published` not treated as a sensitive field)

- **Severity:** Low — a non-owner contributor can flip a course's publish state (sabotage a live course, or prematurely release a draft); `public` (anonymous visibility) remains correctly owner-gated.
- **CVSS 3.1:** 4.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`
- **Confidence:** 9/10 (full path confirmed)
- **Raw finding:** F-54
- **Category:** Broken function-level authorization / mass assignment (CWE-639, CWE-915)
- **Location:** `apps/api/src/services/courses/courses.py:819-826` (`sensitive_fields_updated`), `:856-861` (owner-only gate), `:866-869` (generic setattr); contributor→author at `apps/api/src/security/rbac/resource_access.py:771-780`
- **Status:** CONFIRMED, reachable in this deployment.

## Description

`update_course` runs an ordinary `check_resource_access(..., UPDATE)` (`:817`) and then adds an **owner-only** guard for a specific whitelist of access-control fields — but that whitelist covers only `public` and `open_to_contributors`, **not** `published`:

```python
# apps/api/src/services/courses/courses.py:819-826
sensitive_fields_updated = []
if course_object.public is not None:
    sensitive_fields_updated.append("public")
if course_object.open_to_contributors is not None:
    sensitive_fields_updated.append("open_to_contributors")
```
```python
# :856-861  — owner/admin gate runs ONLY when a sensitive field is present
if not (is_course_owner or is_admin_or_maintainer):
    raise HTTPException(status_code=403,
        detail=f"You must be the course owner (CREATOR or MAINTAINER) or have admin role to change access settings: ...")
```
```python
# :866-869  — everything else (incl. published) applied by the generic loop
for var, value in vars(course_object).items():
    if value is not None:
        setattr(course, var, value)
```

Because `published` is not in `sensitive_fields_updated`, it never triggers the owner check and is applied by the generic `setattr` loop, gated only by the earlier `UPDATE` access check. And `UPDATE` is granted to any **ACTIVE CONTRIBUTOR**, because `_is_resource_author` counts CONTRIBUTOR as a valid authorship:

```python
# apps/api/src/security/rbac/resource_access.py:771-780
valid_authorships = [ResourceAuthorshipEnum.CREATOR, ResourceAuthorshipEnum.MAINTAINER, ResourceAuthorshipEnum.CONTRIBUTOR]
is_valid = (resource_author.authorship in valid_authorships
            and resource_author.authorship_status == ResourceAuthorshipStatusEnum.ACTIVE)
```

So a non-owner contributor can send `{"published": false}` (or `true`) and change the course's release state, while the more-dangerous `public` flag stays correctly owner-gated. (Anonymous callers cannot reach this — the write path denies `user_id == 0` at `resource_access.py:394-401`.)

## Why it's a vulnerability

The publish state is an integrity/availability-relevant control: unpublishing hides a live course from its learners (denial of the course), and publishing releases draft material before the owner intended. The code clearly *intends* release/visibility changes to be owner-only — it built a whitelist and an owner gate for exactly that — but omitted `published` from the list, so a lower-trust collaborator crosses the owner boundary for that field. This is a broken-authorization / mass-assignment defect (an un-whitelisted field reachable through the generic setattr).

## Reproduction steps

1. As a course CREATOR, create a course and add a second user as a CONTRIBUTOR (course authors page), and publish the course.
2. As that contributor (not the owner), unpublish it:
   ```http
   PUT http://localhost:29562/api/v1/courses/{course_uuid}
   Cookie: LH_access=<contributor JWT>
   Content-Type: application/json

   {"published": false}
   ```
   **Expected:** 403 (only owner/admin change release state). **Actual:** 200 and the course is unpublished (disappears from public listings).
3. Confirm the boundary that *is* enforced: send `{"public": false}` → 403 with the "must be the course owner … to change access settings" message.

## Impact & CVSS 3.1

Integrity + availability of a course, scoped to a course the attacker already contributes to: sabotage (unpublish a live course) or premature disclosure (publish a draft). No confidentiality gain (contributors can already read the course). **CVSS 4.3 (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`)** — low privilege (contributor), limited integrity + availability.

## Prerequisites

- An ACTIVE CONTRIBUTOR (non-owner) on the target course. Course collaboration is a core feature (no plan gate). No admin, no special flag.

## Suggested fix

Add `published` to `sensitive_fields_updated` so it is subject to the same CREATOR/MAINTAINER/admin owner gate as `public`/`open_to_contributors`.
