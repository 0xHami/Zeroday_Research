# VULN-005 — Activity content-gating bypass (usergroup-lock / draft) via `GET /activities/id/{activity_id}` (enumerable IDOR)

- **Severity:** High
- **CVSS 3.1:** 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-04 (draft/lock-bypass family with VULN-006/F-50, VULN-015/F-51, and Low F-28/F-38/F-57)
- **Category:** Broken object-level authorization (CWE-639) — content-gating bypass
- **Location:** `apps/api/src/services/courses/activities/activities.py:331-356` (`get_activityby_id`); route `apps/api/src/routers/courses/activities/activities.py:284-307`
- **Status:** CONFIRMED, reachable (anonymous) in this deployment.

## Description

The by-integer-id activity read applies only a course-level READ check and then returns the **full** activity, with none of the per-activity gating the by-uuid sibling performs:

```python
# apps/api/src/services/courses/activities/activities.py  (get_activityby_id)
:354  await check_resource_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
:356  return ActivityRead.model_validate(activity)     # no lock/draft/paywall stripping
```
Contrast the safe sibling `get_activity` (by uuid, `:116-157`), which applies `check_ee_activity_paid_access` (`:143`, content-strip `:151`) **and** `_apply_activity_lock` (`:155`, blanks `content`/`details` for `lock_type ∈ {restricted, authenticated}`).

The route `GET /api/v1/activities/id/{activity_id}` uses `Depends(get_current_user)` (admits `AnonymousUser`), and `activity_id` is `Activity.id` — a **sequential integer**, so it is directly enumerable. Course READ is granted to anonymous on any `public AND published` course (`security/rbac/resource_access.py:194-210`), so the caller only needs to reach a public course; the *target* activity within it may itself be draft (`published=False`) and/or usergroup-locked, and its full body is still returned.

## Root cause

`get_activityby_id` omits the `check_ee_activity_paid_access` + `_apply_activity_lock` (+ non-editor `published`) stripping that `get_activity` performs. Two endpoints that require the *same* course-READ authorization return *different* amounts of content; the by-id one leaks the restricted material, and its integer key makes bulk harvesting trivial.

## Reproduce steps

```bash
# Anonymous, against a public+published course:
for id in $(seq 1 500); do
  curl -s "https://TARGET/api/v1/activities/id/$id"
done
# Each returns full content/details, including usergroup-restricted and draft activities.
# The same activity via the uuid route is blanked:
curl -s "https://TARGET/api/v1/activities/<activity_uuid>"   # -> content stripped / lock applied
```

## Exploitation scenario

- **Role needed:** none (anonymous) against a public+published course; or any user who can READ a private course.
- **Gain:** full content of usergroup/cohort-restricted activities the caller is not enrolled in, and of unpublished/draft activities — enumerable by integer id across every readable course. (The EE paywall-bypass angle is moot in this OSS build — no EE payments — so the concrete impact is cohort-lock and draft disclosure.)

## Impact assessment

Within-course access-control bypass: any anonymous visitor harvests restricted/drip and pre-release (draft) activity bodies in bulk by walking integer ids. Cross-org isolation still holds (course READ is required). This is the strongest member of the content-gating-bypass family because it needs no auth and the id is enumerable. Complements VULN-006 (version history) and VULN-015 (chapters), which reach the same restricted material by other endpoints.

## Suggested fix

Route `get_activityby_id` through the same `check_ee_activity_paid_access` + `_apply_activity_lock` (+ a `published` gate for non-editors) as `get_activity` — ideally resolve the integer id to the activity uuid and call the shared `get_activity` implementation so the two endpoints cannot drift again. Apply the identical stripping to VULN-006/F-50 and VULN-015/F-51.
