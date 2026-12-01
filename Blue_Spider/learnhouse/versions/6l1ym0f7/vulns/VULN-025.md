# VULN-025 — Draft activity / assignment disclosure via by-uuid reads (missing `published` gate)

- **Severity:** Low — content-gating bypass exposing draft (unpublished) activity and assignment bodies to any course reader; needs the non-enumerable uuid, and assignment answer keys are still stripped.
- **CVSS 3.1:** 4.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-28 (draft/lock-bypass family with VULN-005/006/015/026/027)
- **Category:** Broken object-level authorization / content-gating (CWE-639)
- **Location:** `apps/api/src/services/courses/activities/activities.py:116-157` (`get_activity`); `apps/api/src/services/courses/activities/assignments.py:1161-1193` (`read_assignment`), `:1196-1228` (`read_assignment_from_activity_uuid`); patched sibling list `:4204-4209`
- **Status:** CONFIRMED, reachable in this deployment.

## Description

The single-item by-uuid reads authorize on **course READ only** and never filter `published`, so an unpublished (draft) activity/assignment is returned to any course reader. `get_activity` strips *paywalled/locked* content but not *draft* status:

```python
# apps/api/src/services/courses/activities/activities.py:139-157  (get_activity)
await check_resource_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
has_paid_access = await check_ee_activity_paid_access(...)
activity_read = ActivityRead.model_validate(activity)
activity_read.content = activity_read.content if has_paid_access else {"paid_access": False}
await _apply_activity_lock(activity_read, activity, course, current_user, db_session)
return activity_read           # no `Activity.published` filter — a draft activity's body is returned
```
```python
# apps/api/src/services/courses/activities/assignments.py:1183-1193  (read_assignment)
await authorize_assignment_access(request, db_session, current_user, course_uuid, AccessAction.READ)
result = AssignmentRead.model_validate(assignment)   # no `Assignment.published` filter
...
return _apply_solution_visibility(result, assignment, unlocked=unlocked)   # answer key IS gated
```

`read_assignment_from_activity_uuid` (`:1196-1228`) is identical in shape. The **list** vector was already fixed — `get_assignments_from_course` filters `Assignment.published == True` for non-instructors (`:4208-4209`) — so only these single by-uuid reads leak. The answer key/model solution *is* stripped for non-instructors via `_apply_solution_visibility`; what leaks is the draft's **prompt/content** and existence.

Reachability: the routes use `Depends(get_current_user)` (admits anonymous → `AnonymousUser`), and `authorize_assignment_access` for a session delegates to `check_resource_access(READ)`. On a `public AND published` course, anonymous passes course-level READ, so a *draft* activity/assignment nested in a readable course is exposed. The activity/assignment **uuid** is not enumerable (unlike the integer-id VULN-005/015), which bounds the finding to Low.

## Why it's a vulnerability

Draft content is authored under the assumption it is invisible until published. Two endpoints that share the same course-READ authorization return different amounts of content than their hardened siblings (`get_course_chapters`, `get_assignments_from_course`) because they omit the non-editor `published` gate. A learner (or anonymous visitor on a public course) who obtains a draft's uuid — e.g. from a leaked link, an editor's screen-share, or another endpoint — reads pre-release material they should not see.

## Reproduction steps

1. On a public+published course, an instructor creates a **draft** (unpublished) activity and a **draft** assignment, and you learn their uuids (e.g. from a shared preview link).
2. Anonymously (or as any course reader) fetch them:
   ```bash
   curl -s "http://localhost:29562/api/v1/activities/<draft_activity_uuid>"
   curl -s "http://localhost:29562/api/v1/assignments/<draft_assignment_uuid>"
   ```
   → full draft activity body; full draft assignment (with the model answer stripped) — despite `published=False`.
3. Contrast the list endpoints (`GET /courses/{uuid}/assignments`) which correctly omit the draft.

## Impact & CVSS 3.1

Confidentiality of unreleased course/assignment content, bounded to courses the caller can READ (cross-org isolation holds; answer keys not exposed; uuid required). **CVSS 4.3 (`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)** — unauth on public courses, but needs the non-enumerable uuid, limited confidentiality.

## Prerequisites

- Course READ (anonymous on a public+published course, or any enrolled/authorized reader) **and** knowledge of the target draft's uuid. No admin/flag.

## Suggested fix

Add a non-editor `Activity.published`/`Assignment.published` filter to `get_activity`, `read_assignment`, and `read_assignment_from_activity_uuid` (mirroring `get_assignments_from_course:4208-4209` and `get_course_chapters`). Ideally centralize the paid/lock/`published` stripping in one helper so single-item and list reads cannot diverge — same fix family as VULN-005/006/015/026/027.
