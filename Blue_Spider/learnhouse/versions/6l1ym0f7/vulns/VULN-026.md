# VULN-026 — Draft assignment-**task** content via by-uuid task reads (missing `published` gate)

- **Severity:** Low — the task-read endpoints leak draft exam **prompts** to any course reader (answer keys are still stripped); needs the non-enumerable task/assignment uuid.
- **CVSS 3.1:** 4.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 8/10
- **Raw finding:** F-57 (draft/lock-bypass family; same component as CVE-2025-12270)
- **Category:** Broken object-level authorization / content-gating (CWE-639)
- **Location:** `apps/api/src/services/courses/activities/assignments.py:1571-1625` (`read_assignment_tasks`), `:1628-1680` (`read_assignment_task`); contrast the published-filtered list at `:4208-4209`
- **Status:** CONFIRMED, reachable in this deployment.

## Description

Both assignment-task reads gate on course READ via `authorize_assignment_access` and never consult `Assignment.published`. The answer key is stripped for non-instructors, but the draft **task prompt** (`read.contents`) is returned:

```python
# apps/api/src/services/courses/activities/assignments.py:1604-1625  (read_assignment_tasks)
await authorize_assignment_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
is_instructor = await _is_assignment_instructor(request, current_user, course.course_uuid, db_session)
reveal_to_student = (not is_instructor and await _student_may_see_answer_key(current_user, assignment, db_session))
result = []
for assignment_task in (await db_session.execute(statement)).scalars().all():
    read = AssignmentTaskRead.model_validate(assignment_task)
    if not is_instructor:
        read.contents = _strip_answer_key(read.contents, keep_answer_keys=reveal_to_student)
    result.append(read)          # returned regardless of Assignment.published
```
```python
# :1666-1680  (read_assignment_task) — same shape, single task
await authorize_assignment_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
read = AssignmentTaskRead.model_validate(assignmenttask)
is_instructor = await _is_assignment_instructor(...)
if not is_instructor:
    read.contents = _strip_answer_key(read.contents, keep_answer_keys=await _student_may_see_answer_key(...))
return read
```

Neither adds the `Assignment.published == True` predicate that `get_assignments_from_course` applies for non-instructors (`:4208-4209`). So a draft assignment's tasks — the exam questions/prompts — are readable by any course reader who has the task uuid, before the assignment is published. The route is `Depends(get_current_user)` (anonymous admitted); on a public+published course anonymous passes course READ.

## Why it's a vulnerability

An instructor drafts an assignment's tasks (quiz/exam prompts) under the assumption they are hidden until publication. These endpoints return that draft prompt content after only a course-READ check, diverging from the hardened list endpoint. The exposure is narrower than a full answer-key leak (keys are stripped), but pre-release exam prompts are still sensitive (they enable preparation/cheating and reveal unreleased material). This is the assignment-task instance of the content-gating-bypass family and lives in the same component the public CVE-2025-12270 targets (the assignment `sub_file` sink) — adjacent but distinct.

## Reproduction steps

1. On a public+published course, an instructor creates an activity holding a **draft** (unpublished) assignment with tasks; you obtain the assignment/task uuids (e.g. via a shared link or another leak).
2. As any course reader (or anonymous on a public course), read the draft tasks:
   ```bash
   curl -s "http://localhost:29562/api/v1/assignments/{assignment_uuid}/tasks"
   curl -s "http://localhost:29562/api/v1/assignments/tasks/{assignment_task_uuid}"
   ```
   → draft task prompt content (`contents`) with answer keys stripped, despite `published=False`.
3. Contrast `GET /courses/{uuid}/assignments`, which omits the draft assignment entirely for non-instructors.

## Impact & CVSS 3.1

Confidentiality of unreleased exam prompts, bounded to readable courses; answer keys not exposed; uuid required. **CVSS 4.3 (`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)**.

## Prerequisites

- Course READ (anonymous on public+published, or any authorized reader) **and** the target task/assignment uuid. No admin/flag.

## Suggested fix

Filter on `Assignment.published == True` for non-instructors in both `read_assignment_tasks` and `read_assignment_task`, mirroring `get_assignments_from_course:4208-4209`; centralize with the VULN-025 fix.
