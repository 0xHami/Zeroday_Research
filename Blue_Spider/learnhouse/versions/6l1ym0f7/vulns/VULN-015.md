# VULN-015 — `GET /chapters/{chapter_id}` returns draft (unpublished) activities with full content (enumerable int id)

- **Severity:** Medium
- **CVSS 3.1:** 5.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-51 (draft/lock-bypass family; enumerable-id flavor)
- **Category:** Unreleased-content disclosure / BOLA (CWE-639)
- **Location:** `apps/api/src/services/courses/chapters.py:95-141` (`get_chapter`); route `apps/api/src/routers/courses/chapters.py:67`
- **Status:** CONFIRMED, reachable (anonymous) in this deployment.

## Description

`get_chapter` performs the course READ check but then selects the chapter's activities with **no `Activity.published` filter** and returns full content:

```python
# apps/api/src/services/courses/chapters.py  (get_chapter)
:122  await check_resource_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
:125-130  statement = select(Activity).join(ChapterActivity, ...).where(ChapterActivity.chapter_id == chapter_id)  # no published filter
:136  activities=[ActivityRead(**a.model_dump()) for a in activities]   # full content
:139  await _apply_locks_to_chapters([chapter], course, current_user, db_session)  # strips LOCKED only, not drafts
```
The sibling listing `get_course_chapters` filters `Activity.published == True` for non-editors (`:299-300, 354-355`) and even blanks `content` in its projection (`:336`); `get_chapter` does neither. `_apply_locks_to_chapters` (`:378-457`) blanks content only for `lock_type == "restricted"` (`:454-456`); a draft (`published=False`, default `lock_type="public"`) is returned in full. The route uses `Depends(get_current_user)` (anonymous allowed) and `chapter_id` is a **sequential integer**.

## Root cause

`get_chapter` omits the non-editor `published` filter (and content stripping) that its listing sibling `get_course_chapters` applies; the lock helper does not cover drafts.

## Reproduce steps

```bash
for id in $(seq 1 300); do curl -s "https://TARGET/api/v1/chapters/$id"; done
# For any readable course (anonymous on public+published), returns every draft activity's name/content/details.
```

## Exploitation scenario

- **Access needed:** none (anonymous) on a public+published course; or any reader of a private course.
- **Gain:** full content of unpublished/draft activities within a readable course, in one call per chapter, enumerable by integer id.

## Impact assessment

Within-course disclosure of pre-release/draft activity content; bounded to courses the caller can READ (cross-org isolation holds). Same family as VULN-005/VULN-006 via a distinct endpoint and integer-enumerable.

## Suggested fix

In `get_chapter`, filter `Activity.published == True` for non-editors (mirroring `get_course_chapters`), and route content through the same paid/lock stripping as `get_activity`.
