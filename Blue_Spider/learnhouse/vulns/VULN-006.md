# VULN-006 — Activity version-history endpoints bypass usergroup-lock and draft gating

- **Severity:** High
- **CVSS 3.1:** 7.1 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (slightly below VULN-005: needs the activity uuid + existing version history)
- **Confidence:** 8/10
- **Raw finding:** F-50 (draft/lock-bypass family)
- **Category:** Broken object-level authorization (CWE-639) — content-gating bypass, incl. historical revisions
- **Location:** `apps/api/src/services/courses/activities/versioning.py:84-147` (`get_activity_versions`) and `:150-213` (`get_activity_version`); routes `apps/api/src/routers/courses/activities/activities.py:134,166`
- **Status:** CONFIRMED, reachable (anonymous) in this deployment.

## Description

Both version-history reads authorize on course READ only and return the stored revision `content` verbatim, with no paid-access check, no `_apply_activity_lock`, and no `published` filter:

```python
# apps/api/src/services/courses/activities/versioning.py  (get_activity_versions; get_activity_version identical shape)
:119  await check_resource_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
:139  content=version.content,   # returned verbatim — no lock/draft/paid gating
```

The routes use `Depends(get_current_user)` (anonymous allowed). The `versioning` feature gate (`check_feature_access("versioning")`, `:107/:171`) passes on any plan in OSS. Anonymous gets course READ on a `public AND published` course; the course structure exposes the `activity_uuid` of restricted-but-published activities (chapters/TOC), so the attacker is handed the uuids needed. Unlike the current-state read, this endpoint additionally exposes **prior revisions** (up to `MAX_ACTIVITY_VERSIONS = 20`), including content that was once draft.

## Root cause

`get_activity_versions` / `get_activity_version` were not routed through the `check_ee_activity_paid_access` + `_apply_activity_lock` (+ `published`) stripping that the canonical `get_activity` (`activities.py:143-155`) applies. Version history is a separate handler that reproduced the course-READ check but omitted the per-activity gating.

## Reproduce steps

1. Obtain a usergroup-locked (but published) activity's `activity_uuid` from a public course's chapter/TOC listing.
2. Anonymously fetch its history:
   ```bash
   curl -s "https://TARGET/api/v1/activities/<restricted_activity_uuid>/versions"
   curl -s "https://TARGET/api/v1/activities/<restricted_activity_uuid>/versions/1"
   ```
   → full activity body and every retained snapshot for an activity the caller has no cohort entitlement to.

## Exploitation scenario

- **Role needed:** none (anonymous) on a public+published course; requires knowing the activity uuid (not enumerable) and that the activity has been edited at least once (has version rows).
- **Gain:** usergroup/cohort-lock bypass and disclosure of historical (including once-draft) activity content.

## Impact assessment

Cohort-restriction bypass plus a temporal-disclosure amplifier (retrieves prior revisions the current-state read would never show). Same confidentiality class as VULN-005; slightly lower because it needs the uuid and pre-existing history. Cross-org isolation holds.

## Suggested fix

Route both version-read handlers through the same `check_ee_activity_paid_access` + `_apply_activity_lock` (+ non-editor `published`) pipeline as `get_activity`, or restrict version history to callers with course `UPDATE` (editors). A shared helper that applies the gating in one place prevents the current-state and history endpoints from diverging.
