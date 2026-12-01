# VULN-027 — Folder / library listings omit the `published` gate (draft public resources leak to anonymous)

- **Severity:** Low — anonymous callers see metadata for `public=True, published=False` (draft) courses/podcasts surfaced in folders, org root, and library search.
- **CVSS 3.1:** 4.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-38 (draft/lock-bypass family)
- **Category:** Content-gating / information exposure (CWE-639, CWE-200)
- **Location:** `apps/api/src/services/folders/folders.py:197-199` (`_resolve_items`), `:267-269` (`_folder_to_read`), `:569-570` (`get_folders`), `:884-885,930-932` (`search_library`); `get_org_root_items` reuses `_resolve_items`
- **Status:** CONFIRMED, reachable (anonymous) in this deployment.

## Description

Every public-view filter in the folder/library service tests only the `public` flag and never `published`:

```python
# apps/api/src/services/folders/folders.py:197-199  (_resolve_items — get_folder/get_folders/get_org_root_items)
for resource in rows:
    if not include_private and not getattr(resource, "public", False):
        continue                     # keeps public rows regardless of `published`
```
```python
# :267-269  (_folder_to_read — sub-folders)
if not include_private and not sub.public:
    continue
```
```python
# :569-570  (get_folders — Folder table)     :884-885,930-932  (search_library)
statement = statement.where(Folder.public == True)
...
if not include_private and not getattr(res, "public", False):
    continue
```

For resource types that have a `published` field (courses, podcasts), a row that is `public=True` but `published=False` (a draft the author marked public-visible but hasn't released) therefore passes the filter and is returned to anonymous callers. `include_private` is `not _is_anonymous(current_user)` in `get_folder` (`:406`) and `_may_see_private` (org membership, `:297-309`) in the org-scoped listers — a signed-in non-member is treated as anonymous. Either way `published` is never examined. The routes are `Depends(get_current_user)` (anonymous admitted); `get_folder` additionally runs `check_resource_access(folder, READ)` while the org-root/search listers run only the membership test.

## Why it's a vulnerability

`published` is the release gate; `public` is the anonymous-visibility gate. Draft resources (unpublished) should not be surfaced to non-editors even if flagged public, exactly as the activity/chapter/assignment endpoints filter drafts for non-editors. Here the library discovery surface leaks the existence + metadata (name, description, thumbnail, uuid) of unreleased courses/podcasts to anonymous users, undermining the drafting workflow and handing an attacker uuids that feed the other by-uuid content-gating leaks (VULN-006/025/026).

## Reproduction steps

1. An author creates a course, sets it `public=True` but leaves it `published=False` (draft), and places it in an org folder / library.
2. Anonymously list the folder / root / search:
   ```bash
   curl -s "http://localhost:29562/api/v1/folders/{folder_uuid}"
   curl -s "http://localhost:29562/api/v1/folders/org/1/root"
   curl -s "http://localhost:29562/api/v1/folders/org/1/search?q=draft"
   ```
   → the draft (`published:false`) course appears with its name/description/thumbnail/uuid.
3. Contrast the course listing/detail endpoints, which gate anonymous on `public AND published`.

## Impact & CVSS 3.1

Anonymous metadata disclosure of unreleased public-flagged resources + uuid harvesting that assists VULN-006/025/026. Bounded to metadata (folder projections don't return full course bodies). **CVSS 4.3 (`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)**.

## Prerequisites

- None (anonymous). A resource that is `public=True, published=False` must exist in a folder/root/library (a normal drafting state). No flag.

## Suggested fix

In `_resolve_items`, `_folder_to_read`, `get_folders`, and `search_library`, additionally require `published == True` for resource types that have the field whenever `include_private` is False (i.e. for anonymous/non-member views).
