# VULN-040 — SCORM import subtree bypasses `IMPORTABLE_EXTENSIONS` (allowlist bypass; no stored XSS here)

- **Severity:** Low — an import filter that drops non-importable extensions is disabled for `/scorm/` subtrees, so `.html`/`.js` land under `content/`; but the content router serves those as `application/octet-stream` + `nosniff` and the SCORM-serving route is EE-only, so no stored XSS results in OSS.
- **CVSS 3.1:** 3.1 — `AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-25
- **Category:** Improper file-type allowlist enforcement (CWE-434, defense-in-depth)
- **Location:** `apps/api/src/services/courses/transfer/import_service.py:125-141` (SCORM ignore-set bypass), `:71-79` (`IMPORTABLE_EXTENSIONS`); content serving `apps/api/src/routers/local_content.py:260-269` (OSS default) and `apps/api/src/routers/content_files.py:317-323` (S3)
- **Status:** CONFIRMED (allowlist bypass); **no stored XSS** (serving neutralizes it).

## Description

Course import filters package files through a `copytree` ignore function that drops any name whose extension is not in `IMPORTABLE_EXTENSIONS` — **except** it returns an empty ignore-set for anything under a `scorm/` subtree, disabling the filter there:

```python
# apps/api/src/services/courses/transfer/import_service.py:128-141
def _is_scorm_subtree(src_dir: str) -> bool:
    normalized = os.path.normpath(src_dir) + os.sep
    return _SCORM_SUBTREE in normalized or normalized.endswith(f"{os.sep}scorm{os.sep}")

def _ignore_unsafe_package_files(src_dir: str, names: list[str]) -> set[str]:
    """copytree filter dropping package files with a non-importable extension."""
    if _is_scorm_subtree(src_dir):
        return set()                      # nothing ignored under scorm/ → .html/.js pass through
    return {name for name in names
            if not os.path.isdir(os.path.join(src_dir, name)) and safe_stored_extension(name) is None}
```
```python
# :71-79 — the allowlist the scorm branch skips (comment: an imported .html/.svg/.js "would be stored XSS")
IMPORTABLE_EXTENSIONS = frozenset(MIME_TO_SAFE_EXT.values()) | {
    'jpeg','ico','mov','avi','mkv','aac','flac','m3u8','ts','vtt','srt','txt','json'}
```

So attacker-controlled `.html`/`.js` from an imported package are written into `content/…/scorm/…`. **However, no stored XSS follows**, for two independent reasons verified in source:

1. **Serving neutralizes it.** In the OSS default (local filesystem) path, unknown extensions are served as `application/octet-stream` with `X-Content-Type-Options: nosniff` (`local_content.py:260-269`) — the `_MIME_TYPES` map has no `.html`/`.js`/`.css`/`.svg`, so the browser will not execute them. (Correction to the raw note: the local path sets **no** `Content-Disposition: attachment`; the *S3* path (`content_files.py:317-323`) *does* set `attachment` for octet-stream. Either way, octet-stream + `nosniff` is what defeats rendering, so the conclusion holds on both backends.)
2. **The SCORM-serving route is EE-only.** No SCORM APIRouter exists in the OSS source (only an import-service comment plus tests/migration reference it), so there is no OSS endpoint that would serve the imported package as `text/html`.

Import itself requires course-create RBAC (`check_resource_access(..., "course_x", CREATE)`, `import_service.py:212/457`).

## Why it's a vulnerability

The `IMPORTABLE_EXTENSIONS` allowlist is a deliberate anti-stored-XSS control (its own comment says an imported `.html`/`.js` "would be stored XSS"), and the SCORM carve-out silently defeats it for a whole subtree — writing executable/markup file types into the content store that the filter is meant to keep out. It does not produce XSS in OSS because two downstream controls (octet-stream+nosniff serving, and the EE-only SCORM route) happen to contain it. It is reported as a Low allowlist-enforcement / defense-in-depth defect: if the EE SCORM-serving route is enabled (which serves package files as HTML), or the serving MIME logic changes, the write becomes a live stored-XSS primitive.

## Reproduction steps

1. As a course author, import a course package that contains a `scorm/` folder with an `index.html` carrying `<script>…</script>` (and/or a `.js` file).
2. Observe the files are written under `content/…/scorm/…` (the `IMPORTABLE_EXTENSIONS` filter did not drop them).
3. Fetch the imported file via the content router:
   ```bash
   curl -sI "http://localhost:29562/content/.../scorm/index.html"
   ```
   → `Content-Type: application/octet-stream` + `X-Content-Type-Options: nosniff` (OSS local path) — the browser downloads/does-not-execute it; there is no OSS route that serves it as `text/html`.

## Impact & CVSS 3.1

No stored XSS in OSS (serving + EE-only route neutralize it); the residual is an allowlist-enforcement gap that becomes live stored XSS **if** the EE SCORM serving route is enabled or the content MIME handling regresses. **CVSS 3.1 (`AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N`)** — reflects the latent/conditional nature.

## Prerequisites

- Course-create privilege (to import). A live stored-XSS additionally requires the EE SCORM-serving route (absent in OSS) or a change to the content MIME/serving logic.

## Suggested fix

Apply `IMPORTABLE_EXTENSIONS` to SCORM subtrees too (remove the empty-ignore-set special case, or restrict it to the specific known-safe SCORM manifest/asset types), so `.html`/`.js` cannot be persisted under `content/` regardless of the serving layer.
