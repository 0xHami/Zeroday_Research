# VULN-028 — Comment content skips the structural `validate_rich_content` check (latent stored XSS)

- **Severity:** Low — a validation gap that stores a `javascript:`-href tiptap `link` mark a discussion would reject; XSS realization depends on the (out-of-audit-scope) comment renderer, so it is latent.
- **CVSS 3.1:** 3.7 — `AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N`
- **Confidence:** 7/10 (validation gap CONFIRMED; XSS firing depends on the renderer → NEEDS_MANUAL)
- **Raw finding:** F-29
- **Category:** Improper neutralization of stored input / latent stored XSS (CWE-79)
- **Location:** `apps/api/src/services/communities/moderation.py:480-496` (`validate_comment_content`) vs `:471` (`validate_discussion_content` → `validate_rich_content`); guard `moderation.py:121-135` (`_walk_content_node`) + `:41` (`ALLOWED_LINK_SCHEMES`); sink `apps/api/src/services/communities/comments.py:74,225`
- **Status:** CONFIRMED (validation asymmetry); latent (renderer-dependent).

## Description

LearnHouse validates discussion bodies structurally but comment bodies only textually. `validate_discussion_content` runs the tiptap-structure check `validate_rich_content`, which walks the document and rejects any `link` mark whose href scheme is not `http`/`https`/`mailto`:

```python
# apps/api/src/services/communities/moderation.py:470-471  (validate_discussion_content)
if content:
    validate_rich_content(content, settings, content_type="discussion")
```
```python
# apps/api/src/services/communities/moderation.py:128-135  (_walk_content_node)
if mark_type == "link":
    href = (mark.get("attrs") or {}).get("href") or ""
    scheme = urlparse(str(href).strip()).scheme.lower()
    if scheme and scheme not in ALLOWED_LINK_SCHEMES:   # {"http","https","mailto"} (:41)
        raise _rich_content_error(..., "MODERATION_LINK_NOT_ALLOWED")
```

`validate_comment_content` performs **only** word/length/link-text moderation and never calls `validate_rich_content`:

```python
# apps/api/src/services/communities/moderation.py:480-496  (validate_comment_content) — no validate_rich_content
async def validate_comment_content(content, community_id, db_session) -> None:
    ...
    await validate_content_for_community(
        content, community_id, db_session, content_type="reply",
        max_length=int(settings.get("max_comment_length", 0) or 0),
        block_links=bool(settings.get("block_links", False)))
```

The comment is then persisted verbatim (`comments.py:74` on create, `:225` on update) with no escaping. So a comment can carry a tiptap `link` mark with `href:"javascript:…"` (or any disallowed scheme) that the identical discussion path would reject with `MODERATION_LINK_NOT_ALLOWED`.

## Why it's a vulnerability

Two sibling content types that feed the same rich-text renderer are validated inconsistently: the discussion path distrusts client-supplied tiptap JSON (scheme allowlist on link marks), but the comment path trusts it. This breaks the invariant the rich-content validator was written to enforce — that stored content contains no dangerous link schemes. Whether it fires as XSS depends on the front-end comment renderer (if it emits `<a href={mark.href}>` without a `safeHref` guard, or uses `dangerouslySetInnerHTML`, the `javascript:` href becomes a click-triggered same-origin script). Given the app has no `script-src` CSP (VULN-038) and a JS-readable token (cross-cutting fact #5), a confirmed firing would be ATO-grade — hence worth fixing even though it is latent here.

## Reproduction steps

1. As any authenticated member with READ on a community, create a discussion, then post a comment whose tiptap `content` includes a link mark with a dangerous scheme:
   ```http
   POST http://localhost:29562/api/v1/discussions/{discussion_uuid}/comments
   Cookie: LH_access=<member JWT>
   Content-Type: application/json

   {"content": {"type":"doc","content":[{"type":"paragraph","content":[
     {"type":"text","text":"click me","marks":[{"type":"link","attrs":{"href":"javascript:alert(document.domain)"}}]}]}]}}
   ```
2. Observe **200** and the comment stored/returned with the `javascript:` href intact.
3. Contrast: submit the *same* body to `POST /api/v1/discussions` (as a discussion) → **rejected** with `MODERATION_LINK_NOT_ALLOWED`.
4. (Manual, stage 10) Load the comment in the community UI and check whether the renderer emits a clickable `javascript:` anchor.

## Impact & CVSS 3.1

Latent stored XSS: a member can store link content that bypasses the platform's own scheme allowlist, targeting anyone who views the thread (incl. moderators/admins). Realization is renderer-dependent, so scored Low. **CVSS 3.7 (`AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N`)** — AC:H and UI:R reflect the renderer dependency + click requirement; S:C because a firing would escape into the viewer's session.

## Prerequisites

- Any authenticated, non-anonymous member with community READ (to post a comment). Communities are Pro-gated but that gate is void in OSS. Actual XSS additionally requires the comment renderer to honor the href unsafely (NEEDS_MANUAL — the renderer is front-end code outside the confirmed path).

## Suggested fix

Call `validate_rich_content(content, settings, content_type="reply")` inside `validate_comment_content` exactly as the discussion path does, so comments and discussions share one structural allowlist. Defense-in-depth: wrap comment link rendering in the existing `safeHref()` on the front end, and add a `script-src 'self'` CSP (VULN-038).
