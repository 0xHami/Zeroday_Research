# VULN-029 — Reaction `emoji` stored raw (no whitelist; latent stored-XSS sink + reaction spam)

- **Severity:** Low — an unvalidated free string is stored and echoed as an "emoji"; harmless under React text escaping, dangerous only if a renderer uses `dangerouslySetInnerHTML`. Latent.
- **CVSS 3.1:** 3.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`
- **Confidence:** 7/10 (raw-storage CONFIRMED; XSS firing renderer-dependent → NEEDS_MANUAL)
- **Raw finding:** F-60
- **Category:** Improper input validation / latent stored XSS (CWE-20, CWE-79)
- **Location:** `apps/api/src/services/communities/reactions.py:169-180` (`toggle_reaction`, add branch); model `apps/api/src/db/communities/discussion_reactions.py:25`
- **Status:** CONFIRMED (stored raw); latent (renderer-dependent).

## Description

The reaction "emoji" is a free `String(50)` written straight from the request body with no whitelist, shape, or content check:

```python
# apps/api/src/services/communities/reactions.py:169-180  (toggle_reaction — add branch)
else:
    reaction = DiscussionReaction(
        discussion_id=discussion.id,
        user_id=current_user.id,
        emoji=emoji,                     # stored verbatim from ReactionRequest.emoji
        reaction_uuid=f"reaction_{uuid4()}",
        creation_date=str(datetime.now()),
    )
    db_session.add(reaction)
    await db_session.commit()
    return {"action": "added", "emoji": emoji}
```
```python
# apps/api/src/db/communities/discussion_reactions.py:25
emoji: str = Field(sa_column=Column(String(50)))
```

`emoji` flows unmodified from the router model (`ReactionRequest.emoji: str`) to storage and back into the reactions summary. There is no validation that it is an actual emoji (a single grapheme / a member of an allowlist), so any ≤50-char string — including HTML like `<img src=x onerror=…>` — is stored and returned verbatim. Under React's default text rendering this is auto-escaped (harmless), so it is a **latent** stored-XSS sink that would only fire if some view rendered the value via `dangerouslySetInnerHTML`; it also permits reaction-spam with arbitrary "emoji" strings.

(Note: the create path calls `authorization_verify_if_user_is_anon(current_user.id)`, which uses `current_user.id` — that is `0` for a bare API token — so an API-token principal is actually rejected here, unlike the moderation handlers in VULN-022.)

## Why it's a vulnerability

A field intended to hold a single emoji accepts arbitrary text and stores/returns it without neutralization, breaking the input-validation contract for stored community content and creating a stored-content sink. Combined with the app's absent `script-src` CSP (VULN-038) and JS-readable token, a renderer that ever treats the value as HTML would turn this into stored XSS; independently it enables cosmetic abuse/spam of the reactions UI.

## Reproduction steps

1. As any authenticated member with READ on a community, react to a discussion with a non-emoji payload:
   ```http
   POST http://localhost:29562/api/v1/discussions/{discussion_uuid}/reactions
   Cookie: LH_access=<member JWT>
   Content-Type: application/json

   {"emoji":"<img src=x onerror=alert(document.domain)>"}
   ```
2. Fetch the reactions: `GET http://localhost:29562/api/v1/discussions/{discussion_uuid}/reactions` → the summary echoes the raw string as an "emoji".
3. (Manual, stage 10) View the discussion in the community UI and check whether any reaction renderer emits the value as HTML.

## Impact & CVSS 3.1

Latent stored XSS (renderer-dependent) + reaction spam. Scored Low. **CVSS 3.1 (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`)** — low privilege, limited integrity, no confirmed script execution.

## Prerequisites

- Any authenticated, non-anonymous member with community READ. XSS realization requires an unsafe reaction renderer (NEEDS_MANUAL).

## Suggested fix

Validate `emoji` against an allowlist of permitted emoji (or a single-grapheme/`emoji`-property regex) at the router/service boundary and reject anything else; keep the `String(50)` column but never store non-emoji content.
