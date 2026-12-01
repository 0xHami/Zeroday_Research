# VULN-022 — API tokens bypass their `rights` on discussion moderation (pin / lock / update / delete)

- **Severity:** Low — a confused-deputy token-scope bypass confined to discussion moderation (integrity of community content); precondition is possession of an org API token.
- **CVSS 3.1:** 4.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`
- **Confidence:** 9/10 (full code path confirmed)
- **Raw finding:** F-56 (token-rights-blind class — same root as VULN-010/011)
- **Category:** Broken function-level authorization / token-scope bypass (CWE-863)
- **Location:** `apps/api/src/services/communities/discussions.py:373` (`update_discussion`), `:471` (`pin_discussion`), `:540` (`lock_discussion`), `:608` (`delete_discussion`); helper `apps/api/src/security/auth.py:59-72` (`resolve_acting_user_id`); rights bucket `apps/api/src/db/roles.py:69`
- **Status:** CONFIRMED, reachable given an org API token.

## Description

All four discussion-moderation handlers authorize by resolving the caller to a **human user id** and then checking that human's authorship/admin status — they never consult the API token's own `rights` grants. Each begins by mapping an `APITokenUser` back to the user who minted it:

```python
# apps/api/src/security/auth.py:59-72  (resolve_acting_user_id)
def resolve_acting_user_id(current_user) -> int:
    # API tokens authenticate as APITokenUser with id=0 (the token id, not a
    # user id). The real user is APITokenUser.created_by_user_id. ...
    if isinstance(current_user, APITokenUser):
        return current_user.created_by_user_id
    return current_user.id
```
```python
# apps/api/src/services/communities/discussions.py:471,486-491  (pin_discussion)
acting_user_id = resolve_acting_user_id(current_user)
...
is_admin = await authorization_verify_based_on_org_admin_status(
    request, acting_user_id, "update", community.community_uuid, db_session)
if not is_admin:
    raise HTTPException(status_code=403, detail="Only community moderators can pin discussions")
```

`update_discussion`/`delete_discussion` (`:393-399`, `:628-634`) apply the same pattern with an additional author check; none of the four calls `authorization_verify_api_token_permissions` (defined at `rbac.py:535+` but never invoked here). The router (`routers/communities/discussions.py`) gates on `Depends(get_current_user)`, which returns an `APITokenUser` for a `Bearer lh_…` token — so tokens reach these handlers.

**This is a genuine broken-access-control defect, not a missing feature:** a `discussions` rights bucket *does* exist in the token model (`db/roles.py:69` — `discussions: PermissionsWithOwn`), so a token is *supposed* to be scopeable to (or away from) discussion actions. But because authorization is derived from the **creator's** identity rather than the **token's** grants, a token with `discussions` all-false — or scoped to something unrelated like `courses:read` — still moderates, as long as its creator is a community admin (for pin/lock) or the discussion's author (for update/delete).

## Why it's a vulnerability

The security boundary crossed is **token scoping**: the whole point of minting a narrowly-scoped API token for a third-party integration is that the token cannot do more than its `rights` allow, *even though* its creator can. Here the token silently inherits the full moderation authority of the human who created it. A leaked or over-trusted integration token (e.g. handed to a Zapier zap or a CI job) becomes able to pin/lock/rewrite/delete community discussions — an action the operator believed they had scoped out. This is the confused-deputy pattern that recurs across VULN-007/010/011.

## Reproduction steps

1. As the org admin (`admin@learnhouse.app` / `Adm1n-SpI35tMKdRsx`, org `default`) mint an API token scoped as narrowly as the UI allows (e.g. only `courses:read`), via the API-tokens settings page or `POST /api/v1/orgs/{org_id}/api_tokens`. Note the returned `lh_…` secret.
2. Create a community + a discussion (`discussion_uuid`) so there is a target.
3. Pin the discussion using only the narrow token:
   ```http
   PUT http://localhost:29562/api/v1/discussions/{discussion_uuid}/pin
   Authorization: Bearer lh_...
   ```
   **Expected (if rights were enforced):** 403 — the token lacks any discussions right.
   **Actual:** 200 / discussion pinned, because authorization used the creator's admin status.
4. Repeat for `/lock`, `PUT /discussions/{uuid}` (edit), and `DELETE /discussions/{uuid}` to confirm every moderation verb ignores the token scope.

## Impact & CVSS 3.1

Integrity-only, confined to community discussions: an under-scoped or leaked token can pin, lock, edit, or delete discussions. No confidentiality or availability impact beyond that content. **CVSS 4.3 (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`)** — network, low complexity, low privilege (holding a token), limited integrity impact. Part of the token-rights-blind family; the higher-impact members are VULN-007 (ATO) and VULN-011 (PII).

## Prerequisites

- Possession of an org API token (mintable **only by an Admin/superadmin** — cross-cutting fact #2), whose creator is a community admin/author (the normal case for an admin-minted token). No plan requirement in OSS (Pro gates are void). No special version/flag.

## Suggested fix

Call `authorization_verify_api_token_permissions(current_user, "discussions", <action>)` (or block `APITokenUser` outright) at the top of all four moderation handlers, failing closed when the token lacks the `discussions` right. Fix the class centrally alongside VULN-010/011 so admin/integration routers enforce token `rights` at *use*, not only at mint time.
