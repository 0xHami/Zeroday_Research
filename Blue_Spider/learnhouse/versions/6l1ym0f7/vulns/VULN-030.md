# VULN-030 — `/discussions/{uuid}/reactions` discloses reactor identities (numeric id + real names) to anonymous callers

- **Severity:** Low — borderline-intended "who reacted" list, but it over-exposes each reactor's internal numeric `id` and real first/last name to unauthenticated callers on public communities.
- **CVSS 3.1:** 3.1 — `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 8/10
- **Raw finding:** F-59 (**borderline intended**, retained as Low)
- **Category:** Information exposure (CWE-200)
- **Location:** `apps/api/src/services/communities/reactions.py:79-101` (`get_reactions` projection); schema `apps/api/src/db/communities/discussion_reactions.py:45-53` (`ReactionUser`); anonymous-read path `apps/api/src/security/rbac/resource_access.py:174-176,212-221`
- **Status:** CONFIRMED, reachable (anonymous) on a public community.

## Description

`get_reactions` returns, per reaction group, the full reactor list with numeric `id`, `user_uuid`, `username`, first/last name, and avatar (no email):

```python
# apps/api/src/services/communities/reactions.py:79-90
user_list = [
    ReactionUser(
        id=u.id, user_uuid=u.user_uuid, username=u.username,
        first_name=u.first_name, last_name=u.last_name, avatar_image=u.avatar_image,
    )
    for uid in user_ids if (u := user_map.get(uid)) is not None
]
```
```python
# apps/api/src/db/communities/discussion_reactions.py:45-53  (ReactionUser — exactly these fields, no email)
class ReactionUser(SQLModel):
    id: int
    user_uuid: str
    username: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    avatar_image: Optional[str] = None
```

The only gate is `check_resource_access(..., READ)` on the community (`:49-51`), and the route is `Depends(get_current_user)` (admits `AnonymousUser`). For a community (no `published` field), anonymous READ is granted on the `public` flag alone:

```python
# apps/api/src/security/rbac/resource_access.py:174-176,213-221
if user_id == 0:                       # anonymous
    return await self._check_anonymous_read_access(resource_uuid, config)
...
if is_public:                          # community has no published field → public suffices
    return AccessDecision(allowed=True, reason="Resource is public", via_public=True, ...)
```

So any unauthenticated visitor to a public community can enumerate the complete "who reacted with what" roster, including each reactor's **internal sequential numeric user id** and **real name**.

## Why it's a vulnerability

A public "who reacted" list is a reasonable forum feature, but the projection over-shares. Two fields exceed what a public reaction tooltip needs: (1) the **numeric `id`** — a sequential internal identifier that helps an attacker enumerate users and correlate with other sequential-id endpoints (e.g. the integer-id activity/chapter reads in VULN-005/015); and (2) the reactor's **real first/last name**, which is PII an anonymous visitor need not receive. Exposing internal ids to anonymous callers crosses an information-boundary the app enforces elsewhere.

## Reproduction steps

1. On a `public` community, have a few users react to a discussion.
2. Anonymously read the reactions:
   ```bash
   curl -s "http://localhost:29562/api/v1/discussions/{discussion_uuid}/reactions"
   ```
   → for each emoji, a `users` array with `id`, `user_uuid`, `username`, `first_name`, `last_name`, `avatar_image` — no auth required.

## Impact & CVSS 3.1

Anonymous disclosure of internal numeric user ids + real names of reactors (targeting/enumeration aid; PII). No email, no write. **CVSS 3.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)**.

## Prerequisites

- None (anonymous) on a public community with reactions present. No flag.

## Suggested fix

For anonymous/non-member callers, project reactions to a minimal public shape — drop the numeric `id` and real name, returning at most `username`/avatar (or an aggregate count). If the internal id is needed by the authenticated UI, gate the fuller projection on membership. Accept the count/username-only view as the intended public feature.
