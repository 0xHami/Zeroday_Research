# VULN-024 — `update_user` persists unvalidated `avatar_image` / `details` (self-scoped improper input validation)

- **Severity:** Low — self-scoped write of two unvalidated fields; no privilege escalation (`is_superadmin`/`extra_metadata` are protected). Stored-content risk is renderer-dependent.
- **CVSS 3.1:** 3.5 — `AV:N/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-58 (self-write note also folded into VULN-002; **downgraded to Low** here)
- **Category:** Improper input validation / mass assignment (CWE-20, CWE-915)
- **Location:** `apps/api/src/services/users/users.py:572-593` (`_PROTECTED_FIELDS` + setattr loop); model `apps/api/src/db/users.py:19,21,47,49,96`
- **Status:** CONFIRMED, reachable in this deployment (self-service).

## Description

`update_user` copies request fields onto the `User` row through a `setattr` loop that skips a fixed protected set. That set guards the privilege/identity fields but **omits `avatar_image` (a free string) and `details` (an arbitrary dict)**:

```python
# apps/api/src/services/users/users.py:572-593
_PROTECTED_FIELDS = {"is_superadmin","id","user_uuid","email_verified","email_verified_at","extra_metadata"}
user_data = user_object.model_dump(exclude_unset=True)
...
for key, value in user_data.items():
    if key not in _PROTECTED_FIELDS:
        setattr(user, key, value)      # avatar_image, details copied verbatim
```

`avatar_image` and `details` are declared free on `UserUpdate` (`db/users.py:47,49`) and echoed publicly in `UserReadPublic` (`db/users.py:96` — `details`, plus `avatar_image` at `:94`). So `avatar_image` set through this path **bypasses the validated avatar-upload route** (`update_user_avatar`, `users.py:607-635`, which runs `upload_avatar` image validation), and `details` becomes an arbitrary attacker-chosen JSON blob returned to any caller who reads the public profile.

The authorization is **self-scoped**: `update_user`'s `rbac_check(request, current_user, "update", user.user_uuid, db_session)` (`:539`) returns True when `current_user.user_uuid == user_uuid` (helper `:1016-1040`), and rejects anonymous. Critically, because `is_superadmin` and `extra_metadata` **are** in `_PROTECTED_FIELDS`, this cannot be used for privilege escalation — it is confined to unvalidated *self* data. (The separate cross-user email-swap on this same handler is VULN-004; the `profile.links[].url` XSS sink is VULN-002.)

## Why it's a vulnerability

It breaks the input-validation contract the app enforces elsewhere: the avatar route validates image type/size and stores a server-derived filename, but this path lets a user write `avatar_image` to any string (a `javascript:`/`data:` URL, an off-site URL, or garbage that breaks the avatar renderer), and lets `details` hold arbitrary JSON that is then served in the public profile projection. It is a latent stored-content sink (renderer-dependent, like VULN-002's related sinks) and a data-integrity gap, not an authorization break.

## Reproduction steps

1. As any registered user, write unvalidated self-fields:
   ```http
   PUT http://localhost:29562/api/v1/users/{own_user_uuid}
   Cookie: LH_access=<your JWT>
   Content-Type: application/json

   {"avatar_image":"javascript:alert(1)","details":{"x":"<img src=x onerror=alert(1)>","arbitrary":true}}
   ```
2. Read the public profile: `GET http://localhost:29562/api/v1/users/{own_user_uuid}` (or the profile page) → the response's `avatar_image` and `details` echo the raw values, never having passed image/type validation.
3. Confirm the protected fields hold: adding `"is_superadmin":true` or `"extra_metadata":{...}` to the body has no effect (skipped by `_PROTECTED_FIELDS`).

## Impact & CVSS 3.1

Self-scoped unvalidated content: broken/hostile avatar URL and arbitrary public `details` JSON, whose danger depends on the consuming renderer (React text auto-escapes; an `<img src>`/href sink would be needed to fire). No privilege gain. **CVSS 3.5 (`AV:N/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N`)** — low privilege, victim must view the profile, limited integrity.

## Prerequisites

- Any authenticated user editing their own record. No admin/flag. XSS realization (if any) depends on how the front end renders `avatar_image`/`details` (out-of-scope renderer).

## Suggested fix

Validate `avatar_image` server-side (require it to be produced by the avatar-upload route, or enforce an `http(s)` scheme + known host), and constrain `details` to a declared schema instead of an open dict. Alternatively add both to a validated-fields allowlist rather than the open setattr loop.
