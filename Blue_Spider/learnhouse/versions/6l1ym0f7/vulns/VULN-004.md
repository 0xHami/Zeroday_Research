# VULN-004 — Maintainer changes a co-member's email → account takeover (session `/users` path)

- **Severity:** High (raw finding rated Medium; **upgraded** — the "email re-verification" mitigation is inert in OSS)
- **CVSS 3.1:** 8.0 — `AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:N` (PR:H = Maintainer; S:C = crosses into the victim account's authority)
- **Confidence:** 9/10
- **Raw finding:** F-52 (same email-swap-ATO primitive as VULN-007/F-02, different channel + lower bar)
- **Category:** BOLA / account-integrity → account takeover (CWE-639)
- **Location:** `apps/api/src/services/users/users.py:521-604` (`update_user`); route `apps/api/src/routers/users.py:377-403`
- **Status:** CONFIRMED, reachable in this deployment.

## Description

`PUT /api/v1/users/{user_id}` → `update_user` lets a caller change another user's `email`, and the authorization is over-broad:

```python
# apps/api/src/services/users/users.py  (update_user)
:539  await rbac_check(request, current_user, "update", user.user_uuid, db_session)   # Maintainer passes
:580  user_data = user_object.model_dump(exclude_unset=True)   # UserUpdate exposes `email`
:587-589  if incoming_email is not None and incoming_email != user.email:
              user.email_verified = False        # re-verify flag reset…
:591-593  for key, value in user_data.items():
              if key not in _PROTECTED_FIELDS:    # `email` is NOT protected
                  setattr(user, key, value)
```

`_PROTECTED_FIELDS` (`:572-579`) = `{is_superadmin, id, user_uuid, email_verified, email_verified_at, extra_metadata}` — `email` is absent, so it is writable. The `rbac_check("update", user.user_uuid)` is satisfied by the caller's `users.action_update` right scoped to a *shared* org, and **Maintainer has `users.action_update=True`** (`services/setup/setup.py:164-169`). The target's own role/privilege is **never examined**, so a Maintainer can edit an org **Admin** (or a superadmin who is a co-member).

The apparent mitigation — resetting `email_verified=False` on change (`:587-589`) — is **inert in this OSS deployment**: login only enforces verification in SaaS (`apps/api/src/routers/auth.py:556`: `if not user.email_verified and get_deployment_mode() == 'saas':`), and the password-reset flow never checks `email_verified`. Even in SaaS it does not help, because the attacker controls the *new* address and simply completes verification/reset there.

## Root cause

`update_user` authorizes cross-account edits with a generic `users.action_update` right (held by Maintainer) and no target-privilege guard, while `email` is outside `_PROTECTED_FIELDS`. The `email_verified` reset is not a real control because (a) it is not a login gate in OSS and (b) the attacker owns the substituted address.

## Reproduce steps

1. Authenticate as a Maintainer sharing an org with the victim (e.g. an org Admin, user id `{victim_id}`).
2. Swap the victim's email to an attacker-controlled address:
   ```http
   PUT /api/v1/users/{victim_id}
   Cookie: LH_access=<maintainer JWT>
   Content-Type: application/json

   {"email":"attacker@evil.example"}
   ```
3. Request a password reset (or magic-login) for `attacker@evil.example` in that org → LearnHouse mails the credential to the attacker.
4. Reset/log in → the attacker now controls the victim's (Admin/superadmin) account.

## Exploitation scenario

- **Role needed:** org Maintainer (role 2).
- **Target:** any co-member, including org Admins and member-superadmins.
- **Gain:** full takeover of a higher-privileged account, in the same governance-collapse direction as VULN-003 but via a distinct endpoint — and independent of the role-assignment path.

## Impact assessment

Maintainer → arbitrary co-member (up to org-Admin / member-superadmin) account takeover. Combined with VULN-003 it gives a Maintainer two independent routes to full org control; combined with VULN-012 (remove all co-admins) it consolidates that control. Reachable with no special precondition beyond holding the Maintainer role and sharing an org with the target (always true in this single-org deployment).

## Suggested fix

- Add a target-privilege guard analogous to the admin-API `_check_token_can_impersonate` (refuse editing a superadmin or a target whose role is ≥ the caller's) at the top of `update_user`.
- Restrict cross-account `email`/`username` changes to org **admins** (not Maintainers), and require re-authentication for an email change.
- On email change, invalidate outstanding verification/reset tokens (see F-66) and, in SaaS, force `email_verified=False` *and* block login until re-verified.
