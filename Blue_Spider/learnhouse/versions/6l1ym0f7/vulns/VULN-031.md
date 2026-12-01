# VULN-031 — Unauthenticated invite-code lookup (`read` no-op instead of admin gate)

- **Severity:** Low — a broken-authorization contract (the read is gated by a no-op), but exploitation requires the exact ~47-bit invite code, so it is not enumerable and leaks only invite metadata.
- **CVSS 3.1:** 3.1 — `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-41
- **Category:** Broken authorization contract / information exposure (CWE-862, CWE-200)
- **Location:** `apps/api/src/services/orgs/invites.py:271-300` (`get_invite_code`); code generation `:134-139`; route `apps/api/src/routers/orgs/orgs.py:1203-1213`; the `read` no-op `apps/api/src/services/orgs/orgs.py:2082-2083`
- **Status:** CONFIRMED, reachable (anonymous, with the code) in this deployment.

## Description

`get_invite_code` authorizes with `rbac_check(..., "read", ...)`, which is a documented **no-op** (`orgs.py:2082-2083`: `if action == "read": return True` — "NOT an authorization gate"), and the route admits anonymous callers:

```python
# apps/api/src/services/orgs/invites.py:271-292
await rbac_check(request, org.org_uuid, current_user, "read", db_session)     # no-op
...
if not invite_code.isalnum():                                                # anti-wildcard guard
    raise HTTPException(status_code=404, detail="Invite code not found")
for key in r.scan_iter(match=f"org_invite_code_*:org:{org.org_uuid}:code:{invite_code}", count=10):
    matched_key = key
    break
```
```python
# apps/api/src/routers/orgs/orgs.py:1203-1213 — Depends(get_current_user) admits AnonymousUser
```

So an unauthenticated caller can look up an invite code, whereas the sibling **list** endpoint `get_invite_codes` is admin-gated (`rbac_check(..., "update", ...)`, `invites.py:207`). What bounds the impact: the code space. Invite codes are 8 chars from `secrets.choice(ascii_letters + digits)`:

```python
# apps/api/src/services/orgs/invites.py:134-139
def generate_code(length=8):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))
```

That is 62⁸ ≈ **~47.6 bits**, matched exactly (no wildcard, `.isalnum()`-guarded), so it is not brute-forceable online. A caller who already holds a valid code (e.g. a forwarded invite) can read the invite's metadata (`usergroup_id`, `created_by`, timestamps) without being an org admin.

## Why it's a vulnerability

The endpoint violates its own access-control contract: reading invite metadata is treated as sensitive on the list path (admin-gated) but as public on the by-code path (the `read` no-op is explicitly *not* an authorization gate, per the codebase's own comment). The high code entropy means this is a broken-authorization *contract* issue with limited practical disclosure — a code-holder learns internal invite details they arguably shouldn't — rather than an anonymous mass-enumeration bug.

## Reproduction steps

1. Obtain a valid 8-char invite code for org `default` (e.g. an admin generated one and it was shared).
2. Without authenticating, look it up:
   ```bash
   curl -s "http://localhost:29562/api/v1/orgs/1/invites/{invite_code}"
   ```
   → invite metadata (`usergroup_id`, `created_by`, creation/expiry timestamps) returned with no session.
3. Confirm the asymmetry: `GET /api/v1/orgs/1/invites` (list) → 403/401 without an admin session.

## Impact & CVSS 3.1

Discloses per-invite metadata to any holder of the (high-entropy) code, bypassing the admin gate its sibling enforces. Not enumerable, no write. **CVSS 3.1 (`AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`)** — AC:H reflects the required ~47-bit code.

## Prerequisites

- Possession of a valid invite code (not enumerable). No account required. No flag.

## Suggested fix

Gate `get_invite_code` on `require_org_admin` (or `rbac_check(..., "update", ...)`) like the list endpoint, or return only the minimum the join flow needs; do not rely on the `read` no-op for non-public org data (the codebase's own guidance).
