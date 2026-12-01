# VULN-013 — Public board member roster (incl. email) leaks to anonymous / cross-org callers

- **Severity:** Medium
- **CVSS 3.1:** 5.8 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (bulk member-email disclosure; conditional on a public board existing)
- **Confidence:** 9/10
- **Raw finding:** F-45
- **Category:** Broken object-level authorization / PII disclosure (CWE-639)
- **Location:** `apps/api/src/services/boards/boards.py:410-443` (`get_board_members`); route `GET /api/v1/boards/{board_uuid}/members`
- **Status:** CONFIRMED, reachable if a public board with members exists (boards default-on in OSS).

## Description

`get_board_members` authorizes with only a board READ check and returns every member's email:

```python
# apps/api/src/services/boards/boards.py:410-443
:417  await check_resource_access(request, db_session, current_user, board.board_uuid, AccessAction.READ)
:438  email=users[m.user_id].email      # BoardMemberRead.email (db/boards.py:91)
```
Boards are configured `has_published_field=False` (`security/rbac/config.py`), so RBAC grants **anonymous** READ to any `public=True` board (`security/rbac/resource_access.py` `_check_anonymous_read_access`); the board router admits anonymous (`get_non_api_token_user`) and the endpoint is behind `require_boards_feature`, which resolves enabled in OSS. The handler's own OpenAPI description says "The current user must be a member of the board" (`routers/boards/boards.py:178-179`) — a contract the code never enforces. Board *listing* is correctly `require_org_membership`-gated; this per-board endpoint is the outlier. (`check_board_membership`, `:360-407`, likewise returns `email`.)

## Root cause

`get_board_members` gates on board READ (anonymous-granted for public boards) instead of board/org membership, and includes `email` in the roster projection for all callers.

## Reproduce steps

```bash
curl -s "https://TARGET/api/v1/boards/{public_board_uuid}/members"
# -> [{ "email": "...", "username": "...", "user_uuid": "...", ... }, ...] for every member
```

## Exploitation scenario

- **Access needed:** none (anonymous) for any `public=True` board; any authenticated user of any other org likewise.
- **Gain:** the email address of every member (students + staff) of a shared class board — a ready-made phishing/credential-stuffing list, amplified by F-35 (auth-posture recon) and VULN-008 (login rate-limit bypass).

## Impact assessment

Bulk PII (email) disclosure to unauthenticated callers, conditional on a teacher having made a class board public (a normal sharing action). Cross-org in multi-tenant. The board `board_uuid` is unguessable, but F-36 (folder listing) and other leaks can surface public-board uuids.

## Suggested fix

Gate `get_board_members` (and `check_board_membership`'s email exposure) on `require_org_membership` / board membership as the description promises and `get_boards_by_org` does; drop `email` from the roster projection for non-privileged callers (return only display name/avatar).
