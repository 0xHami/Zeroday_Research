# VULN-014 — Collab: board VIEWERs (and RBAC read-only users) get WRITE access

- **Severity:** Medium
- **CVSS 3.1:** 5.4 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L` (integrity of collaborative board content)
- **Confidence:** 9/10
- **Raw finding:** F-11 (chains with VULN-036/F-70 to plant board-editor XSS at viewer privilege, and with F-20 for unbounded-doc DoS)
- **Category:** Broken authorization / missing read-only enforcement (CWE-285)
- **Location:** `apps/collab/src/index.ts:186-236` (`onAuthenticate`), `:322-343` (`Database.store()`); `apps/api/src/services/boards/boards.py:360-407` (`check_board_membership`)
- **Status:** CONFIRMED, reachable in this deployment (boards default-on in OSS).

## Description

The Hocuspocus `onAuthenticate` hook verifies the JWT, fetches `membership.role`, and returns only a cosmetic `user` context — it **never** sets Hocuspocus `readOnly` (which requires returning `{ readOnly: true }` or setting `connection.readOnly`):

```ts
// apps/collab/src/index.ts:186-236  (onAuthenticate)
return { user: { id, name, role: membership.role } }   // role recorded but not enforced
```
The `Database.store()` hook (`:322-343`) then persists whatever any connection sends, with no role check. On the API side, `check_board_membership` (`boards.py:360-407`) returns `role = VIEWER` (`:401`) to anyone passing `check_resource_access(..., READ)` (`:394`) — which includes public boards, linked usergroups, resource authors, and org admins. So any principal who can merely READ a (public) board obtains full WRITE to the shared Yjs document.

## Root cause

`onAuthenticate` records `membership.role` but never translates a viewer/read-only role into Hocuspocus `readOnly`, and `Database.store()` performs no per-connection authorization — so the read/write distinction that `check_board_membership` computes is discarded at the collab layer.

## Reproduce steps

1. As a user who can only READ a board (e.g. any authenticated user on a `public` board), open `wss://TARGET/collab` and authenticate with your JWT and `documentName="board:<board_uuid>"`.
2. Apply a Yjs update to the document.
3. The update is accepted, cached in Redis, and flushed to Postgres — despite the caller being a viewer.

## Exploitation scenario

- **Access needed:** any user with VIEWER membership, or any authenticated user on a `public` board.
- **Gain:** tamper with / vandalize board content that the caller should only be able to view; combined with VULN-036 (F-70) the attacker plants malicious `href`/`iframe` node attributes into the board doc at *viewer* privilege, which then render for every board viewer.

## Impact assessment

Integrity/vandalism of collaborative boards by view-only principals, and a low-privilege delivery vector for the board-editor URL-sink XSS (VULN-036). Chains with F-20 (unbounded document size → storage/memory DoS via the write path). Confined to board content (not account takeover on its own).

## Suggested fix

In `onAuthenticate`, return `{ readOnly: true }` (or set `connection.readOnly = true`) whenever `membership.role` is not an editor/owner; enforce the same in `Database.store()` as defense-in-depth. Treat the API-side `VIEWER` role as strictly read-only in the collab server.
