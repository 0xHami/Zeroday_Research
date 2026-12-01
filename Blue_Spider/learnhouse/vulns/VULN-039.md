# VULN-039 — nginx forwards internal / `ydoc` routes to the internet (defense-in-depth; app-layer keys fail-closed)

- **Severity:** Low — the edge proxies `/api/v1/internal/*`, `/api/v1/cloud_internal/*`, and `/api/v1/boards/*/ydoc` to the backend with no edge-level block; those routes are protected only by app-layer internal-key gating (verified fail-closed + constant-time here).
- **CVSS 3.1:** 3.1 — `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10 (whole nginx config read)
- **Raw finding:** F-23
- **Category:** Exposure of internal functionality / defense-in-depth (CWE-749)
- **Location:** `docker/nginx.conf:48-58` (`location /api/v1` → `localhost:9000`, prefix match, no `/internal` deny); app-layer guard e.g. `apps/api/src/routers/boards/boards.py:39-46`
- **Status:** CONFIRMED, reachable in this deployment (routes served; key-gated).

## Description

The backend API location is a **prefix** match that forwards everything under `/api/v1` to the FastAPI upstream, with no carve-out for internal paths:

```nginx
# docker/nginx.conf:48-58
# Python Backend API
location /api/v1 {
    proxy_pass http://localhost:9000;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
```

Because it is a prefix match and there is **no `location`/deny block for `/api/v1/internal`, `/api/v1/cloud_internal`, or the board `ydoc` routes anywhere in the config**, all of those reach the internet-facing edge. Protection is entirely app-layer: the internal/cloud-internal routers require an `x-internal-key`/`x-platform-key` and fail closed with constant-time comparison (verified present — e.g. the board internal guard at `routers/boards/boards.py:39-46`), and `cloud_internal` is SaaS-only (absent in OSS). The upstream ports themselves (9000 API, 4000 collab) are compose-internal and not host-published; `EXPOSE` is documentation only.

## Why it's a vulnerability

Internal-only endpoints should not be reachable from the public edge at all — the edge is the natural place to enforce that boundary (`return 404` for `/internal`). Forwarding them means the *only* thing standing between the internet and internal functionality is the app-layer key check; any regression there (a weakened comparison, a mis-set key, a route added without the guard) becomes directly internet-exploitable. This is a defense-in-depth exposure rather than a live break, because the keys currently fail closed. It becomes material on **CLI-provisioned installs**, where F-68 shows the collab internal key is a hardcoded constant — there, the exposed `boards/*/ydoc` route would be unauth read/write (this stack uses a random key, so it is safe here).

## Reproduction steps

1. Hit an internal route through the public edge:
   ```bash
   curl -sS -o /dev/null -w '%{http_code}\n' "http://localhost:29562/api/v1/internal/..."     # e.g. a board ydoc/internal path
   ```
   → the request reaches the API (typically 401/403 because the `x-internal-key` is absent/wrong), demonstrating the route is *served at the edge*, not blocked.
2. Confirm no edge block exists: inspect `docker/nginx.conf` — there is a single `location /api/v1` and no deny/`return 404` for `/internal`.

## Impact & CVSS 3.1

Internal/`cloud_internal`/`ydoc` routes are internet-reachable; exploitation additionally requires an app-layer key failure (not present here). **CVSS 3.1 (`AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`)** — defense-in-depth; AC:H because a real break needs the key control to fail.

## Prerequisites

- None to reach the routes; a live compromise requires the internal-key gating to be bypassable (e.g. the F-68 hardcoded-key CLI scenario). No flag here.

## Suggested fix

At the edge, refuse internal paths — e.g. `location ~ ^/api/v1/(internal|cloud_internal)/ { return 404; }` before the general `/api/v1` block — and expose the board `ydoc` route only if it must be public. Keep the app-layer key gating as the second layer.
