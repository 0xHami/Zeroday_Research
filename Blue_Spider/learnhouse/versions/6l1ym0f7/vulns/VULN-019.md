# VULN-019 — Unauthenticated on-demand cache revalidation (ISR/perf DoS) + wildcard CORS

- **Severity:** Low–Medium (raw finding rated Medium; **downgraded** — impact is DoS/perf only, not cache poisoning or data exposure)
- **CVSS 3.1:** 5.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`
- **Confidence:** 9/10
- **Raw finding:** F-09
- **Category:** Missing authorization on a side-effecting endpoint (CWE-862) → availability
- **Location:** `apps/web/app/api/revalidate/route.ts:6-37`; `docker/nginx.conf:31-37`
- **Status:** CONFIRMED, reachable unauthenticated.

## Description

The Next.js on-demand revalidation route invalidates any cache tag with no secret/auth and answers with a wildcard CORS header on a side-effecting GET:

```ts
// apps/web/app/api/revalidate/route.ts
:7   const tag = searchParams.get('tag')
:17  revalidateTag(tag, {})          // no auth / no shared secret
:31  headers: { 'Access-Control-Allow-Origin': '*' }
```
nginx routes `/api/revalidate` to Next.js `:8000` (`docker/nginx.conf:31-37`), so it is reachable from the internet without credentials. `revalidateTag` marks caches stale (forcing re-fetch); Next.js documents that this endpoint should be protected by a shared secret.

**Correction to raw finding:** `revalidateTag` does **not** poison caches or expose data — it only forces revalidation. The impact is cache-stampede / performance DoS (load amplification onto the FastAPI backend), and the `ACAO:*` header adds negligible risk on a credential-less GET. Hence Low–Medium, not Medium.

## Root cause

The revalidation route ships without the shared-secret check the Next.js docs prescribe, and adds a wildcard CORS header to a side-effecting GET.

## Reproduce steps

```bash
curl 'https://TARGET/api/revalidate?tag=courses'   # -> {"revalidated":true}
# loop over organizations/courses/folders tags to continuously invalidate ISR caches
for t in courses organizations folders; do curl -s "https://TARGET/api/revalidate?tag=$t" >/dev/null; done
```

## Exploitation scenario

- **Access needed:** unauthenticated.
- **Gain:** repeatedly invalidate ISR cache tags → every subsequent page render re-fetches from the FastAPI backend → cache-stampede load amplification / degraded availability.

## Impact assessment

Availability-only: an unauthenticated attacker can strip the frontend's caching benefit and amplify backend load. No integrity/confidentiality impact (no poisoning, no data read).

## Suggested fix

Require a shared secret (`?secret=` / header compared with `crypto.timingSafeEqual`) as the Next.js docs prescribe, or restrict `/api/revalidate` to an internal network (don't proxy it from nginx to the internet). Remove the wildcard CORS header from this route.
