# VULN-035 — Embed `embedUrl` → `<iframe src>` with no render-time scheme check (latent)

- **Severity:** Low — a stored `embedUrl` reaches an un-sandboxed `<iframe src>` with scheme validation only on the authoring input, bypassable by writing block content via the API; `data:`/`javascript:` in iframe `src` is opaque-origin / browser-blocked in modern engines, so realization is uncertain.
- **CVSS 3.1:** 3.5 — `AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N`
- **Confidence:** 6/10 — **NEEDS_MANUAL** (render-time behavior of a non-http(s) iframe `src` on the target browsers is unverified)
- **Raw finding:** F-65
- **Category:** Latent stored XSS / improper URL-scheme neutralization (CWE-79)
- **Location:** `apps/web/components/Objects/Editor/Extensions/EmbedObjects/EmbedObjectsComponent.tsx:91-100` (render), `:219-234` (authoring-only scheme coercion)
- **Status:** CONFIRMED (validation is authoring-only); latent (render firing unverified).

## Description

The embed block renders the stored `embedUrl` straight into an `<iframe src>`:

```tsx
// apps/web/components/Objects/Editor/Extensions/EmbedObjects/EmbedObjectsComponent.tsx:91-100
const processedUrl = isYoutubeUrl ? getYouTubeEmbedUrl(embedUrl) : embedUrl;   // raw embedUrl for non-YouTube
return (
  <iframe
    src={processedUrl}
    className="w-full h-full rounded-lg"
    frameBorder="0"
    allowFullScreen
  />
);
```

`embedUrl` comes from `props.node.attrs.embedUrl`. Scheme validation exists **only** in the authoring input's change handler, which coerces any non-`http(s)` scheme to `https:`:

```tsx
// :219-234 (handleUrlChange — the URL <input> onChange, i.e. the WRITE path)
const sanitizedUrl = DOMPurify.sanitize(newUrl);
let validatedUrl = sanitizedUrl;
if (sanitizedUrl) {
  try {
    const url = new URL(sanitizedUrl);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') { url.protocol = 'https:'; validatedUrl = url.toString(); }
  } catch { ... }
}
```

That coercion is never re-applied at render, so an `embedUrl` attribute written via the document/block API (or collab doc) rather than through the editor input reaches the iframe `src` unfiltered. **Correction from source verification:** this iframe carries **no `sandbox` attribute at all** (only `frameBorder`/`allowFullScreen`) — making it the least-contained of the embed iframes (VULN-036's board iframes at least set a `sandbox`). Even so, a `javascript:`/`data:` value in an iframe `src` runs in an opaque origin and is blocked outright by modern browsers, which bounds the practical impact — hence NEEDS_MANUAL rather than a confirmed XSS.

## Why it's a vulnerability

The app validates the URL scheme only where a human types it, treating the stored attribute as trusted at render. Anyone who can write activity/block content through the API (a course author, or a lower-privilege principal via a content-write path) can set `embedUrl` to a non-http(s) value that the authoring UI would have rejected, defeating the intended scheme allowlist. Combined with the absent `script-src` CSP (VULN-038), any renderer path that *did* execute the value would be same-origin script.

## Reproduction steps

1. As a course author, create an activity with an Embed block; via the API, write the block's `embedUrl` attribute to a non-http(s) value (e.g. `data:text/html,<script>alert(document.domain)</script>` or `javascript:alert(1)`), bypassing the editor input:
   ```http
   PUT http://localhost:29562/api/v1/activities/{activity_uuid}
   Cookie: LH_access=<author JWT>
   Content-Type: application/json

   { "content": { ...block with "embedUrl":"data:text/html,<script>alert(document.domain)</script>"... } }
   ```
2. Open the activity as a viewer → the Embed block renders `<iframe src="data:text/html,…">` with no sandbox.
3. (Manual, stage 10) Confirm on the target browsers whether the non-http(s) iframe `src` executes (expected: blocked for `javascript:`; `data:` runs in an opaque origin, so no same-origin token access).

## Impact & CVSS 3.1

Latent stored XSS bounded by browser iframe-scheme handling; at most opaque-origin script (no same-origin token theft) for `data:`, likely blocked for `javascript:`. **CVSS 3.5 (`AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N`)** — author privilege to plant, viewer interaction, uncertain firing.

## Prerequisites

- A course author (or any principal who can write block content via the API). Realization depends on the viewer's browser (NEEDS_MANUAL). No flag.

## Suggested fix

Validate the scheme at **render** (reject non-`http(s)`, or route through the existing `safeHref()`), reject non-http(s) `embedUrl` server-side on block write, and add a restrictive `sandbox` to this iframe to match the board embeds.
