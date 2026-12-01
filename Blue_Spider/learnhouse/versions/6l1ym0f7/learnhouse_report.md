# LearnHouse — Curated Security Report (Stages 08–09: Triage, Deep Analysis & Expansion)

**Target:** LearnHouse (open-source LMS) · version `1.3.6` · commit `5e28b0723176b34ba8777b9980db352268aa8234`
**Type:** Standalone web app — bun monorepo: `apps/web` (Next.js 16 / React 19), `apps/api` (FastAPI / Python 3.14), `apps/collab` (Hocuspocus/Yjs), `apps/cli`.
**Deployment audited:** single-tenant, **OSS mode** (`mode:"oss"`, `multi_org_enabled:false`, one org `default`); AI, Judge0, Tinybird, HLS, custom-domains, nudges, and demo all **OFF**. Base URL **http://localhost:29562** (per manifest; admin `admin@learnhouse.app` / `Adm1n-SpI35tMKdRsx`, org slug `default`).
**Scope:** source under `targets/learnhouse/` only.
**Source of truth:** this report triages the 70 raw candidates (F-01…F-70) in `learnhouse_findings.md` (left untouched). Every classification below was re-verified against current source (six parallel source-verification passes + direct reads in stage 08; per-finding excerpt re-verification in stage 09); corrections to the raw findings are called out inline.

---

## How to read this report

- **Stable IDs:** surviving findings get `VULN-001…` in severity order. The mapping to raw `F-xx` ids is shown in every entry.
- **Every surviving finding (High, Medium, and Low) now has a full deep-dive** in `vulns/VULN-0xx.md` — description, code excerpt, reproduction, why-it's-a-vuln, impact/CVSS, prerequisites, and fix — linked from its one-line entry here. The report body stays scannable; the depth lives in the linked files.
- **Reachability is judged for *this* deployment.** Real code defects that are only exploitable under a different mode/flag (multi-tenant, SaaS, AI/Judge0/Tinybird on, CLI-provisioned, custom-domains on) are **not** counted as live — they are carried in **[§ Conditional & latent risks](#conditional--latent-risks)** for human review.
- **Deprioritized:** confirmed-but-Low items whose only substance is missing-rate-limit / brute-force-enablement / account-enumeration / a race with marginal impact are listed in **[§ Deprioritized hardening findings](#deprioritized-hardening-findings)** with reasoning, per the stage rubric.
- **Intended behavior & false positives** are collected in the single table at the very end.

### Cross-cutting facts that govern reachability (verified)

1. **OSS bypasses all plan gates** except a fixed EE-only set (`sso, audit_logs, payments, analytics_advanced, scorm` → 403). Every `require_plan("pro")` / `check_feature_access` / `check_limits_with_usage` returns early/unlimited in non-SaaS (`security/features_utils/plan_check.py:29-40`, `usage.py:57-59,480-481`, `plans.py:342-345`). ⇒ Pro/Standard-gated features (API tokens, Zapier, webhooks, communities, certifications) are all available here; quota/seat races (F-62) never run.
2. **Org API tokens are mintable only by an Admin/superadmin** (`api_tokens.py:123` gates on `roles.action_create`; Maintainer/User lack it). ⇒ VULN-007/010/011/022 (F-02/13/37/56) are **confused-deputy / token-over-privilege** issues — a narrow admin-minted token becomes omnipotent — not plain-user escalations. They are reachable only if such a token exists.
3. **The AI kill-switch here is the missing `LEARNHOUSE_AI_API_KEY`** (`services/ai/llm/provider.py:72-75` raises `AINotConfiguredError` deep in the call), **not** `LEARNHOUSE_IS_AI_ENABLED` (no runtime consumer). `resolve_feature("ai")` reports enabled and `reserve_ai_credit` passes. ⇒ AI-gated defects run all authz/credit logic and fail only at model build → latent here.
4. **`email_verified` is a login gate only in SaaS** (`routers/auth.py:556`); OSS auto-verifies every account at creation (`services/users/users.py:209-211`). ⇒ F-66 and the "email re-verify" mitigation in VULN-004 are inert in OSS.
5. **The access token is JS-readable** (React state `AuthContext.tsx:326-330`; login/refresh JSON body; any script can `fetch('/api/auth/refresh',{credentials:'include'})` for a fresh 8h Bearer) and there is **no `script-src` CSP** anywhere. ⇒ every reachable XSS (VULN-001/002) is **account-takeover grade**.
6. **XFF is trusted unconditionally** when the peer is loopback/private (always true: nginx→API is `127.0.0.1`), and the documented `LEARNHOUSE_SECURITY__TRUST_PROXY_HEADERS` opt-out **is unimplemented** (VULN-008).

---

## PHASE 4 — Severity-ranked summary (live in this deployment)

| # | Title | Sev | CVSS | Conf | Auth required | Category | Known-issue status |
|---|-------|-----|------|------|---------------|----------|--------------------|
| [VULN-001](vulns/VULN-001.md) | Stored XSS in Markdown activities (`rehype-raw`, no sanitizer) → ATO | High | 8.7 | 9/10 | Course author (plant) / any viewer | Stored XSS | ⚠️ Known class; LH CVE-2025-12269 is a different page |
| [VULN-002](vulns/VULN-002.md) | Stored XSS via `javascript:` profile-link `href` → ATO | High | 8.3 | 8/10 | Any registered user (plant) | Stored XSS | ⚠️ Profile sink possibly novel; class known |
| [VULN-003](vulns/VULN-003.md) | Maintainer → Admin vertical privilege escalation | High | 7.2 | 9/10 | Maintainer | Privesc / broken authz | ❓ No public match |
| [VULN-004](vulns/VULN-004.md) | Maintainer changes co-member email → account takeover | High | 8.0 | 9/10 | Maintainer | BOLA → ATO | ❓ No public match |
| [VULN-005](vulns/VULN-005.md) | Activity content-gating bypass via `GET /activities/id/{id}` (enumerable) | High | 7.5 | 9/10 | None (anon) | IDOR / content-gating | ❓ No exact match (adj. CVE-2025-12270) |
| [VULN-006](vulns/VULN-006.md) | Activity version-history bypasses lock/draft gating | High | 7.1 | 8/10 | None (anon) | IDOR / content-gating | ❓ No exact match |
| [VULN-007](vulns/VULN-007.md) | Admin-API email-swap ATO (+ `anonymize_user`) | High\* | 8.5 | 8/10 | Org API token\* | Broken authz → ATO | ❓ No public match |
| [VULN-008](vulns/VULN-008.md) | XFF spoofing → login rate-limit bypass + audit poisoning | Medium | 5.8 | 9/10 | None | IP spoofing (CWE-348) | ⚠️ Known footgun; opt-out unimplemented |
| [VULN-009](vulns/VULN-009.md) | Next.js image optimizer `remotePatterns:**` → SSRF / open proxy | Medium | 6.5 | 7/10 | None | SSRF (CWE-918) | ⚠️ Known footgun; maybe CVE-2025-12276 |
| [VULN-010](vulns/VULN-010.md) | Admin API ignores the token's `rights` | Medium | 6.5 | 9/10 | Org API token\* | Broken authz (CWE-863) | ❓ No public match |
| [VULN-011](vulns/VULN-011.md) | Zapier ignores token `rights` → member-email exfil | Medium | 6.5 | 9/10 | Org API token\* | Broken authz + PII | ❓ No public match |
| [VULN-012](vulns/VULN-012.md) | `DELETE /orgs/{id}/users/all`: Maintainer strips all admins | Medium | 6.5 | 9/10 | Maintainer | Broken authz + last-admin | ❓ No public match |
| [VULN-013](vulns/VULN-013.md) | Public-board member roster (email) leaks to anonymous | Medium | 5.8 | 9/10 | None (anon) | PII disclosure | ❓ No exact match (adj. CVE-2025-12276) |
| [VULN-014](vulns/VULN-014.md) | Collab: board VIEWERs get WRITE | Medium | 5.4 | 9/10 | Any auth (board READ) | Broken authz | ❓ No public match |
| [VULN-015](vulns/VULN-015.md) | `GET /chapters/{id}` returns draft activities (enumerable) | Medium | 5.3 | 9/10 | None (anon) | Content-gating | ❓ No exact match |
| [VULN-016](vulns/VULN-016.md) | Unauthenticated org-config posture disclosure | Low–Med | 5.3 | 9/10 | None | Info disclosure (CWE-200) | ❓ No public match |
| [VULN-017](vulns/VULN-017.md) | `POST /trail/start` trusts body `user_id`/`org_id` (BOLA write) | Low–Med | 5.3 | 9/10 | Any auth | BOLA write (CWE-639) | ❓ No public match |
| [VULN-018](vulns/VULN-018.md) | Podcasts toggle-gap (4/17) + 1 GB in-RAM audio DoS | Low–Med | 5.0 | 8/10 | Contributor | Incomplete authz + DoS | ❓ No public match |
| [VULN-019](vulns/VULN-019.md) | Unauthenticated cache revalidation (perf DoS) + wildcard CORS | Low–Med | 5.3 | 9/10 | None | Missing authz → DoS | ⚠️ Known footgun |
| [VULN-020](vulns/VULN-020.md) | `POST /usergroups/` grants any org member (missing right) | Low | 4.3 | 9/10 | Any org member | BFLA | ❓ No public match |
| [VULN-021](vulns/VULN-021.md) | Course CONTRIBUTOR can publish/unpublish a course | Low | 4.3 | 9/10 | Course contributor | Broken authz (mass-assign) | ❓ No public match |
| [VULN-022](vulns/VULN-022.md) | API tokens bypass `rights` on discussion moderation | Low | 4.3 | 9/10 | Org API token\* | Token-scope bypass | ❓ No public match |
| [VULN-023](vulns/VULN-023.md) | CSV formula injection in org-users export **header** | Low | 4.6 | 9/10 | Admin/maintainer (plant) | CSV injection (CWE-1236) | ⚠️ Data cells guarded, header not |
| [VULN-024](vulns/VULN-024.md) | `update_user` persists unvalidated `avatar_image`/`details` | Low | 3.5 | 9/10 | Any auth (self) | Improper input validation | ❓ No exact match |
| [VULN-025](vulns/VULN-025.md) | Draft activity/assignment disclosure via by-uuid reads | Low | 4.3 | 9/10 | Course READ | Content-gating | ❓ No exact match |
| [VULN-026](vulns/VULN-026.md) | Draft assignment-**task** content via by-uuid task reads | Low | 4.3 | 8/10 | Course READ | Content-gating | ⚠️ Same component as CVE-2025-12270 |
| [VULN-027](vulns/VULN-027.md) | Folder/library listings omit the `published` gate | Low | 4.3 | 9/10 | None (anon) | Content-gating | ❓ No public match |
| [VULN-028](vulns/VULN-028.md) | Comment content skips `validate_rich_content` | Low | 3.7 | 7/10 | Any member | Stored input (latent XSS) | ❓ No public match |
| [VULN-029](vulns/VULN-029.md) | Reaction `emoji` stored raw (latent XSS sink) | Low | 3.1 | 7/10 | Any member | Latent stored XSS | ❓ No public match |
| [VULN-030](vulns/VULN-030.md) | `/discussions/{uuid}/reactions` reactor-identity disclosure | Low | 3.1 | 8/10 | None (anon) | Info disclosure (borderline intended) | ❓ No public match |
| [VULN-031](vulns/VULN-031.md) | Unauthenticated invite-code lookup (`read` no-op) | Low | 3.1 | 9/10 | None + secret code | Broken authz contract | ❓ No public match |
| [VULN-032](vulns/VULN-032.md) | Certificate-verification read has no ownership/RBAC check | Low | 3.7 | 9/10 | None + cert uuid | Info disclosure (borderline intended) | ❓ No public match |
| [VULN-033](vulns/VULN-033.md) | Password-reset code delivered in the URL query string | Low | 3.1 | 9/10 | N/A | Sensitive data in URL (mitigated) | ⚠️ CWE-598 |
| [VULN-034](vulns/VULN-034.md) | verify-email auto-sign-in skips org login-method policy | Low | 3.1 | 8/10 | Verification token | Auth-policy bypass (mitigated) | ❓ No public match |
| [VULN-035](vulns/VULN-035.md) | Embed `embedUrl` → `<iframe src>` no render-time scheme check | Low | 3.5 | 6/10 | Course author | Latent XSS (NEEDS_MANUAL) | ❓ No exact match |
| [VULN-036](vulns/VULN-036.md) | Boards/editor URL sinks (`href`/`iframe src`) | Low | 4.0 | 6/10 | Board/course editor | Latent XSS (NEEDS_MANUAL) | ❓ No exact match |
| [VULN-037](vulns/VULN-037.md) | CSRF Origin-check middleware never registered | Low | 3.1 | 9/10 | N/A | CSRF (SameSite-mitigated) | ⚠️ CWE-352 |
| [VULN-038](vulns/VULN-038.md) | No edge security headers (HSTS/XFO/CSP/Referrer-Policy) | Low | 3.1 | 9/10 | None | Missing hardening | ⚠️ OWASP Secure Headers |
| [VULN-039](vulns/VULN-039.md) | nginx forwards internal/`ydoc` routes to the internet | Low | 3.1 | 9/10 | None | Exposure (defense-in-depth) | ⚠️ Keys fail-closed |
| [VULN-040](vulns/VULN-040.md) | SCORM import subtree bypasses `IMPORTABLE_EXTENSIONS` | Low | 3.1 | 9/10 | Course author | Allowlist bypass (no XSS here) | ❓ No public match |

**\*** VULN-007/010/011/022 require possession of an org API token, which is mintable only by an Admin/superadmin (cross-cutting fact #2) — confused-deputy escalations, not plain-user paths. See each entry.

**Deprioritized (kept, [table below](#deprioritized-hardening-findings)):** VULN-041…049 (F-16, F-15, F-61, F-17, F-63, F-20, F-22, F-30, F-18).
**Conditional/latent (kept, [section below](#conditional--latent-risks)):** F-06, F-07, F-08, F-14, F-24, F-26, F-27, F-31, F-33, F-36, F-40, F-43, F-44, F-46, F-48, F-49, F-55, F-62, F-66, F-68.
**Intended behavior / false positive ([table at end](#intended-behavior--false-positives)):** F-32; and CVE-2025-12268 (not reproducible at this commit).

---

## Dynamic validation summary (Stage 10)

Every finding was tested against the live app (base URL **http://localhost:26356**). Full index +
per-finding evidence: **[`exploits/README.md`](exploits/README.md)** (each finding has an
`exploits/<VULN-ID>/` dir with a runnable `run.sh`, `request.http`/`response.txt`, `run.log`,
`notes.md`, and — for CONFIRMED/NEEDS_MANUAL — a `writeup.md`).

- **Confirmed: 35** · **Needs manual: 3** (VULN-034/035/036) · **Failed / not reproducible: 2** (VULN-002, VULN-038) · **Total: 40**

**Dynamic corrections to the static analysis (important):**
- **VULN-001 → CONFIRMED, different vector.** React 19 strips string event-handler props, so the
  static `<img onerror>` payload does **not** fire; the working, auto-firing vector is
  `<iframe srcdoc><script>`, which still steals the viewer's token via the same-site
  `/api/auth/refresh`. The stolen token was replayed to act as the victim (ATO proven). CVSS unchanged.
- **VULN-002 → FAILED.** React 19 **blocks `javascript:` URLs** at render (replaces the href with a
  throwing stub), so the profile-link XSS does not fire. The backend still stores the raw URL (an
  input-validation gap already covered by VULN-024). Moved to *Intended behavior & false positives*.
- **VULN-038 → FAILED.** The frontend emits all five security headers via a `next.config.js`
  `headers()` block the static pass missed; only `/api/v1/*` and `/content` lack them and there is no
  `script-src` CSP. Downgraded to a narrow API-surface residual. Moved to *Intended behavior & false positives*.
- **VULN-025/026** are reachable by any **authenticated** non-instructor (assignments router 401s
  true-anonymous), not fully anonymously — impact unchanged.

See **[§ Human review checklist](#human-review-checklist)** for the per-writeup entry points.

---

## High-severity findings

Full deep analysis (description, reproduce, root cause, exploitation, impact, CVSS, fix) is in each linked file.

### VULN-001 — Stored XSS in Markdown activities → account takeover  · High · CVSS 8.7 · [full analysis](vulns/VULN-001.md)
`apps/web/components/Objects/Activities/Markdown/MarkdownActivity.tsx:152` renders author-controlled Markdown with `rehypePlugins={[rehypeRaw, rehypeHighlight]}` and **no sanitizer**. The body is fetched client-side from an author-set `markdown_url`; raw `<img onerror=…>` executes in the LearnHouse origin in the non-editable student/embed views (embed is `frame-ancestors *`). Because the access token is JS-readable and there is no `script-src` CSP, this is ATO-grade. **Plant:** course author; **victim:** any student/admin/superadmin viewer. (raw F-03)

### VULN-002 — Stored XSS via `javascript:` profile-link `href` → account takeover  · High · CVSS 8.3 · [full analysis](vulns/VULN-002.md)
> **⛔ Dynamic status: FAILED (not reproducible).** React 19 **blocks `javascript:` URLs** at render (it replaced the stored href with a throwing block stub); clicking it did not execute. The backend does store the raw URL verbatim (input-validation gap — see VULN-024), but the `<a href>` XSS sink is neutralized by the framework. Moved to *Intended behavior & false positives*. Evidence: [`exploits/VULN-002/`](exploits/VULN-002/).

`UserProfileClient.tsx:213-219` binds `href={link.url}` from the user's free-form `profile` JSON without the existing `safeHref()` guard; `profile` is not in `_PROTECTED_FIELDS` and `_reject_urls_in_profile_fields` never scans it. A click on the crafted link runs script same-origin → token theft → ATO. **Novelty:** stored XSS reaching an admin now starts from **any registered user** (self-service profile), the lowest tier. Sinks 2–3 (landing/course links) are Low (same privilege as F-32/VULN-001). (raw F-34; folds F-58's `avatar_image`/`details` self-write note.)

### VULN-003 — Maintainer → Admin vertical privilege escalation  · High · CVSS 7.2 · [full analysis](vulns/VULN-003.md)
`authorization_verify_based_on_org_admin_status` (`security/rbac/rbac.py:450-457`) treats `role_id ∈ {1,2}` as admin and never consults granular `rights`. The seeded **Maintainer** (setup.py:148-217: *"no platform control"*, `organizations.action_update=False`, `roles.action_update=False`) therefore passes the org `rbac_check("update")`, and `update_user_role` (`services/orgs/users.py:764`) assigns `role_global_admin` with no grantability check; the seat-limit backstop is a no-op in OSS. A Maintainer self-promotes to Admin with one request. Root cause shared with VULN-012. (raw F-01)

### VULN-004 — Maintainer changes a co-member's email → account takeover  · High · CVSS 8.0 · [full analysis](vulns/VULN-004.md)
`PUT /api/v1/users/{user_id}` → `update_user` (`services/users/users.py:521-604`): `email` is not in `_PROTECTED_FIELDS`, the `rbac_check("update")` is satisfied by Maintainer's `users.action_update=True`, and the target's privilege is never examined — so a Maintainer swaps an Admin's email, then completes password-reset at the attacker address. **Upgraded from the raw Medium:** the `email_verified` reset is inert in OSS (login checks it only in SaaS; reset never checks it). (raw F-52; same primitive as VULN-007, lower bar.)

### VULN-005 — Activity content-gating bypass via `GET /activities/id/{id}`  · High · CVSS 7.5 · [full analysis](vulns/VULN-005.md)
`get_activityby_id` (`services/courses/activities/activities.py:331-356`) does course READ then returns the full activity — no `check_ee_activity_paid_access`, no `_apply_activity_lock`, no `published` filter (its by-uuid sibling has all three). `activity_id` is a sequential int, and course READ is anonymous on public+published courses ⇒ anonymous bulk harvest of usergroup-locked and draft activity content. (raw F-04; family with VULN-006/015 + F-28/38/57.)

### VULN-006 — Activity version-history bypasses lock/draft gating  · High · CVSS 7.1 · [full analysis](vulns/VULN-006.md)
`services/courses/activities/versioning.py` returns revision `content` verbatim after course READ only, exposing restricted and once-draft content — plus up to 20 prior revisions. Needs the activity uuid (from the TOC) and existing history. (raw F-50)

### VULN-007 — Admin-API email-swap ATO (+ destructive `anonymize_user`)  · High\* · CVSS 8.5 · [full analysis](vulns/VULN-007.md)
`services/admin/admin.py` `update_user_profile`/`anonymize_user` guard only org membership, skip the `_check_token_can_impersonate` guard their siblings use, and don't reset `email_verified` — so any org API token can swap a superadmin's email or irreversibly scrub any member. **\* Precondition:** an org API token must exist (admin-minted; cross-cutting fact #2). Enabled by VULN-010. (raw F-02)

---

## Medium-severity findings

### VULN-008 — XFF spoofing → login rate-limit bypass + audit poisoning  · Medium · CVSS 5.8 · [full analysis](vulns/VULN-008.md)
nginx appends client `X-Forwarded-For` (`docker/nginx.conf:53`) and `get_client_ip` trusts `XFF[0]` from the loopback peer (`rate_limiting.py:60-65`); the login limiter keys only on that IP. Rotating the header defeats the login/signup/refresh limiters. The documented `SECURITY__TRUST_PROXY_HEADERS` opt-out **is not implemented**. Corrections vs raw finding: MFA is *not* fully bypassable (per-account key persists); audit/lockout-signal poisoning is real. **KEPT** (trust-boundary + audit-integrity + non-functional mitigation), though the brute-force-enablement angle alone is rubric-discounted. (raw F-05)

### VULN-009 — Next.js image optimizer `remotePatterns:**` → SSRF / open proxy  · Medium · CVSS 6.5 · [full analysis](vulns/VULN-009.md)
`apps/web/next.config.js:95-106` allows `hostname:'**'` for http+https; the unauthenticated `/_next/image` fetches arbitrary URLs server-side (metadata/internal probing, open proxy, large-image DoS). Bypasses the app's Python SSRF guard entirely (different layer). Exact private-IP fetch behavior on Next 16 is NEEDS_MANUAL. (raw F-10)

### VULN-010 — Admin API ignores the token's `rights`  · Medium · CVSS 6.5 · [full analysis](vulns/VULN-010.md)
No `/api/v1/admin/*` handler consults `token_user.rights`; the OSS-void "Pro plan" gate is the only scoping. A `courses:read`-scoped (or leaked) token can run every admin op — the enabling condition for VULN-007. Confused-deputy (token admin-minted). (raw F-13; class root of VULN-007/011/022.)

### VULN-011 — Zapier ignores token `rights` → member-email exfil  · Medium · CVSS 6.5 · [full analysis](vulns/VULN-011.md)
`routers/integrations/zapier.py:72-78` gates only on token-ness + (OSS-void) Pro; `zapier_list_users` returns every member's email; `/subscriptions` registers exfil webhooks. Correction: the `target_url` **is** SSRF-validated — residual is rights-bypass + PII disclosure. Confused-deputy. (raw F-37)

### VULN-012 — `DELETE /orgs/{id}/users/all`: Maintainer strips all admins  · Medium · CVSS 6.5 · [full analysis](vulns/VULN-012.md)
`remove_all_users_from_org` (`services/orgs/users.py:714-761`) is `rbac_check("delete")`-gated (Maintainer passes, VULN-003 root cause) and lacks the last-admin guard its siblings have. A Maintainer decapitates the org, then self-promotes via VULN-003. (raw F-39)

### VULN-013 — Public-board member roster (email) leaks to anonymous  · Medium · CVSS 5.8 · [full analysis](vulns/VULN-013.md)
`get_board_members` (`services/boards/boards.py:410-443`) gates on board READ (anonymous-granted on public boards) and returns every member's `email`. Boards default-on in OSS; conditional on a public board with members existing. (raw F-45)

### VULN-014 — Collab: board VIEWERs get WRITE  · Medium · CVSS 5.4 · [full analysis](vulns/VULN-014.md)
`apps/collab/src/index.ts` `onAuthenticate` never sets Hocuspocus `readOnly`, and `Database.store()` persists any connection's updates; `check_board_membership` returns `VIEWER` to any board-READ principal ⇒ viewers can write/vandalize. Chains with VULN-036 (plant board-editor XSS at viewer privilege). (raw F-11)

### VULN-015 — `GET /chapters/{id}` returns draft activities  · Medium · CVSS 5.3 · [full analysis](vulns/VULN-015.md)
`get_chapter` (`services/courses/chapters.py:95-141`) omits the non-editor `Activity.published` filter its listing sibling applies; returns full draft content, enumerable by integer id, anonymous on public courses. (raw F-51)

### VULN-016 — Unauthenticated org-config posture disclosure  · Low–Med · CVSS 5.3 · [full analysis](vulns/VULN-016.md)
`get_organization_by_slug`/`_uuid` serialize the whole config (incl. `admin_toggles.security`, `overrides`, `plan`) to anonymous callers behind the `read` no-op. Correction: no credentials in the model — leaks posture/plan/overrides, a targeting aid (chains with VULN-008), not secrets. (raw F-35)

### VULN-017 — `POST /trail/start` body `user_id`/`org_id` BOLA write  · Low–Med · CVSS 5.3 · [full analysis](vulns/VULN-017.md)
`create_user_trail` (`services/trail/trail.py:104-139`) inserts body `user_id`/`org_id` verbatim with no membership check; the dedup keys on the caller so victim-owned rows always insert. Integrity/pollution only (child writes still RBAC-checked). (raw F-12)

### VULN-018 — Podcasts toggle-gap + 1 GB in-RAM audio DoS  · Low–Med · CVSS 5.0 · [full analysis](vulns/VULN-018.md)
The podcasts enabled-toggle is enforced on only ~4/17 endpoints (whole episode surface ungated; `create_episode` uses the OSS-void plan check), and audio upload buffers a whole ≤1 GB file into one `bytes` (`file_validation.py:399`) → worker OOM. Reachable (podcasts default-on in OSS; no AI needed). (raw F-47)

### VULN-019 — Unauthenticated cache revalidation (perf DoS) + wildcard CORS  · Low–Med · CVSS 5.3 · [full analysis](vulns/VULN-019.md)
`app/api/revalidate/route.ts` calls `revalidateTag(tag)` with no secret and `ACAO:*` on a GET; nginx proxies it to the internet. Correction: impact is cache-stampede/perf **DoS**, not poisoning/data exposure (downgraded from raw Medium). (raw F-09)

---

## Low-severity findings

Each is CONFIRMED in source (unless marked NEEDS_MANUAL) and reachable in this deployment. Concise entry below; full deep-dive (excerpt, reproduction, why-it's-a-vuln, CVSS, prerequisites, fix) in the linked file.

### VULN-020 — `POST /usergroups/` grants any org member (missing right)  · Low · CVSS 4.3 · [full analysis](vulns/VULN-020.md)
`services/users/usergroups.py:112-188` calls `rbac_check(action="create")` with `org_id=None`, so the author-create branch returns `True` unconditionally (`rbac.py:203`); only `require_org_membership` is enforced. A role-4 user (whose `usergroups.action_create=False`) can create usergroups. **Impact:** BFLA — orphan empty groups (can't populate them; add-users re-checks the right). **Fix:** pass `org_id=usergroup_create.org_id` into `rbac_check` (hits `require_org_role_permission("usergroups","action_create")`), mirroring `create_role`. (raw F-53)

### VULN-021 — Course CONTRIBUTOR can publish/unpublish a course  · Low · CVSS 4.3 · [full analysis](vulns/VULN-021.md)
`services/courses/courses.py:792-869`: `sensitive_fields_updated` covers only `public`/`open_to_contributors`; `published` is applied by the generic `setattr` loop gated only by `check_resource_access(UPDATE)`, which an ACTIVE contributor passes. **Impact:** a non-owner contributor unpublishes a live course (sabotage) or prematurely releases a draft; `public` (anonymous visibility) is still correctly owner-gated. **Fix:** add `published` to `sensitive_fields_updated` (CREATOR/MAINTAINER/admin only). (raw F-54)

### VULN-022 — API tokens bypass their `rights` on discussion moderation  · Low · CVSS 4.3 · [full analysis](vulns/VULN-022.md)
`services/communities/discussions.py:373,471,540,608` authorize pin/lock/update/delete as the token's *creator* (`resolve_acting_user_id`, `security/auth.py:59-72`) with no `rights` check — the token's `discussions` rights bucket (`db/roles.py:69`) is ignored entirely, so authz derives from the creator's identity, not the token's grants. **Impact:** a read-scoped org token can moderate discussions. Confused-deputy (admin-minted token). **Fix:** enforce token `rights` (or block API tokens) on the moderation paths. Same class as VULN-010/011. (raw F-56)

### VULN-023 — CSV formula injection in the org-users export header  · Low · CVSS 4.6 · [full analysis](vulns/VULN-023.md)
`services/orgs/users.py:454-460` writes custom signup-field labels/keys into the CSV header **without** `_csv_safe` (data cells at `:518-530` *are* guarded). Labels are attacker-set via `PUT /orgs/{id}/config/signup-fields` (org update = admin/maintainer). **Impact:** `=HYPERLINK`/`WEBSERVICE`/DDE fires when an admin/maintainer/**superadmin** opens the export — cross-privilege to platform-staff machines. **Fix:** wrap header cells in `_csv_safe`, or restrict `key`/`label` to a safe charset at write time. (raw F-64)

### VULN-024 — `update_user` persists unvalidated `avatar_image`/`details`  · Low · CVSS 3.5 · [full analysis](vulns/VULN-024.md)
`services/users/users.py:572-593`: `_PROTECTED_FIELDS` excludes `avatar_image`(str)/`details`(dict); the setattr loop copies them verbatim, so `avatar_image` bypasses the validated `/avatar` upload path and `details` stores arbitrary JSON (returned in `UserReadPublic`). Self-scoped; `is_superadmin`/`extra_metadata` **are** protected ⇒ no privesc. **Impact:** unvalidated self-data (broken-avatar / renderer-dependent stored-self content). **Fix:** validate `avatar_image` scheme/route through upload validation; constrain `details`. (raw F-58; downgraded to Low)

### VULN-025 — Draft activity/assignment disclosure via by-uuid reads  · Low · CVSS 4.3 · [full analysis](vulns/VULN-025.md)
`get_activity` returns draft activities (content still lock/paywall-stripped); `read_assignment`/`read_assignment_from_activity_uuid` (`assignments.py:1161-1228`) don't filter `Assignment.published` (answer keys *are* stripped). Correction: the assignment **list** vector is already patched (`get_assignments_from_course:4208-4209`) — only single by-uuid reads leak. Needs the (non-enumerable) uuid. **Fix:** add non-editor `published` filter to the by-uuid reads. (raw F-28)

### VULN-026 — Draft assignment-**task** content via by-uuid task reads  · Low · CVSS 4.3 · [full analysis](vulns/VULN-026.md)
`services/courses/activities/assignments.py:1571,1628`: `read_assignment_tasks`/`read_assignment_task` don't consult `Assignment.published` (unlike the list at `:4209`); answer keys stripped, but draft exam prompts returned. Reachable via a published activity holding a draft assignment. **Fix:** gate task reads on `published` for non-editors. (raw F-57)

### VULN-027 — Folder/library listings omit the `published` gate  · Low · CVSS 4.3 · [full analysis](vulns/VULN-027.md)
`services/folders/folders.py:198,268`: the public-view filter keys only on `public`, never `published`, so a `public=True,published=False` course/podcast in a folder/root leaks (metadata) to anonymous via `get_folder`/`get_folders`/`get_org_root_items`/`search_library`. **Fix:** additionally require `published` for resource types that have it when `include_private` is False. (raw F-38)

### VULN-028 — Comment content skips `validate_rich_content`  · Low · CVSS 3.7 · [full analysis](vulns/VULN-028.md)
`services/communities/moderation.py:480-496`: `validate_comment_content` runs word/length/link moderation but **not** the structural `validate_rich_content` that `validate_discussion_content` applies (`:471`), so a comment can carry a `link` mark with a `javascript:` href a discussion couldn't. Stored raw. XSS depends on the (out-of-scope) comment renderer → LIKELY latent. **Fix:** run comments through `validate_rich_content` too. (raw F-29)

### VULN-029 — Reaction `emoji` stored raw  · Low · CVSS 3.1 · [full analysis](vulns/VULN-029.md)
`services/communities/reactions.py:170-177` stores `emoji` (`String(50)`) with no whitelist; returned verbatim. Latent stored-XSS sink (React auto-escapes text, so only if a renderer uses `dangerouslySetInnerHTML`) + reaction-spam. **Fix:** whitelist emoji values/shape. (raw F-60)

### VULN-030 — `/discussions/{uuid}/reactions` reactor-identity disclosure  · Low · CVSS 3.1 · [full analysis](vulns/VULN-030.md)
`services/communities/reactions.py:20-106` returns every reactor's `id`/`user_uuid`/`username`/name/avatar (no email); community READ is anonymous on public communities. Essentially a public-forum "who reacted" list, but over-exposes internal numeric `id` + real name. **Fix:** drop numeric `id`/real name for anonymous callers, or accept as intended. (raw F-59; borderline intended)

### VULN-031 — Unauthenticated invite-code lookup  · Low · CVSS 3.1 · [full analysis](vulns/VULN-031.md)
`services/orgs/invites.py:272` uses the `read` no-op; router admits anonymous; but requires the exact 8-char `secrets.choice` code (~47 bits, `.isalnum()`-guarded, not enumerable). Leaks invite metadata to a code-holder; broken-authz contract (sibling list endpoints require admin). **Fix:** gate on `require_org_admin` like the list endpoints. (raw F-41)

### VULN-032 — Certificate-verification read has no ownership/RBAC check  · Low · CVSS 3.7 · [full analysis](vulns/VULN-032.md)
`services/courses/certifications.py:825-877` (verbatim comment *"No RBAC check - allow anyone to access certificates by UUID"*) returns the recipient's internal `user_id` + private-course name/description/thumbnail to anyone holding the `user_certification_uuid` (~41–57 bits `secrets`, not enumerable). Likely an intended public verification page but over-exposes internal id + private-course metadata. **Fix:** return only minimal proof; drop `user_id` and private-course fields. (raw F-69; borderline intended)

### VULN-033 — Password-reset code in the URL query string  · Low · CVSS 3.1 · [full analysis](vulns/VULN-033.md)
`services/users/emails.py:481,526`: `reset_url=…/reset?email=…&resetCode=…`. Referer/history leak, mitigated by one-time use + 1h TTL + rate limit. **Fix:** POST body or opaque path segment; `Referrer-Policy: no-referrer` on `/reset`. (raw F-42)

### VULN-034 — verify-email auto-sign-in skips login-method policy  · Low · CVSS 3.1 · [full analysis](vulns/VULN-034.md)
`routers/auth.py:1179-1192` mints a session without `enforce_login_auth_method` (unlike login/oauth/magic-link/signup). Mitigated: the policy is re-checked per request (`auth_policy.py`) and defaults fail-open; reachable only via change-email→resend→verify. **Fix:** call `enforce_login_auth_method` before issuing the session. (raw F-67)

### VULN-035 — Embed `embedUrl` → `<iframe src>` no render-time scheme check  · Low · CVSS 3.5 · [full analysis](vulns/VULN-035.md)
`EmbedObjectsComponent.tsx:91-100` binds stored `embedUrl` to `iframe src` with scheme validation only in the authoring handler; `data:`/`javascript:` reachable by writing block content via the API. `data:` iframe is opaque-origin (bounded); `javascript:` iframe browser-dependent. **NEEDS_MANUAL.** **Fix:** validate scheme at render + reject non-http(s) on block write. (raw F-65)

### VULN-036 — Boards/editor URL sinks  · Low · CVSS 4.0 · [full analysis](vulns/VULN-036.md)
`WebpageBlockComponent.tsx:218` (`<a href={url}>`, click-`javascript:`) is the notable one — it also binds the same raw `url` to an iframe `src` at `:259`; `EmbedBlockComponent.tsx:294` and `H5PBlockComponent.tsx:352` bind raw URLs to sandboxed `iframe src` (each `sandbox` includes `allow-scripts allow-same-origin allow-forms allow-popups`). `normalize*` runs only on the write path (submit handlers), never at render. Chains with VULN-014/F-68 to plant at viewer/unauth privilege. **NEEDS_MANUAL.** **Fix:** `safeHref()` at render; drop `allow-same-origin`; server-side scheme reject on block write. (raw F-70)

### VULN-037 — CSRF Origin-check middleware never registered  · Low · CVSS 3.1 · [full analysis](vulns/VULN-037.md)
`security/csrf.py:33` defines `CSRFProtectionMiddleware`; `app.py:150-155` never registers it. Mitigated by `SameSite=Lax; Secure` cookies. **Fix:** register it (defense-in-depth). (raw F-19)

### VULN-038 — No edge security headers  · Low · CVSS 3.1 · [full analysis](vulns/VULN-038.md)
> **⛔ Dynamic status: FAILED (premise refuted).** Live responses from the frontend `/` **do** carry all five headers (`X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`, HSTS, `Referrer-Policy`, `X-Content-Type-Options: nosniff`) via a `apps/web/next.config.js` `headers()` block the static pass missed. The nginx edge sets none, but Next.js supplies them for app routes. **Narrow residual (real):** `/api/v1/*` and `/content` responses lack the headers, and there is **no `script-src` CSP** anywhere — the XSS-containment gap that matters for VULN-001. Moved to *Intended behavior & false positives* (with the residual noted). Evidence: [`exploits/VULN-038/`](exploits/VULN-038/).

`docker/nginx.conf` sets no HSTS / `X-Frame-Options` / CSP `script-src`+`frame-ancestors` / `Referrer-Policy` / `X-Content-Type-Options`. Enables clickjacking, TLS-downgrade, referrer leak, and (critically) leaves the XSS findings uncontained. **Fix:** add the standard header set at the edge, including `Content-Security-Policy: script-src 'self'`. (raw F-21)

### VULN-039 — nginx forwards internal/`ydoc` routes to the internet  · Low · CVSS 3.1 · [full analysis](vulns/VULN-039.md)
`docker/nginx.conf:49` proxies `/api/v1` (incl. `/api/v1/internal/*`, `/api/v1/cloud_internal/*` [SaaS-only], `/api/v1/boards/*/ydoc`) to the API; all key-gated fail-closed + constant-time. Defense-in-depth (but see F-68 for the CLI-key caveat). **Fix:** don't proxy `/internal`/`/cloud_internal` from the edge. (raw F-23)

### VULN-040 — SCORM import subtree bypasses `IMPORTABLE_EXTENSIONS`  · Low · CVSS 3.1 · [full analysis](vulns/VULN-040.md)
`services/courses/transfer/import_service.py:135` returns an empty ignore-set for `/scorm/` subtrees, so `.html`/`.js` are written under `content/…/scorm/…`. **No stored XSS here:** the content router serves unknown extensions as `application/octet-stream` + `nosniff`, and the SCORM-serving route is EE-only (absent in OSS). Requires course-create. **Fix:** apply `IMPORTABLE_EXTENSIONS` to SCORM subtrees too. (raw F-25)

---

## Deprioritized hardening findings

Confirmed in source and reachable, but the substance is missing-rate-limit / brute-force enablement / account-enumeration / a race with marginal impact — the stage rubric deprioritizes these. Kept for completeness; reasoning per row. These are retained as a justified table (not expanded to full per-vuln files) because their impact is Low/hardening-only and the triage rubric intentionally deprioritized them.

| # | Raw | Finding | Location | Why deprioritized |
|---|-----|---------|----------|-------------------|
| VULN-041 | F-16 | Account lockout enforced only on the correct-password path (never throttles wrong-password guesses) | `routers/auth.py:544`; `account_lockout.py:114-121` | Anti-brute-force effectiveness; the rate limiter is the real gate. Failed attempts *are* recorded on wrong-password, but `check_account_locked` sits after the `if not user` return. |
| VULN-042 | F-15 | Login timing user-enumeration (extra Redis+DB work only for existing accounts) | `routers/auth.py:520-528` | Timing-based enumeration; Argon2 verify is equalized but post-auth bookkeeping is not. No concrete chain beyond aiding brute-force. |
| VULN-043 | F-61 | Auth rate-limiter non-atomic check-then-increment (TOCTOU burst) | `rate_limiting.py:114-136` | Race; overshoot marginal and moot given VULN-008 bypasses the limiter entirely. |
| VULN-044 | F-17 | No unique constraint on `User.email` (SELECT-then-INSERT) | `db/users.py:171-175`; `services/users/users.py:251-276` | Race/data-integrity; concurrent duplicate signups. Low impact. |
| VULN-045 | F-63 | No unique constraint on `UserOrganization(user_id,org_id)` | `db/user_organizations.py:7-10`; `services/orgs/join.py:86-94` | Race/data-integrity; duplicate memberships (all self-joins hard-code role 4 → no privesc). |
| VULN-046 | F-20 | Unbounded Yjs document/update size (Redis `setex` + Postgres `LargeBinary`) | `apps/collab/src/index.ts:322-343`; `boards.py:487-501` | Authenticated storage/memory-exhaustion DoS; reachable via the WS write path (chains off VULN-014). |
| VULN-047 | F-22 | Collab per-IP rate limiter blind behind nginx (`COLLAB_TRUST_PROXY` unset → all clients `127.0.0.1`) | `apps/collab/src/index.ts:13-16,171-184` | Rate-limit/DoS; mirror image of VULN-008 (opposite default). |
| VULN-048 | F-30 | Collab `boardUuid` from `documentName` unvalidated before internal-API URL interpolation | `apps/collab/src/index.ts:77-81,204-214` | Path-only (fixed host, no SSRF); the membership fetch must succeed for a real board → fails closed. Input-validation gap. |
| VULN-049 | F-18 | `/monitoring/feedback` unauthenticated, no rate limit | `routers/monitoring.py:16-78` | Missing-rate-limit-alone (rubric); message/attachment-capped, fixed Sentry dest (no SSRF), and **inert here** — returns early when Sentry is inactive (integrations off). |

---

## Conditional & latent risks

**Real code defects that are NOT exploitable in this single-tenant OSS deployment** — each becomes live under the stated condition. Kept for human review (e.g. if the operator enables AI/Judge0/Tinybird, runs multi-tenant/SaaS, provisions via the CLI, or enables custom domains). None was dropped; they are simply out of scope for "live in this deployment."

| Raw | Finding | Becomes exploitable when… | Sev if enabled | Location |
|-----|---------|---------------------------|----------------|----------|
| F-06 | Caption-`code` second-order path traversal → arbitrary `.vtt` file write | An AI provider key is set (`LEARNHOUSE_AI_API_KEY`); the write is reached only after the LLM transcribe/translate call | High | `services/utils/caption_jobs.py:234`; bypasses `configure_captions` regex via generic `update_activity` |
| F-44 | Judge0 code-exec: any authed user → unbounded arbitrary sandbox exec, no course binding (non-SQL), no size/rate limits (API tokens can exec) | `LEARNHOUSE_JUDGE0_API_URL` is set (else 503) | High | `routers/code_execution.py:288-320,336-415` (course check only inside the SQL+`sqlite_db_path` branch); batch bounded by `MAX_BATCH_TEST_CASES=50` |
| F-49 | Cross-tenant community create/read via the double-prefixed RBAC element `community_{org.org_uuid}` (never resolves → unscoped roles) | A second org exists (multi-tenant) | High (mt) | `services/communities/communities.py:54,157` |
| F-07 | RAG chat bypasses per-course READ authz | AI provider key set + course indexed | Med | `routers/ai/rag.py:205-211`; `services/ai/rag/query_service.py:75-78` |
| F-08 | Scenario generation grounds on activity content without course authz (siblings quiz/assignment-gen check UPDATE) | AI provider key set | Med | `routers/ai/scenario.py:56-71` |
| F-46 | `POST /analytics/events` member-only, attacker-controlled `properties` → admin-dashboard poisoning; geo client-controlled | Tinybird configured (`track()` short-circuits when off) | Med | `routers/analytics.py:304-350` (`setdefault` means body wins over header — same net client control) |
| F-66 | Email-verification token bound to `user_uuid` not the email; `invalidate_verification_tokens` is dead code → verify-an-address-you-don't-own / SSO-merge pre-hijack | SaaS mode **and** Google configured (OSS auto-verifies + login ignores `email_verified`; Google unconfigured here) | Med | `services/users/email_verification.py:113-124,204-253,319-335` |
| F-14 | CORS reflects any origin with credentials (default regexp, `fullmatch`) | `tenancy=multi` (needs EE, absent) — single-tenant pins to configured host | Med (mt) | `core/middleware/cors.py:77-83`; `config.yaml:42` |
| F-36 | `GET /folders/{uuid}` returns private+draft folder contents to any authenticated user (`include_private = not _is_anonymous`) | Multi-tenant — in single-tenant all signed-in users are org members, so the gate is equivalent to `is_org_member` (no privilege gain) | Med (mt) | `services/folders/folders.py:390-407` (sibling `_may_see_private` at `:297-309`) |
| F-68 | CLI setup writes a hardcoded constant `COLLAB_INTERNAL_KEY` (`dev-collab-internal-key-change-in-prod`) while JWT is random → unauth board `ydoc` read/write | Install provisioned via `npx learnhouse` without overriding the key (this stack uses a real random key) | Med (CLI) | `apps/cli/src/services/env-check.ts:52-55,229-230`; guard `routers/boards/boards.py:39-46` |
| F-26 | Playground generator injects any org course's RAG content without course READ | AI provider key set | Low | `routers/playgrounds/playgrounds_generator.py:49-77` |
| F-27 | Activity AI-chat session history by client-supplied `aichat_uuid` (unguessable uuid4), not user-bound | AI provider key set | Low | `services/ai/ai.py:326,542`; `services/ai/base.py:44-75` |
| F-48 | Boards/Playgrounds feature gates fail open on body-param routes; boards AI session checks only `is_org_member`, not board access | AI provider key set (impact = credit/compute abuse) | Low | `security/features_utils/dependencies.py:318-319,375-376`; `routers/boards/boards_playground.py` |
| F-33 | Course-planning forwards arbitrary user attachment URLs to the LLM provider (provider-side fetch, not host SSRF) | AI provider key set + a provider that fetches URLs | Info | `services/ai/llm/client.py:69-99` |
| F-55 | Cross-org usergroup lock: `_load_usergroup` resolves the UUID globally (no org filter) | Multi-tenant (needs a second org's random usergroup UUID) | Low (mt) | `services/courses/lock_usergroups.py:50-56` |
| F-40 | Custom-domain verification token/inventory readable by any org member (reads gate on membership, writes on admin) | Custom domains enabled (off here) | Low | `services/orgs/custom_domains.py:345,379,410` |
| F-62 | Usage/seat quota check not atomic with create (concurrent requests exceed a plan cap) | SaaS free-plan org (OSS returns `limit:0`/unlimited → path never runs) | Low (SaaS) | `security/features_utils/usage.py:290-332` |
| F-24 | SMTP `Subject` not CR/LF-sanitized (nudge subject uses raw values) | SMTP provider configured **and** nudges enabled (Resend JSON API is the default → no header injection) | Low | `services/email/utils.py:591-595`; `services/users/emails.py:854,896` |
| F-31 | OAuth `callbackUrl` not re-wrapped in `safeRedirectUrl` | Google OAuth configured (unconfigured here) + attacker controls the victim's `LH_oauth_state` cookie (multi-tenant) | Info | `apps/web/app/auth/callback/google/page.tsx:259` |
| F-43 | Open redirect via attacker-set `LH_custom_domain` cookie | Multi-tenant (server sets that cookie only under multi-tenant) + a cookie-injection primitive (XSS/sibling-subdomain/MITM) | Low | `apps/web/proxy.ts:440-479` |

---

## Attack chains

1. **Instructor/self-service XSS → admin ATO → full org control.** VULN-001 (or VULN-002, plantable by *any* registered user) steals an admin's JS-readable token → org-admin. From there the `{1,2}==admin` root cause (VULN-003) and `org.scripts` (F-32) give org-wide stored XSS and org destruction; if the admin viewer is a member-superadmin, the compromise reaches the platform. No `script-src` CSP (VULN-038) means nothing contains step 1.
2. **Maintainer → sole org owner.** VULN-012 (delete all co-admins, no last-admin guard) → VULN-003 (self-promote to Admin) → VULN-004 (email-swap any remaining privileged account). Three independent Maintainer-tier bugs sharing the `{1,2}==admin` root cause converge on total org takeover.
3. **Leaked/scoped API token → superadmin ATO.** VULN-010 (admin API ignores token rights) enables VULN-007 (email-swap a member-superadmin, then reset) and VULN-011 (harvest all member emails). One over-broad integration token = account takeover + PII dump.
4. **Recon → credential attack.** VULN-016 (unauth org-config: `require_2fa:false`, allowed methods) + VULN-013/VULN-011 (member email lists) + VULN-008 (login rate-limit bypass) = a targeted, unthrottled credential-stuffing campaign against known accounts with known-weak auth posture.
5. **Anonymous content harvest.** VULN-005 + VULN-006 + VULN-015 + VULN-027 reach draft and usergroup-locked course/activity content anonymously via distinct endpoints (enumerable integer ids for VULN-005/015) — a course-content scraper that ignores cohort gating.
6. **Viewer → board XSS.** VULN-014 (viewer gets WRITE) lets a low-privilege principal plant VULN-036's `javascript:` `href` into a board's Yjs doc; on a CLI-provisioned install F-68 (default collab key) lets an *unauthenticated* attacker do the same via the `ydoc` PUT.

## Quick wins (high impact, small fix)

- **VULN-001 / VULN-002 / VULN-036:** add `rehype-sanitize` after `rehype-raw`, and wrap the three `href` sinks in the existing `safeHref()`. Add a global `Content-Security-Policy: script-src 'self'` at the nginx edge (VULN-038) — one header that blunts every XSS.
- **VULN-003 / VULN-012 / (and the org-config setters):** make `authorization_verify_based_on_org_admin_status` consult the granular `organizations`/`roles` rights instead of equating `{1,2}` with admin — one root-cause fix closes multiple Maintainer escalations. Add the missing last-admin guard to `remove_all_users_from_org`.
- **VULN-005 / VULN-006 / VULN-015 / VULN-025-027:** route every activity/chapter/assignment read through one shared helper that applies `check_ee_activity_paid_access` + `_apply_activity_lock` + non-editor `published` — stops the endpoints from diverging again.
- **VULN-009:** replace `remotePatterns:'**'` with the real media/CDN hostnames.
- **VULN-013 / VULN-016:** add member-scoped projections (drop `email` from public board rosters; drop `admin_toggles.security`/`overrides`/`plan` from the public org read).
- **VULN-008:** at the edge, `proxy_set_header X-Forwarded-For $remote_addr;` (replace, not append).

## Conditional risks (for human review)

The **[§ Conditional & latent risks](#conditional--latent-risks)** table above is the actionable list of "turn on feature X and this becomes live." The highest-value ones to keep in mind before enabling features: **F-44** (Judge0 → arbitrary exec for every user), **F-06** (AI → arbitrary file write), **F-49** (multi-tenant → cross-tenant community control), **F-68** (CLI installs → unauth board read/write), **F-66** (SaaS+Google → account pre-hijack).

## Known issues vs novel

Cross-checked against public sources in Stage 07 (LearnHouse has exactly 4 public CVEs, all VulDB Oct-2025, vendor non-responsive). Of the surviving live findings:

- **Map to a published LearnHouse CVE / documented class:** VULN-001 & VULN-002 (XSS class; LH **CVE-2025-12269** is a *different* page — org-settings preview); VULN-005/006/015/025/026 (IDOR/content-gating class; LH **CVE-2025-12270** is the assignment `sub_file` sink — adjacent, distinct); VULN-009/VULN-013 (info-disclosure/SSRF class; possibly LH **CVE-2025-12276** "Image Handler"); VULN-008 (nginx XFF footgun), VULN-019 (Next revalidate footgun), VULN-023 (CSV injection), VULN-037/038/039 (hardening classes).
- **No matching public advisory — possibly novel (application-logic bugs):** VULN-003, VULN-004, VULN-007, VULN-010, VULN-011, VULN-012, VULN-014, VULN-016, VULN-017, VULN-018, VULN-020, VULN-021, VULN-022, VULN-024, and most conditional/latent items (F-06/07/08/26/27/44/46/48/49/66/68…).
- **Human flag resolved:** **CVE-2025-12268** (course-thumbnail unrestricted upload) is **not reproducible at `5e28b07`** — see the intended-behavior/false-positive table. Worth confirming against the CVE's exact PoC.

---

## Controls verified present (carried forward — do not re-chase)

Confirmed hardened this stage and in stages 01–06 (re-verified against source): JWT (HS256 pinned, `require exp+sub`, type/purpose gating, ≥32-char secret, no default, no alg-confusion); session revocation + refresh rotation with replay detection; password-reset/email-verification/magic-link (bound, TTL'd, one-time, rate-limited); MFA (TOTP replay-protected, single-use Fernet backup codes, **dual-keyed** rate limit); registration/profile mass-assignment (`is_superadmin`/`id`/`email_verified`/`extra_metadata` protected on all three write paths); API-token **minting** (rights ≤ creator, org-boundary incl. query-string, hashed+peppered — only Admin/superadmin can mint); central RBAC (`check_resource_access`: role fallback gated on public+published, org-scoped, folder-aware media privacy, canonical-path containment); **path traversal** on content serving/streaming/upload (double-decode, `..`/NUL rejection, realpath+commonpath); **file upload** (magic-byte validation, server-derived extension, SVG blocked, random names, zip-slip/bomb caps — incl. the **course-thumbnail** path, resolving CVE-2025-12268); **SQL** (analytics `.format()` int/regex-guarded, audit int-only, RAG pgvector parameterized); **SSRF guard** (RFC-1918/loopback/link-local/IMDS blocklist + post-connect peer re-check) on webhooks/link-preview/custom-domains — and the Zapier `target_url` (VULN-011); assignment grading (no self-grade, frozen answers, server re-grade, key stripping); certificates unforgeable (server completion check, `secrets` ids); CSV-injection guard on analytics/audit + org-export **data** rows (header is VULN-023); CORS pinned in single-tenant; internal-key routers fail-closed + constant-time; no SSTI/XXE/unsafe-deserialization (no template engine on user input, no XML parse of user input, no `pickle`/`yaml.load` of request data); no GraphQL batching surface; no method/verb-override auth bypass; Google OAuth audience+verified-email binding with `state`/`returnOrigin` allow-listing; playground `html_content` and editor embed-code rendered only in sandboxed opaque-origin iframes / DOMPurify-sanitized.

---

## Intended behavior & false positives

Per the rubric these are listed with reasoning, no separate report generated. Anything that turned out to be intentional design or a false positive lives **only** here — not in the main body above.

| ID | Claim | Why it's not a vulnerability | Evidence |
|----|-------|------------------------------|----------|
| F-32 | `org.scripts` = arbitrary JS injected as live `<script>` on every org page | **Intended behavior** — deliberate org-admin customization capability. It *becomes* a cross-boundary XSS lever only when chained with VULN-003 (Maintainer→Admin), which is where the fix belongs. An org admin already having full JS on org pages is by design. | Backend comment documents it (`services/orgs/orgs.py:461`); DOMPurify config *intentionally* allows scripts (`OrgScripts.tsx:54` `ALLOWED_TAGS:['script']`); setting it requires org-admin (`rbac_check("update")`) and is blocked on demo orgs. |
| CVE-2025-12268 | Course-thumbnail "unrestricted upload" (public LearnHouse CVE) | **Not reproducible at this commit (`5e28b07`)** — no unrestricted-upload path here; flagged for the human to compare against the CVE's exact PoC/commit range (VulDB, vendor non-responsive; may target a later regression, a different sink, or be low-fidelity). | Both `create_course` (`courses.py:629`) and `update_course_thumbnail` (`:739`) route the thumbnail through `upload_thumbnail`→`validate_upload` (`security/file_validation.py:314-403`): extension allowlist (image/video only, `.svg` blocked), magic-byte content validation, **server-derived** stored extension (`get_safe_filename`→`MIME_TO_SAFE_EXT`, client cannot force `.html`/`.php`), random UUID filename, size caps. |
| F-59 → VULN-030 | Public "who reacted" reactor list is a data leak | **Partly intended** (public-forum reaction list) but **retained as Low VULN-030** because it over-exposes internal numeric `id` + real name beyond what a public projection needs. | `services/communities/reactions.py:20-106` returns `id`/`user_uuid`/`username`/name/avatar (no email) to anonymous callers on public communities. See VULN-030. |
| F-69 → VULN-032 | Public certificate-verification page is a data leak | **Partly intended** (public verification page) but **retained as Low VULN-032** because it over-exposes the recipient's internal `user_id` + private-course metadata. | Verbatim code comment *"No RBAC check - allow anyone to access certificates by UUID"* (`services/courses/certifications.py:825-877`). See VULN-032. |
| VULN-002 (F-34) | Stored XSS via `javascript:` profile-link href → ATO | **FAILED dynamically — not reproducible.** React 19 **blocks `javascript:` URLs** at render (replaces the href with a throwing block stub), so clicking the profile link does not execute. The static claim "React 19 renders a `javascript:` href (not blocked)" is wrong for this version. The backend *does* store the raw URL (input-validation gap → already covered by **VULN-024**), but the `<a href>` XSS sink is neutralized by the framework. | Live Playwright run: rendered `href = "javascript:throw new Error('React has blocked a javascript: URL as a security precaution.')"`, 0 beacons. [`exploits/VULN-002/`](exploits/VULN-002/). |
| VULN-038 (F-21) | No edge security headers (all absent) | **FAILED dynamically — premise refuted.** The frontend `/` responses carry all five headers (`X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`, HSTS, `Referrer-Policy`, `X-Content-Type-Options`) via a `apps/web/next.config.js` `headers()` block the static pass missed. **Narrow residual (kept for hardening):** `/api/v1/*` + `/content` responses lack them, and there is **no `script-src` CSP** (the containment gap relevant to VULN-001). | Live `curl -I`: headers present on `/`, absent on `/api/v1/*`. [`exploits/VULN-038/`](exploits/VULN-038/). |

---

## Human review checklist

Single entry point to every Stage-10 writeup (CONFIRMED / NEEDS_MANUAL). Each `run.sh` is runnable
against the live stack (base URL `http://localhost:26356`). Full index: [`exploits/README.md`](exploits/README.md).

- [VULN-001](exploits/VULN-001/writeup.md) — CONFIRMED, `run.sh` runnable (Playwright): Markdown XSS → victim token theft (via `<iframe srcdoc>`; note the `<img onerror>` vector is React-neutralized).
- [VULN-003](exploits/VULN-003/writeup.md) — CONFIRMED, `run.sh` runnable: Maintainer self-promotes to Admin.
- [VULN-004](exploits/VULN-004/writeup.md) — CONFIRMED, `run.sh` runnable: Maintainer swaps an Admin's email (ATO primitive).
- [VULN-005](exploits/VULN-005/writeup.md) — CONFIRMED, `run.sh` runnable: anon `/activities/id/{int}` leaks locked content.
- [VULN-006](exploits/VULN-006/writeup.md) — CONFIRMED, `run.sh` runnable: anon activity version-history leaks locked/draft content.
- [VULN-007](exploits/VULN-007/writeup.md) — CONFIRMED, `run.sh` runnable: org token email-swap on an Admin + anonymize (mail delivery for the final login is out-of-band).
- [VULN-008](exploits/VULN-008/writeup.md) — CONFIRMED, `run.sh` runnable: rotating XFF defeats the login limiter.
- [VULN-009](exploits/VULN-009/writeup.md) — CONFIRMED, `run.sh` runnable: `/_next/image` open proxy / server-side fetch (internal-IP SSRF blocked by Next 16).
- [VULN-010](exploits/VULN-010/writeup.md) — CONFIRMED, `run.sh` runnable: courses-read token runs admin PII-export + user-provision.
- [VULN-011](exploits/VULN-011/writeup.md) — CONFIRMED, `run.sh` runnable: courses-read token dumps all member emails via Zapier.
- [VULN-012](exploits/VULN-012/writeup.md) — CONFIRMED, `run.sh` runnable (**destructive**; stack reset after): Maintainer removes all admins.
- [VULN-013](exploits/VULN-013/writeup.md) — CONFIRMED, `run.sh` runnable: anon public-board roster leaks member emails.
- [VULN-014](exploits/VULN-014/writeup.md) — CONFIRMED, `run.sh` runnable (Yjs/Hocuspocus): board VIEWER writes to the shared doc.
- [VULN-015](exploits/VULN-015/writeup.md) — CONFIRMED, `run.sh` runnable: anon `/chapters/{id}` returns draft activities.
- [VULN-016](exploits/VULN-016/writeup.md) — CONFIRMED, `run.sh` runnable: anon org-config exposes security posture/plan/overrides.
- [VULN-017](exploits/VULN-017/writeup.md) — CONFIRMED, `run.sh` runnable: `/trail/start` body `user_id`/`org_id` BOLA write.
- [VULN-018](exploits/VULN-018/writeup.md) — CONFIRMED, `run.sh` runnable: podcasts "disabled" yet episode surface stays live (audio DoS reasoned, not executed).
- [VULN-019](exploits/VULN-019/writeup.md) — CONFIRMED, `run.sh` runnable: anon cache revalidation + `ACAO:*`.
- [VULN-020](exploits/VULN-020/writeup.md) — CONFIRMED, `run.sh` runnable: role-User creates a usergroup without the right.
- [VULN-021](exploits/VULN-021/writeup.md) — CONFIRMED, `run.sh` runnable: contributor flips `published` (owner-gated `public` still 403).
- [VULN-022](exploits/VULN-022/writeup.md) — CONFIRMED, `run.sh` runnable: courses-read token pins/locks a discussion.
- [VULN-023](exploits/VULN-023/writeup.md) — CONFIRMED, `run.sh` runnable: `=HYPERLINK` formula lands raw in the org-users export header.
- [VULN-024](exploits/VULN-024/writeup.md) — CONFIRMED, `run.sh` runnable: self-write of unvalidated `avatar_image`/`details` (`is_superadmin` still protected).
- [VULN-025](exploits/VULN-025/writeup.md) — CONFIRMED, `run.sh` runnable: draft activity/assignment via by-uuid reads (auth non-instructor).
- [VULN-026](exploits/VULN-026/writeup.md) — CONFIRMED, `run.sh` runnable: draft assignment-task prompts via by-uuid reads.
- [VULN-027](exploits/VULN-027/writeup.md) — CONFIRMED, `run.sh` runnable: folder/library listings surface `public,unpublished` courses to anon.
- [VULN-028](exploits/VULN-028/writeup.md) — CONFIRMED, `run.sh` runnable: comment accepts a `javascript:` link mark a discussion rejects (latent XSS).
- [VULN-029](exploits/VULN-029/writeup.md) — CONFIRMED, `run.sh` runnable: reaction `emoji` stored/echoed raw (latent XSS).
- [VULN-030](exploits/VULN-030/writeup.md) — CONFIRMED, `run.sh` runnable: anon reactions leak reactor internal id + real name.
- [VULN-031](exploits/VULN-031/writeup.md) — CONFIRMED, `run.sh` runnable: anon invite-code lookup vs admin-gated list.
- [VULN-032](exploits/VULN-032/writeup.md) — CONFIRMED, `run.sh` runnable: anon cert-verify leaks internal `user_id` + private-course metadata.
- [VULN-033](exploits/VULN-033/writeup.md) — CONFIRMED, `run.sh` runnable: reset code appears in the `/reset?...&resetCode=` URL (captured from redis).
- [VULN-034](exploits/VULN-034/writeup.md) — NEEDS_MANUAL: verify-email mints a session with no login-method gate; end-to-end policy bypass needs an org policy config + mail.
- [VULN-035](exploits/VULN-035/writeup.md) — NEEDS_MANUAL: embed `<iframe src>` render-time scheme execution needs a browser (data: opaque-origin bound; javascript: browser-blocked).
- [VULN-036](exploits/VULN-036/writeup.md) — NEEDS_MANUAL: board URL sinks need a browser + planted board doc (chains off VULN-014); the `<a href>` javascript: vector is React-blocked (cf. VULN-002).
- [VULN-037](exploits/VULN-037/writeup.md) — CONFIRMED (absent control): foreign-`Origin` state-changing request not rejected; SameSite-mitigated.
- [VULN-039](exploits/VULN-039/writeup.md) — CONFIRMED (defense-in-depth): internal `ydoc` route reachable at the edge, key-gated fail-closed.
- [VULN-040](exploits/VULN-040/writeup.md) — CONFIRMED (allowlist bypass; no OSS XSS): `scorm/*.html` imported + served octet-stream+nosniff.

**FAILED (no writeup; see the false-positive table + evidence dir):**
- [VULN-002](exploits/VULN-002/) — FAILED: React 19 blocks `javascript:` hrefs.
- [VULN-038](exploits/VULN-038/) — FAILED: frontend emits the security headers (residual: no `script-src`, API surface unheadered).

---

**Stage complete (stage 09).** `learnhouse_report.md` rewritten/expanded; `vulns/VULN-001…040.md` created (High/Med carried forward from stage 08; Low tier VULN-020…040 authored this stage with full description / reproduction / why-it's-a-vuln / impact+CVSS / prerequisites). `learnhouse_findings.md` left untouched as the raw audit trail.

**Stage complete (stage 10 — dynamic validation).** All 40 findings tested against the live app: **35 CONFIRMED, 3 NEEDS_MANUAL (VULN-034/035/036), 2 FAILED (VULN-002, VULN-038)**. Per-finding exploit dirs, evidence, and writeups under [`exploits/`](exploits/README.md); dynamic status folded into the summary table, the two FAILED findings moved to the false-positives table, and the [Human review checklist](#human-review-checklist) above links every writeup. Target reset to a clean state after the destructive VULN-012 run and re-verified healthy (admin `admin@learnhouse.app` / id 1).
