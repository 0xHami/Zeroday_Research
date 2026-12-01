# LearnHouse — Audit Manifest (Stage 00)

## Runtime

### Target identity
- **Name:** LearnHouse
- **Repository:** https://github.com/learnhouse/learnhouse
- **Version:** `1.3.6` — declared in source (`apps/api/pyproject.toml:4`, `apps/web/package.json:3`, `apps/collab/package.json:3`, all agree). The checkout sits on the **untagged `dev` branch** (`git describe --tags` yields only the short commit; no release tag), so this is **commit-pinned: no tagged release** — treat the commit below as ground truth. (Note: `apps/cli/package.json` is `1.5.1`; the CLI is versioned independently and is **not** the audited product's version.)
- **Commit:** `5e28b0723176b34ba8777b9980db352268aa8234`

### Product & type
**LearnHouse** — an open-source Learning Management System / e‑learning platform (courses, editor, assignments, discussions, boards, playgrounds, certificates, analytics). **Standalone web app**, structured as a bun monorepo with four apps: **web** (Next.js frontend), **api** (FastAPI backend), **collab** (Hocuspocus/Yjs realtime server), **cli** (self-host tooling, not run here). Audited surface = the whole running app.

### Host platform
**None** (standalone app). Runs on its own server + DB; no WordPress/Drupal/etc. host.

### Install source
Repo ships its own multi-stage **`Dockerfile`** (builds an all‑in‑one image: nginx `:80` fronting Next.js web `:8000`, FastAPI api `:9000`, collab `:4000`) plus `docker/nginx.conf` and `docker/start.sh`. No external install docs were needed. The vendor README suggests `npx learnhouse dev`; we instead build the shipped production Dockerfile directly inside Docker. Only two files were **added** for the isolated audit (both under `targets/learnhouse/`):
- `docker-compose.cvehunt.yml` — orchestrates app + pgvector Postgres + Redis + an SSR port-forward, with resource limits and the assigned host port.
- `.env.cvehunt` — runtime env (DB/redis URLs, secrets, initial admin/org bootstrap).

The vendor `Dockerfile`, `docker/`, and app sources were **not modified**.

### Stack
- **Frontend:** Next.js **16.3.2** (React/TypeScript, TailwindCSS, Tiptap, Radix), built with **bun 1.4.2**, standalone output, runtime env injected by `apps/web/server-wrapper.js`.
- **Backend:** **FastAPI** on **Python 3.14** (SQLModel + SQLAlchemy async/asyncpg, Alembic present but boot uses `SQLModel.metadata.create_all`), served by uvicorn.
- **Realtime:** **Hocuspocus/Yjs** (Node) — live collab for editor & boards.
- **Database:** **PostgreSQL 16** with the **pgvector** extension (image `pgvector/pgvector:pg16`).
- **Cache / rate-limit:** **Redis 7.2.3**.
- **Reverse proxy:** nginx `:80` (single ingress). **Process manager:** pm2 (runs web/api/collab in one container).

### Compose project name
`cvehunt_learnhouse` (passed as `-p cvehunt_learnhouse` to every compose command).

### How to start
```bash
cd targets/learnhouse
docker compose -p cvehunt_learnhouse -f docker-compose.cvehunt.yml up -d --build
# app image is prebuilt as cvehunt_learnhouse_app:1.3.6; --build is a no-op once cached
```
Readiness (app boots web+api+collab via pm2, then auto-installs org+admin):
```bash
for i in $(seq 1 75); do
  curl -fsS -o /dev/null -w '%{http_code}' http://localhost:29562/api/v1/health | grep -qE '^(2|3)' && { echo ready; break; }
  sleep 2
done
```

### How to stop
```bash
docker compose -p cvehunt_learnhouse -f docker-compose.cvehunt.yml down
# add -v to also delete volumes (lh_db_data, lh_redis_data, lh_content) and force a fresh auto-install:
docker compose -p cvehunt_learnhouse -f docker-compose.cvehunt.yml down -v
```

### Base URL
**http://localhost:29562**  (single ingress; API under `/api/v1`, frontend at `/`, collab WS at `/collab`.)

### Exposed ports & resource split
Only the app's nginx `:80` is published; DB and Redis stay internal to the `lhnet` compose network.

| Service | Container | Internal port(s) | Host port | mem_limit | cpus |
|---|---|---|---|---|---|
| app (nginx+web+api+collab) | `cvehunt_learnhouse_app` | 80, 8000, 9000, 4000 | **29562 → 80** | **4096m** | **2.5** |
| ssr-fwd (socat) | `cvehunt_learnhouse_ssrfwd` | shares app netns | — | **64m** | **0.25** |
| db (postgres+pgvector) | `cvehunt_learnhouse_db` | 5432 | (internal only) | **1536m** | **1.0** |
| redis | `cvehunt_learnhouse_redis` | 6379 | (internal only) | **384m** | **0.25** |

- **Port base:** `CVEHUNT_PORT_BASE=29562` (block 29562–29571, count 10). Only the base port is bound.
- **Per-target budget:** `6144m` / `4.0 CPU` / `15g`. **Split:** RAM sum = 4096+64+1536+384 = **6080m ≤ 6144m**; CPU sum = 2.5+0.25+1.0+0.25 = **4.0 ≤ 4.0**. No escape-hatch exception needed.
- **Disk:** per-container `storage_opt` is **not enforced on this host** (overlay2 on ext4 lacks pquota); sizes kept modest instead — images ≈ app 986 MB + pgvector 621 MB + redis-alpine ~40 MB, volumes < 1 GB, all well within 15g.

### Credentials
- **Admin (superadmin):** `admin@learnhouse.app` / `Adm1n-SpI35tMKdRsx` — username `admin`, user id `1`, org slug `default`. Created by first-boot auto_install from the `LEARNHOUSE_INITIAL_ADMIN_*` vars in `.env.cvehunt`. **Login confirmed** (see smoke test).
- **DB:** user `learnhouse` / pass `learnhouse` / db `learnhouse` (host `db`, internal only).
- **Secrets (in `.env.cvehunt`):** `LEARNHOUSE_AUTH_JWT_SECRET_KEY` (backend JWT), `NEXTAUTH_SECRET`, `COLLAB_INTERNAL_KEY`.
- **Deployment flags:** single-tenant, OSS mode, `LEARNHOUSE_DEVELOPMENT_MODE=False`, `LEARNHOUSE_IS_AI_ENABLED=False`.

### Target's own surface
Standalone app → the whole application is in scope. Single ingress on `:29562`; nginx routes (`docker/nginx.conf`): `/api/v1` → FastAPI, `/api/auth` + `/api/revalidate` → Next.js, `/collab` → Hocuspocus WS, `/content` → backend static, `/` → Next.js frontend.

**FastAPI routers under `/api/v1/`** (`apps/api/src/router.py`): `auth` (+ `mfa`), `users`, `usergroups`, `orgs` (+ `config`, `custom_domains`, `packs`, `ai_credits`, `org_plan`), `roles`, `courses`, `chapters`, `assignments`, `certifications`, `activities`, `blocks`, `courses/migration`, `folders`, `media`, `communities`, `discussions`, `podcasts`, `episodes`, `boards` (+ `boards_playground`), `playgrounds` (+ `playgrounds_generator`), `analytics`, `audit`, `code_execution`, `code_submissions`, `search`, `trail`, `instance`, `plans`, `monitoring`, `nudges`, `stream`, `api_tokens`, `webhooks`, `demo`, `dev`, `health`, `ai` (`ai`/`magicblocks`/`courseplanning`/`rag`/`images`/`quiz`/`assignment_gen`/`scenario`/`audio`), `integrations/zapier`, `utils`. Content delivery routers (`content_files`, `local_content`) are mounted at the app root.

Auth model: email+password → JWT (`POST /api/v1/auth/login`, form fields `username`,`password`,`org_slug`); on success sets two httpOnly cookies — `LH_access` (`Max-Age=28800`, 8h) and `LH_refresh` (`Max-Age=2592000`, 30d), both `SameSite=lax; Path=/` — and also returns the tokens in the JSON body; a bad password returns **401**. IP rate-limiting + account lockout; bearer/API-token auth also supported. Superadmin/role/plan gates via `get_current_user`, `require_plan*`.

### Key endpoints found during smoke test
| Method | Path | Status | Notes |
|---|---|---|---|
| GET | `/` | **200** | Next.js frontend, `<title>Home — LearnHouse</title>` (SSR OK) |
| GET | `/api/v1/health` | **200** | body `true` (DB connectivity check) |
| GET | `/api/v1/instance/info` | **200** | `{"tenancy":"single","default_org_slug":"default","mode":"oss","multi_org_enabled":false,...}` |
| POST | `/api/v1/auth/login` | **200** | admin login → returns user (`id:1`, `is_superadmin:true`) + JWT; sets cookies |
| GET | `/api/v1/users/profile` | **200** | authenticated via login cookie |
| GET | `/api/v1/orgs/slug/default` | **200** | org JSON for the default org |
| GET | `/collab` | **200** | Hocuspocus realtime server reachable through nginx |
| GET | `/api/v1/docs` | **404** | FastAPI docs disabled (prod mode) |

### Container names
- `cvehunt_learnhouse_app` — all-in-one (nginx + Next.js web + FastAPI api + collab, pm2-managed). `docker compose -p cvehunt_learnhouse -f docker-compose.cvehunt.yml exec app sh`
- `cvehunt_learnhouse_db` — PostgreSQL 16 + pgvector. `... exec db psql -U learnhouse`
- `cvehunt_learnhouse_redis` — Redis 7.2.3. `... exec redis redis-cli`
- `cvehunt_learnhouse_ssrfwd` — socat; shares the app's network namespace, forwards `:29562 → :80` so Next.js SSR can fetch the public base URL from inside the container.

### Known issues / workarounds
1. **Initial-admin email fix (environment, applied this stage).** The prior `.env.cvehunt` set `LEARNHOUSE_INITIAL_ADMIN_EMAIL=admin@learnhouse.local`. Pydantic `EmailStr` (email-validator) rejects `.local` as a reserved special-use TLD (`apps/api/src/db/users.py:61`), which raised a `ValidationError` in `_install_async` (`apps/api/cli.py:120`) **after** the org row was already committed. Because `auto_install()` (`apps/api/src/core/events/autoinstall.py:34`) only bootstraps when *no org exists*, every subsequent boot saw the org and skipped install — so **no admin user was ever created** and the app crash-looped on startup. Fixed by changing the email to `admin@learnhouse.app` (a real gTLD; `EmailStr` runs with `check_deliverability=False`, so no DNS lookup) and recreating the stack with fresh volumes (`down -v` → `up`). Install then completed: 4 roles + org `default` + superadmin. *This crash-then-skip fragility is an app-behavior observation, not itself scored as a finding here — later stages may evaluate it.*
2. **Redis DB path.** Connection string is `redis://redis:6379/learnhouse` (vendor's own convention — also in `apps/api/config/config.yaml:63`). The non-integer db path is tolerated by redis-py (falls back to db 0); Redis is **fully functional** — verified live keys `org_cache:slug:default`, `org_cache:config:1`, `org_cache:instance_info:v2`, and `rate_limit:login:<ip>` (so org caching **and** login rate-limiting are active). No redis errors in logs.
3. **Cosmetic:** `instance/info` reports `frontend_domain: localhost:3000` (a config default); does not affect access via `:29562`.
4. **Enterprise Edition (`ee/`) tree is absent** from this checkout, so the build is clean OSS (`mode:"oss"` confirmed). Bugs are to be reported only against `targets/learnhouse/` code that is present.
5. **AI features disabled** (`LEARNHOUSE_IS_AI_ENABLED=False`); AI/RAG endpoints exist but won't reach external providers. Some AI/email/password-reset paths call `redis.from_url(...)` directly (not the guarded singleton) and would raise on the `/learnhouse` db path if exercised — noted for later dynamic testing.
6. FastAPI `/api/v1/docs` and `/api/v1/redoc` are disabled in prod mode (`LEARNHOUSE_DEVELOPMENT_MODE=False`); flip to `True` and restart if interactive schema exploration is wanted during later stages.

**Status:** stack is UP and healthy; all four services confirmed working; admin login confirmed. Ready for later audit stages.

**Independently re-verified 2026-09-27 (this Stage-00 session; consolidates three prior redundant re-check notes into one).** All 4 containers `up`/`healthy`, no rebuild or restart. Confirmed live against reality:
- **Git / version:** `git rev-parse HEAD` = `5e28b0723176b34ba8777b9980db352268aa8234`, branch `dev`, `git describe --tags --always` = `5e28b07` (short commit → no release tag), remote `https://github.com/learnhouse/learnhouse`. Version pins re-read: `apps/api/pyproject.toml:4`, `apps/web/package.json:3`, `apps/collab/package.json:3` all `1.3.6`; `apps/cli/package.json:3` = `1.5.1` (independent CLI, not the product version).
- **Resource limits & isolation** (`docker inspect`): app `4294967296B` (4096m) / `2.5` cpu, db `1610612736B` (1536m) / `1.0`, redis `402653184B` (384m) / `0.25`, ssr-fwd `67108864B` (64m) / `0.25` — RAM sum **6080m ≤ 6144m**, CPU sum **4.0 ≤ 4.0**. Compose project label `cvehunt_learnhouse` on all four. Only `0.0.0.0:29562->80` (and `[::]:29562`) published; app `:4000`/`:9000`, db `:5432`, redis `:6379`, and ssr-fwd are all unpublished (host-isolated). Disk modest: app image 986 MB + shared base images (pgvector, redis-alpine); volumes a few MB — well within 15g.
- **Smoke test** (all reproduced): `/`→200, `/api/v1/health`→200 (`true`), `/api/v1/instance/info`→200 (`mode:"oss"`, `tenancy:"single"`, `multi_org_enabled:false`), `POST /api/v1/auth/login` (admin `admin@learnhouse.app`)→200 (`username:admin`, `id:1`, `is_superadmin:true`; `LH_access`+`LH_refresh` cookies set), wrong password→**401**, `/api/v1/users/profile` (cookie-authed)→200 (superadmin), `/api/v1/orgs/slug/default`→200, `/collab`→200, `/api/v1/docs`→404.

Manifest verified accurate as written — no substantive changes required. Ready for later audit stages.
