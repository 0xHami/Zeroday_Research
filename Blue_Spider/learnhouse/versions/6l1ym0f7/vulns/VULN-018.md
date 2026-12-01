# VULN-018 — Podcasts: feature toggle enforced on only ~4/17 endpoints + 1 GB in-RAM audio-upload DoS

- **Severity:** Low–Medium
- **CVSS 3.1:** 5.0 — `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L` (toggle-bypass disclosure + authenticated memory-exhaustion DoS)
- **Confidence:** 8/10
- **Raw finding:** F-47
- **Category:** Incomplete access control / uncontrolled resource consumption (CWE-284, CWE-770)
- **Location:** `apps/api/src/services/podcasts/podcasts.py:44-55` (`_is_podcasts_feature_enabled`), `episodes.py:198` (wrong gate); `apps/api/src/security/file_validation.py:212,399`
- **Status:** CONFIRMED, **reachable** in this deployment (podcasts default-on for a v2 org in OSS; no AI/Tinybird/Judge0 needed).

## Description

**Toggle gap:** the podcasts "enabled" gate (`_is_podcasts_feature_enabled`) is applied on only ~4 of 17 endpoints (`get_podcast`, `get_podcast_meta`, `get_podcasts_orgslug`, and `create_podcast` via limit check). The **entire episode surface** (list, `create_episode`, `reorder_episodes`, `get_episode`, `update_episode`, `delete_episode`, `upload_episode_audio_file`, `upload_episode_thumbnail_file`) plus `update_podcast`/`delete_podcast`/`update_podcast_thumbnail`/`get_podcast_user_rights` carry **no** enabled-gate — the episodes router is `APIRouter()` with no feature dependency (`routers/podcasts/episodes.py`), mounted plain in `router.py`. `create_episode` uses the **wrong** gate — `check_feature_access("podcasts")` (`episodes.py:198`) is a plan-tier check that is a no-op in OSS (`usage.py:480-481`) and never consults the admin enabled-toggle. So an org that "disables" podcasts still serves and mutates episode data.

**1 GB in-RAM audio DoS:** episode audio upload (`upload_episode_audio_file` → `upload_episode_audio` → `upload_file(allowed_types=["audio"])`) validates via `file_validation.py`, where `audio.max_size = 1 * _GB` (`:212`) and `validate_upload` returns the **whole file as one `bytes`** (`:399`, held through `upload_content`). nginx permits 6 GB bodies. A CONTRIBUTOR-level author can push ~1 GB per request into shared-worker RAM; a few concurrent uploads OOM the worker (bounded by the API container `mem_limit`). The file-validation comment (`:178-183`) explicitly acknowledges this RAM ceiling.

## Root cause

The podcasts feature toggle is enforced service-side on a minority of endpoints (no router-level `require_podcasts_feature` like boards/playgrounds), and `create_episode` uses the plan-tier `check_feature_access` instead of the enabled-flag check. Separately, audio validation buffers the entire ≤1 GB upload into memory rather than streaming with a hard cap.

## Reproduce steps

```bash
# Toggle-bypass disclosure (podcasts "disabled"):
curl -s "https://TARGET/api/v1/podcasts/{uuid}/episodes"          # enumerate episode_uuids
curl -s "https://TARGET/api/v1/podcasts/episodes/{episode_uuid}"  # full episode content, no feature gate
# Memory DoS (contributor-level author), repeated concurrently:
curl -X PUT "https://TARGET/api/v1/podcasts/episodes/{uuid}/audio" -F "audio_file=@1gb_polyglot.mp3"
```

## Exploitation scenario

- **Access needed:** for the DoS, any user with episode create/update rights (a CONTRIBUTOR author, non-admin); for the toggle-gap disclosure, any podcast reader (incl. anonymous on a public+published podcast).
- **Gain:** a nominally-disabled feature's data stays exposed and mutable; a contributor can OOM the API worker with concurrent ~1 GB uploads.

## Impact assessment

The "off switch" for podcasts does not actually remove the attack surface, and the upload path is an authenticated memory-exhaustion DoS. Reachable in this deployment (podcasts resolve enabled for a v2 org in OSS). Latent note: `PodcastUpdate.seo` is an unvalidated arbitrary dict stored/returned raw — a latent injection sink, safe with today's renderers (JSON-LD `\u00xx`-escaped).

## Suggested fix

Add a router-level `require_podcasts_feature` (mirroring boards/playgrounds) to **all** podcast/episode routes; replace `create_episode`'s `check_feature_access` with the enabled-flag check; stream-validate audio with a hard byte cap instead of buffering 1 GB into one `bytes`; enforce the `PodcastSEO` schema instead of an arbitrary dict.
