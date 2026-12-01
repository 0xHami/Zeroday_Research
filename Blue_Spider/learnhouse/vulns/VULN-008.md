# VULN-008 — X-Forwarded-For spoofing → login rate-limit bypass + audit-log poisoning (documented opt-out is non-functional)

- **Severity:** Medium
- **CVSS 3.1:** 5.8 — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` (integrity of the rate-limit control + audit attribution)
- **Confidence:** 9/10
- **Raw finding:** F-05 (real-IP-behind-proxy family with VULN-042/F-22, opposite default)
- **Category:** Trust-boundary / IP-spoofing (CWE-348, CWE-290)
- **Location:** `docker/nginx.conf:53`; `apps/api/src/services/security/rate_limiting.py:34-40,55-56,60-65,147`
- **Status:** CONFIRMED, reachable out-of-the-box.

## Description

The shipped edge appends the client-supplied `X-Forwarded-For` instead of replacing it, and the app trusts the leftmost element from a loopback/private peer — which nginx→API always is.

```nginx
# docker/nginx.conf:53 (every location block)
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;   # = "<client-XFF>, <remote_addr>"
```
```python
# apps/api/src/services/security/rate_limiting.py
:34-40  def _is_trusted_proxy(addr): return addr.is_loopback or addr.is_private
:60     if direct_ip and _is_trusted_proxy(direct_ip):
:65         client_ip = forwarded.split(",")[0].strip()          # attacker-controlled leftmost
:147    rate_limit_key = f"login:{ip}"                           # keyed ONLY on the spoofable IP
```
Because the FastAPI peer is `127.0.0.1`, the trust gate always passes and the attacker fully controls the rate-limit key. `check_login_rate_limit` (30/5min) has no account component, so rotating the header gives a fresh bucket per request → the **login / signup / magic-link / refresh** limiters are fully bypassable.

**The documented opt-out does not exist.** The comment at `rate_limiting.py:55-56` tells operators to set `LEARNHOUSE_SECURITY__TRUST_PROXY_HEADERS=false` to disable this, but **no code reads that variable** (`SecurityConfig`, `config/config.py:39-40`, contains only `auth_jwt_secret_key`). XFF trust is unconditional whenever the peer is loopback/private — there is no supported way to turn it off.

## Root cause

nginx uses `$proxy_add_x_forwarded_for` (append) at the trusted edge, and `get_client_ip` trusts `XFF[0]` from any loopback/private peer with no fixed trusted-hop count — and the advertised toggle to disable it is unimplemented.

## Reproduce steps

```bash
for i in $(seq 1 100000); do
  curl -s https://TARGET/api/v1/auth/login \
    -H "X-Forwarded-For: 10.$((RANDOM%255)).$((RANDOM%255)).$((RANDOM%255))" \
    -d "username=victim@x.com&password=guess$i&org_slug=default"
done   # each request lands in a distinct login:<ip> bucket → limiter never trips
```

## Exploitation scenario

- **Access needed:** unauthenticated.
- **Gain:** unlimited credential brute-force against login (Argon2 still slows each guess, and the atomic multi-IP account-lockout still fires on the *correct*-password path — see F-16); forged `LoginRecord.ip_address` / `last_login_ip` (`auth.py:577-587`); and poisoning of the HyperLogLog that feeds the multi-IP lockout gate (`account_lockout.py:43,114`), letting an attacker steer or evade it.
- **Correction to raw finding:** MFA is **not** fully bypassable — `_check_mfa_rate_limit` (`mfa.py:120-135`) is dual-keyed (per-account + per-IP), so spoofing defeats only the IP key while the per-account key still throttles TOTP grinding.

## Impact assessment

Defeats the primary online-guessing control in the shipped configuration and corrupts IP-based security signals/audit attribution. The pure brute-force enablement is the part the triage rubric discounts (we cannot run it), but the **spoofing + audit-integrity + non-functional documented mitigation** core is a legitimate defect worth reporting. Chains with F-35 (auth-posture recon → prime targets) and F-15/F-16 (guessing aids).

## Suggested fix

At the trusted edge set `proxy_set_header X-Forwarded-For $remote_addr;` (replace, not append), **or** have `get_client_ip` use a fixed trusted-proxy hop count / the rightmost trusted value rather than `XFF[0]`. Either implement `LEARNHOUSE_SECURITY__TRUST_PROXY_HEADERS` so the documented opt-out works, or remove the misleading comment. Add an account-scoped component to the login limiter as defense-in-depth.
