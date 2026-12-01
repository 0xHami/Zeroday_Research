# VULN-032 — Certificate-verification read has no ownership/RBAC check (over-exposes internal `user_id` + private-course metadata)

- **Severity:** Low — an intentionally-public verification page, but it returns the recipient's internal `user_id` and private-course name/description/thumbnail to anyone holding the (high-entropy, non-enumerable) certificate uuid.
- **CVSS 3.1:** 3.7 — `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Confidence:** 9/10
- **Raw finding:** F-69 (**borderline intended**, retained as Low)
- **Category:** Information exposure / missing authorization (CWE-200, CWE-862)
- **Location:** `apps/api/src/services/courses/certifications.py:825-877` (`get_certificate_by_user_certification_uuid`); schema `apps/api/src/db/courses/certifications.py:60-65` (`CertificateUserRead`); uuid generation `certifications.py:322-332`; route `apps/api/src/routers/courses/certifications.py:188`
- **Status:** CONFIRMED, reachable (anonymous, with the uuid) in this deployment.

## Description

The certificate-by-uuid read deliberately performs **no** authorization (verbatim comment) and returns the recipient's internal `user_id` plus full course metadata:

```python
# apps/api/src/services/courses/certifications.py:864-877
    # No RBAC check - allow anyone to access certificates by UUID

    return {
        "certificate_user": CertificateUserRead(**certificate_user.model_dump()),
        "certification": CertificationRead(**certification.model_dump()),
        "course": {
            "id": course.id, "course_uuid": course.course_uuid,
            "name": course.name, "description": course.description,
            "thumbnail_image": course.thumbnail_image,
        },
    }
```
```python
# apps/api/src/db/courses/certifications.py:60-65  (CertificateUserRead exposes user_id)
class CertificateUserRead(SQLModel):
    id: int
    user_id: int          # internal numeric user id
    certification_id: int
    user_certification_uuid: str
    created_at: str
```

The route (`certifications.py:188`) is `Depends(get_current_user)` (admits anonymous) and the service adds no check, so anyone with the `user_certification_uuid` reads it. That uuid is `secrets`-generated with ~41–57 bits of entropy (two random letters + `secrets.token_hex(4)` + a slice of the user_uuid, `:322-332`), so it is not enumerable — this is genuinely a "share your certificate link" verification page. The problem is the **projection**: it discloses the recipient's internal `user_id` and the course's `name`/`description`/`thumbnail` even when the course is **private**.

## Why it's a vulnerability

A public certificate-verification page should prove "this named person completed this named certification" and nothing more. This endpoint additionally leaks (1) the internal sequential `user_id` — an identifier the app treats as sensitive elsewhere and which aids enumeration/correlation — and (2) metadata of a **private** course (its name, description, thumbnail) to any anonymous holder of the link. So a shared/leaked certificate URL becomes a window into private-course details and internal user ids beyond the proof the page needs, which is an information-boundary over-share even though public verification itself is intended.

## Reproduction steps

1. A user earns a certificate; the app produces a `user_certification_uuid` and a shareable verification URL. Suppose the certificate is for a **private** course.
2. Anyone with that uuid (e.g. it was posted to LinkedIn / forwarded) reads the full record without authenticating:
   ```bash
   curl -s "http://localhost:29562/api/v1/certifications/verify/{user_certification_uuid}"
   ```
   → response includes `certificate_user.user_id` (internal numeric id) and the **private** course's `name`/`description`/`thumbnail_image`.

## Impact & CVSS 3.1

Discloses an internal numeric `user_id` and private-course metadata to any uuid-holder. No email/PII beyond the recipient linkage, no write, uuid non-enumerable. **CVSS 3.7 (`AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`)** — AC:H reflects the required high-entropy uuid.

## Prerequisites

- Possession of a `user_certification_uuid` (shared/leaked; not enumerable). No account. No flag.

## Suggested fix

Return only the minimal proof a public verification page needs — certification title, recipient display name, issue date, and a course name only if the course is public. Drop the internal `user_id` and the private-course `description`/`thumbnail` from the anonymous projection; expose the fuller record only to the certificate owner or an org admin.
