# 0001 — File uploads go through our backend

## Context

Vercel Hobby serverless functions cap request bodies at about 4.5 MB. VirusTotal's
`GET /files/upload_url` returns a one-time upload URL for larger files.

## Spike facts (Phase 4A)

- `GET /files/upload_url` with our key: HTTP 200, `data` is a URL string.
- Browser `POST` to that URL with only multipart `file` (no key): HTTP 401 with a
  readable JSON body whose only top-level field name is `error`.
- CORS preflight: HTTP 200; `access-control-allow-origin` echoed the request origin,
  `access-control-allow-methods` was `POST`, `access-control-allow-headers` was
  `content-type`, and `access-control-allow-credentials` was `true`.
- CORS therefore permits reading the response, but the upload URL itself requires the
  API key, which must never exist in browser code.

## Decision

Unknown files are uploaded from our own server to `POST /api/v3/files`. We cap
uploads at `UPLOAD_MAX_BYTES = 4 MB`, below the Vercel body limit, and show a clear
message for larger unknown files. Known files are found by SHA-256 lookup first and
are never uploaded, so their size is unrestricted by our route.

Consent is enforced at the API as a contract check, not as proof of user intent. The
browser sends `consent=true` only after the user explicitly confirms the upload.

## Consequences

- Unknown files over 4 MB cannot be uploaded through Clearscan.
- Temporary storage such as Vercel Blob was rejected for now: it would change the
  privacy promise and add a second place where user files live.
