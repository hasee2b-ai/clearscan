# Clearscan

Clearscan is a personal web interface for checking VirusTotal URL, file hash, and file reports.

It is an unofficial, independent interface to VirusTotal's public v3 API for people who want to inspect a report before deciding what to do with a link or file. Clearscan is not affiliated with VirusTotal. It summarizes engine results but relies on VirusTotal for detection data. A clean result is not a guarantee of safety.

![Clearscan home page screenshot](docs/assets/screenshot.png)

Live demo: https://clearscan-ten.vercel.app

## Features

- Submit URLs for analysis and view the resulting verdict, engine tally, and details.
- Look up MD5, SHA-1, and SHA-256 file hashes without uploading a file.
- Hash files locally in chunks, up to 1 GB, and check for an existing report first.
- Upload an unknown file up to 4 MB only after explicit confirmation that VirusTotal may share it with security partners.
- Reuse cached reports and pending analyses to reduce requests against the shared API quota.
- Load no cookies, analytics, third-party scripts, or ads.

## Engineering Highlights

- Strict TypeScript and a single server composition root in `src/server/container.ts`.
- Typed provider errors mapped to safe HTTP responses; raw upstream response text and secrets are not sent to visitors.
- URL validation rejects local, private, link-local, and internal-name hosts before an upstream request. DNS rebinding remains an accepted limitation.
- Server-only VirusTotal and Redis credentials, a production content security policy, and security headers.
- Optional Redis-backed shared cache, per-IP rate limits, and upstream cooldown, with in-memory fallback and a circuit breaker. Production outbound work stops when the shared global balance cannot be verified; cached results can still be served.
- Request coalescing and a shared outbound quota budget across routes and server instances using the same key.
- Unit, contract, seeded fuzz, and mocked Playwright end-to-end tests, plus coverage and secret checks in CI.

## Quick Start

Use Node 22 (`.nvmrc`; Node 24 is also permitted by `package.json`).

```sh
npm ci
cp .env.example .env.local
# Set VT_API_KEY in .env.local before using scan routes.
npm run dev
```

The browser calls this site's `/api` routes; the VirusTotal key remains on the server. Run `npm run typecheck`, `npm run lint`, `npm run format:check`, `npm test`, and `npm run test:coverage` before a pull request. For browser tests, run `npm run build`, `npx playwright install chromium`, then `npm run test:e2e`; API responses are mocked. `npm run test:redis` is an opt-in integration suite that requires a separate Redis test instance. Tests must not make live VirusTotal calls.

## Configuration

Copy `.env.example` to `.env.local` for local work and never commit that file. A URL and token must both be supplied to enable Redis. The `KV_REST_API_*` names are fallback names used by the Vercel Marketplace integration.

| Variable                        | Required?                                    | Default                                                              | Effect if absent                                                                                                   |
| ------------------------------- | -------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `VT_API_KEY`                    | Required for scanning                        | None                                                                 | Scan routes return a service-unavailable response; builds do not need the key.                                     |
| `SITE_URL`                      | Recommended for deployment                   | `VERCEL_PROJECT_PRODUCTION_URL` origin, then `http://localhost:3000` | Canonical URLs, robots, sitemap, and social image URLs use the fallback origin at build time.                      |
| `UPSTASH_REDIS_REST_URL`        | Required with a Redis token for shared state | `KV_REST_API_URL`, then none                                         | Without a valid HTTPS URL and token, Redis is disabled; production outbound scans cannot verify the shared budget. |
| `UPSTASH_REDIS_REST_TOKEN`      | Required with a Redis URL for shared state   | `KV_REST_API_TOKEN`, then none                                       | Without a URL and token, Redis is disabled; production outbound scans cannot verify the shared budget.             |
| `KV_REST_API_URL`               | Optional fallback                            | None                                                                 | No effect when `UPSTASH_REDIS_REST_URL` is set; otherwise shared Redis needs this and a token.                     |
| `KV_REST_API_TOKEN`             | Optional fallback                            | None                                                                 | No effect when `UPSTASH_REDIS_REST_TOKEN` is set; otherwise shared Redis needs this and a URL.                     |
| `VERCEL_PROJECT_PRODUCTION_URL` | Optional platform-provided fallback          | None                                                                 | Site origin falls back to `http://localhost:3000` when `SITE_URL` is also absent.                                  |
| `VERCEL_ENV`                    | Platform-provided for deployment             | Local tier when absent                                               | Only `production` is indexable; production also requires a verifiable shared outbound budget.                      |
| `NODE_ENV`                      | Set by the runtime                           | Development or production according to the command                   | Production security headers and fail-closed outbound behavior depend on production mode.                           |
| `TRUST_PROXY`                   | Optional, enable only behind a trusted proxy | `false`                                                              | Without a trustworthy direct socket address, all clients share one anonymous per-route rate-limit bucket.          |

On Vercel, set `VT_API_KEY` and `SITE_URL` before the first production build. Configure shared Redis using the Upstash pair or the `KV_REST_API_*` fallback pair for production outbound scans. Enter values without quotes, mark secrets Sensitive, scope them to the Production environment, and use Node 22 or 24. The upload cap accommodates serverless request-body limits; Hobby function limits still apply.

For the intended Vercel deployment, set `TRUST_PROXY=true` so per-client limits use Vercel's overwritten `X-Forwarded-For` header. The first address is selected only when every address in the chain is a valid IP; malformed chains use the anonymous bucket. Vercel documents that it overwrites this header to prevent spoofing. Do not enable proxy trust on a direct or untrusted proxy deployment: callers could otherwise spoof their rate-limit identity. With `TRUST_PROXY=false`, forwarding headers are ignored and clients may share one anonymous bucket because Next.js route handlers do not expose a trustworthy direct socket address.

`SITE_URL` and privacy-page storage wording are resolved during the build. Redeploy after changing those environment values. After deployment, confirm the site origin, place the function and Redis in compatible regions, check for `storage: redis` in server logs, inspect hashed Redis keys, and run a performance audit. `npm run smoke:live -- https://clearscan-ten.vercel.app` is an opt-in live smoke check and is not part of the automated test suite.

## Architecture

`src/app` contains routes and metadata. `src/server/services` holds use cases; `src/server/clients` contains the VirusTotal client; and `src/server/cache`, `rate-limit`, `cooldown`, `redis`, and `config` implement storage and infrastructure. `src/components` and `src/features/scan` provide the interface, `src/lib` holds shared helpers, and `src/types` holds API and domain contracts. The composition root is `src/server/container.ts`.

The design decisions document [backend-mediated uploads](docs/decisions/0001-file-upload-via-backend.md), [headers and CSP](docs/decisions/0002-security-headers-and-csp.md), and [shared state in Redis](docs/decisions/0003-shared-state-in-redis.md). Reports and temporary working records are cached briefly under hashed keys; cached values can remain readable in Redis, while in-memory records expire lazily. Uploaded bytes are not stored or logged by the app.

## Limitations and Honest Caveats

- One free VirusTotal key is shared by all visitors to a deployment. Clearscan permits at most 3 outbound attempts per rolling 60 seconds and 450 per rolling 24 hours; per-IP limits also apply. Cached reports remain useful when the shared quota is exhausted.
- File uploads through this site are limited to 4 MB. Browser-side hashing is limited to 1 GB; a larger file must be checked on VirusTotal directly.
- The server enforces at least 15 seconds between upstream polls for one analysis. A pending analysis may take longer than the browser's wait deadline.
- URL validation blocks private and internal destinations before submission, but DNS rebinding is out of scope.
- Detection quality and availability depend on VirusTotal. No report found, no detections reported, an incomplete analysis, and an unavailable provider have different meanings.

## Security

See [SECURITY.md](SECURITY.md) for private reporting instructions and scope. The key and Redis token stay server-side; the app applies production security headers and a content security policy. A secret guard checks repository files and the built bundle.

CI actions are pinned to full commit SHAs, and workflows use least-privilege permissions. CodeQL and dependency review run on pull requests. Dependabot tracks the action releases and updates their SHA pins and version comments.

### Credential Rotation Notice

A historical credential was previously reported. No active credentials are stored in tracked repository files.

## Roadmap

- [x] URL, hash, and consent-based file scanning.
- [x] Shared quota enforcement and cached pending analyses.
- [x] Production security headers and automated tests.
- [ ] Bring-your-own VirusTotal API key.
- [ ] Local-first scan history.
- [ ] Public developer API.
- [ ] Browser extension.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Clearscan is not affiliated with or endorsed by VirusTotal or Google. Its report summary is informational and does not guarantee that a URL or file is safe.
