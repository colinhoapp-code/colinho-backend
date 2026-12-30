# colinho-app backend

The first executable slice is TypeScript on Node.js 22, packaged with AWS SAM. Internal accounts use email/password, scrypt password hashes, opaque access tokens with a 15-minute lifetime, and rotating 30-day refresh tokens. Only token hashes are stored in DynamoDB. Cognito is a future identity provider.

## Why TypeScript

The app is already TypeScript, so it can share request and response shapes. Lambda + API Gateway + DynamoDB + S3 avoid operating a long-lived production server. The login implementation stays behind the auth routes so a future Cognito provider can replace the internal credential verifier without changing family endpoints.

## Local prerequisites

- Node.js 22
- AWS SAM CLI and Docker for local emulation
- AWS credentials only for deployment

For the local API, accounts, sessions, legal acceptances and families persist in MongoDB Atlas. Copy the safe template to the ignored `.env` file and fill in your connection details:

```sh
npm install
cp .env.example .env
npm run start:dev
```

It listens on port `4310`. `GET /health` reports MongoDB connectivity; the API refuses data operations when the database is not configured. Set `REDIS_URL` to check Redis with `GET /health`. For the supplied test endpoint, `REDIS_ALLOW_INSECURE_REMOTE=true` is explicitly scoped to this local adapter; use TLS for any production Redis connection. This flag is not read by the SAM service. The local adapter now uses MongoDB; the separately deployable SAM template still uses DynamoDB and has not been migrated to MongoDB.

## Render

The root `render.yaml` defines a Node web service using `npm ci` and `npm run start:dev`. Render supplies `PORT`; the server binds to `0.0.0.0` and uses that port. Set `MONGODB_URI` in the Render service's Environment page before deploying, and keep the Atlas connection string private. `MONGODB_DB`, terms/privacy versions and the Redis TLS policy are defined in the Blueprint. `REDIS_URL` is a backend-only optional setting; the current API uses Redis only for the `AUTH`/`PING` connectivity check at `/health`, not as an app database or application cache.

For the app running locally in Expo Go, set `EXPO_PUBLIC_BACKEND_URL` in the app's local `.env` to the HTTPS URL Render gives the service, such as `https://<service-name>.onrender.com`, then restart Expo. This public URL is safe to bundle into the app; MongoDB and Redis credentials must remain in Render's backend environment. Free Render services can spin down after 15 minutes idle and take about a minute to start again, so auth requests to `onrender.com` allow 90 seconds for the first request.

Passwords accept 8 to 128 printable basic ASCII characters (letters, numbers and common symbols), with no spaces, accents or emoji; no uppercase or symbol combination is required. Accounts are active immediately after registration. Email verification and password recovery are not implemented yet, so this is not ready for public production accounts. The password is sent only to the API and stored as a salted scrypt hash; production must use HTTPS. Local accounts, families and legal acceptances persist in MongoDB across API restarts; session records expire automatically.

Swagger UI is available at `http://localhost:4310/docs`; the OpenAPI file is served at `/openapi.yaml` with its server URL adjusted to the request host. Swagger UI assets load from jsDelivr in the browser.

Install and build from this directory:

```sh
npm install
npm run build
```

Deploy only after setting exact web origins, AWS environment parameters and the internal-auth rate limits:

```sh
npm run build:sam
sam deploy --guided
```

Required parameters: `AllowedOrigins`, `TermsVersion`, and `PrivacyVersion`. Do not put credentials, raw tokens, or real child data in this repository. No AWS stack has been deployed from this change.

## First routes

| Route | Auth | Behavior |
| --- | --- | --- |
| `GET /health` | None | Liveness only; no runtime or account details |
| `POST /v1/auth/register` | Public, rate limited | Creates an internal account and first token pair |
| `POST /v1/auth/login` | Public, rate limited | Verifies the password and issues a token pair |
| `POST /v1/auth/refresh` | Refresh token | Atomically rotates the refresh token and access token |
| `POST /v1/auth/logout` | Access token | Revokes the current access and refresh tokens |
| `GET /v1/me` | Access token | Returns internal user ID and current document acceptance state |
| `POST /v1/legal-acceptances` | Access token | Saves only the exact current Terms/Privacy versions; server timestamps acceptance |
| `POST /v1/families` | Access token + acceptance | Creates family and owner membership in one DynamoDB transaction |
| `GET /v1/families` | Access token + acceptance | Uses the user-to-family index, then strongly rechecks current membership; never scans all families |

OpenAPI contract: [`openapi.yaml`](openapi.yaml). Infrastructure: [`template.yaml`](template.yaml). Architecture and full feature plan: [`../docs/backend-seguro.md`](../docs/backend-seguro.md).

## DynamoDB key shape

- Family: `PK=FAMILY#{familyId}`, `SK=META`.
- Account: `PK=USER#{userId}`, `SK=PROFILE`; email lookup uses a SHA-256-derived key.
- Access/refresh sessions: `PK=ACCESS#{sha256(token)}` or `PK=REFRESH#{sha256(token)}`, `SK=SESSION`, with TTL.
- Membership: `PK=FAMILY#{familyId}`, `SK=MEMBER#{userId}`.
- Membership lookup: `GSI1PK=USER#{userId}`, `GSI1SK=FAMILY#{familyId}`. The API rechecks each result against the base table with a consistent read before returning it.
- Legal acceptance: `PK=USER#{cognitoSub}`, `SK=LEGAL#{termsVersion}#{privacyVersion}`.

Future child/record/message keys must carry a family/child scope and be checked against active membership on every request. IDs alone are never authorization.

## Redis decision

No Redis/ElastiCache is provisioned in this first slice. It would add cost and a second source of truth before there is a measured cache problem. In particular, family membership, child records, photos, messages, legal acceptance and notification data are not candidates for a shared Redis cache. A stale caregiver membership could expose data after revocation.

If metrics later justify Redis, limit it to:

- public/reference data such as an unpersonalized vaccine catalog (`GET /v1/reference/vaccines`, versioned and short TTL); CloudFront or client caching may be simpler;
- ephemeral online presence/typing state, with short TTL and no use for authorization;
- a distributed throttling counter only if API Gateway/WAF limits are insufficient.

Do not use Redis as the only store for invitations, legal acceptance, permissions, message history or revocation. Those remain durable/transactional records in DynamoDB. Cache-control on personalized API responses is `no-store`.

## Security notes

- Passwords use Node.js `scrypt` with a random salt; no plaintext password is logged or stored. Access and refresh tokens are random opaque values, stored only as SHA-256 hashes and rotated on refresh.
- API responses use `Cache-Control: no-store`; the Lambda checks session expiry/revocation, current Terms/Privacy acceptance and domain membership on every request.
- DynamoDB uses a customer-managed KMS key, on-demand billing and point-in-time recovery. The table and bucket have `Retain` deletion policies.
- S3 blocks all public access, enforces TLS and KMS encryption, and expires abandoned `pending/` objects. Upload routes/presigned URLs are intentionally not implemented yet.
- Logs contain request ID and error class only; request bodies and child data are not logged.
- The KMS and storage resources are not a claim of E2EE. Message/media E2EE requires a reviewed client protocol and native key storage before those routes are enabled.
