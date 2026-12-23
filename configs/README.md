# Server configuration

Keep client registrations under `oidc/clients/` and deployment credentials in `secrets/`. Git ignores the contents of `secrets/`. The sample environment points to `/configs/secrets/zenmind-sso-jwt-private.pem`. Keep the root `.env` and runtime data in `../data/` separate from client files.

## Deployment settings

Start with a copy of [brand.yaml](brand.yaml). Set `BRAND_CONFIG_FILE` to that file and restart the server after edits. Use the same deployment file for `releasectl`. The Compose mount maps `./configs` on the host to `/configs` in the container. Host tools need a host path.

- `name` controls the display name. Leave the cookie, header and audience identifiers unchanged to preserve existing integrations. Match the website's `SSO_HEADER_PREFIX` and Market upstream with the API settings.
- `login.email_code_ttl` sets the stored code lifetime and the email text in whole minutes. `login.oauth_state_ttl` sets the OAuth request and state cookie lifetime. Each rate limit requires a positive request count and a positive window in whole seconds.
- `access.allowed_service_scopes` lists permitted service names. Adding one here alone grants no access. Each list must contain unique values. Keep OIDC scopes such as `profile` in the client’s `allowed_scopes`.
- `access.native_service_scopes` is inherited by native registrations that omit `service_scopes`. **Existing client files with an explicit list keep it.** Remove that field to inherit the deployment policy. Use `service_scopes: []` to grant no additional services.
- `access.session_service_scopes` controls the separate website session exchange at `POST /api/auth/desktop-sso/token`. Mobile clients receive `profile` plus this list. An empty list leaves only `profile`.
- Grant the telemetry service scope to authorized native clients and login sessions. Include the approved receiver audience in `SSO_JWT_AUDIENCES`. This grant adds a display name and the `at+jwt` type to the access token. ID tokens remain separate.
- `market_api_path` or `MARKET_API_PATH` sets the upstream API prefix. The default maps `/api/market/example` to `/api/example` on `market_server_url`.
- `market_scope` and `market_audience` apply only to gateway JWTs for the Market upstream. Their overrides are `MARKET_JWT_SCOPE` and `MARKET_JWT_AUDIENCE`.
- `release` controls publishing, catalog keys, statistics and supported manifest artifacts. See [installer releases](../README.md#installer-releases) for paths and overrides.

## OIDC clients

Compose sets `OIDC_CLIENT_CONFIG_DIR=/configs/oidc/clients` by default. Set `OIDC_CLIENT_CONFIG_DIR=configs/oidc/clients` when running from the repository root. At startup the issuer reads one registration per visible `.yml` or `.yaml` file in that directory. Filenames carry no permissions. Restart after changing configuration. Already signed tokens retain their expiration times.

Every registration declares `client_type` and a unique `client_id`. Only `enabled: true` activates a registration. Enable at least one usable client. A Web-only configuration keeps old Desktop ticket routes disabled. Native clients use the system browser with HTTP, `localhost` or `127.0.0.1`, an explicit loopback port and an exact path. The native-only `callback_path` field overrides `access.native_callback_path`. Do not include a query or fragment. Web clients use an exact `redirect_uri` and a dedicated `session_status_token_file`.

### Adding a Web client

Choose a new filename and install a fresh credential at the configured path. Relative paths resolve from the YAML file's directory. Use distinct random credentials of 32–4096 visible ASCII characters for every client and purpose.

```yaml
enabled: true
client_type: web
client_id: reports
redirect_uri: https://reports.example.org/oidc/callback
session_status_token_file: ../../secrets/reports-status.key
require_login_credential: true
allowed_scopes: [openid, email]
grant_types: [authorization_code, refresh_token]
```

- Use HTTPS for external callbacks. Each Web callback must be unique, with an exact path and no userinfo, query or fragment.
- For a loopback IP, include an explicit port and set `require_login_credential: true`. Set `loopback_only: true` to reject non-loopback callbacks. HTTP is allowed only on a loopback IP.
- With `require_login_credential: true`, send the session status credential as a Bearer token for login code redemption, login refresh and login revocation. This works for HTTPS clients too. Session status always requires a credential.
- Set `optional: true` for a Web registration that can be skipped if it fails validation or its credential cannot be loaded. Required registrations take precedence. A file that cannot be parsed enough to identify it as optional can still prevent startup.
- Set `enabled: false` or remove the registration and restart to disable the client. Rotate credentials before re-enabling a revoked client.

The two shipped Web examples are disabled. To run the local Gateway, install its status credential in both services, enable its registration and set `official_auth.browser.authenticate_token_exchange` on the Gateway. For optional model access, uncomment the exchange settings together and share the separate offline credential with the Gateway's `official_auth.browser.model_grant_token_file`. Sign in once to enroll a new grant.

### Client token policy

Use positive whole seconds in Go duration syntax, such as `30m` or `24h`.

| YAML field | Behavior when omitted |
| --- | --- |
| `grant_types` | Authorization code and refresh only. An explicit list replaces these defaults. |
| `allowed_scopes` | Native clients may request `openid profile email`, Web clients `openid email`. The issuer checks permissions again on refresh. |
| `service_scopes` | Native clients inherit `access.native_service_scopes`. Explicit lists must be a subset of `access.allowed_service_scopes`. |
| `authorization_code_ttl` | Inherits `DESKTOP_SSO_TICKET_TTL`, normally 2 minutes. |
| `id_token_ttl` | Native 24 hours, Web 36 hours. |
| `access_token_ttl` | Native inherits `SSO_JWT_TTL`. Web UserInfo tokens last 5 minutes. |
| `refresh_token_ttl` | Inherits `SESSION_TTL`. Web refresh also requires the original session. |
| `token_exchange.access_token_ttl` | Inherits `OFFLINE_ACCESS_TOKEN_TTL`, normally 30 minutes. |
| `token_exchange.refresh_token_ttl` | Offline grants last until disabled or revoked. When set, this is the maximum age since enrollment, including existing grants. Rotation does not reset it. |

### Offline service access

Replace the registration's grant list and set all the following fields together. Use the scope and audience expected by the receiving service.

```yaml
grant_types:
  - authorization_code
  - refresh_token
  - urn:ietf:params:oauth:grant-type:token-exchange
offline_grant_token_file: ../../secrets/reports-offline.key
token_exchange:
  scope: reports:read
  audience: reports-api
  access_token_ttl: 30m
  # refresh_token_ttl: 720h
```

Send the dedicated offline credential as a Bearer token. The issuer verifies the registered client, signed ID token, target audience, exact scope and active login before enrollment. The exchanged JWT includes `client_id`, `grant_id`, `sub`, `aud` and `scope`. Changing the client ID, scope or audience requires a new grant.

Use the token exchange grant at `POST /oauth2/token` with the signed ID token as `subject_token`, a fresh random `grant_id` and an initial `refresh_hash`. Refresh with `grant_type=refresh_token`, the grant ID, subject and a persisted `next_refresh_token` so the client can retry after a lost response. Use `POST /api/auth/grants/status` and `POST /api/auth/grants/revoke` with the same client identity.

### Upgrading existing installations

1. Set `OIDC_CLIENT_CONFIG_DIR` and migrate every client before deploying the new server. Copy existing client IDs, callbacks, credential paths, grant permissions and lifetimes into separate files. Add `enabled: true` and `client_type: native` to the active Desktop registration. Set `client_type: web` on each Web registration and explicitly enable those in use. For loopback registrations set both `loopback_only` and `require_login_credential` to true. Copy any inherited Web ID token lifetime into each dependent file.
2. Remove the old client environment variables. The issuer no longer reads `DESKTOP_OIDC_*`, `WEB_OIDC_*`, `SSO_GATEWAY_*`, `LOCAL_GATEWAY_*` or per-client credential variables. Replace `model_grant_token_file` with `offline_grant_token_file` and explicitly configure the exchange grant, scope and audience. Replace any `BOT_MODEL_TOKEN_TTL` override with `OFFLINE_ACCESS_TOKEN_TTL` or a per-client lifetime.
3. Migrate consumers from `/api/auth/bot-model-grant` and `/api/auth/bot-model-token` to the exchange and management endpoints above. Retire the direct issuance credential `BOT_MODEL_TOKEN_FILE`. The issuer checks the existing `auth_bot_model_grant` table when offline access is configured. It does not create or rewrite production grants.
4. Users whose old grants lack a client and policy binding must sign in again and enroll a new grant ID. Existing grants bound to the same client ID, scope and audience can continue. Old unbound rows cannot be refreshed, queried or revoked by any client.
