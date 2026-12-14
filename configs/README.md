# Server Configs

This directory stores file-based runtime configuration for the server.

- `oidc/clients/` stores the website's OIDC client registrations.
- `secrets/` stores deployment-provided files such as the JWT signing key and the Gateway session status token. Git ignores this directory's contents.
- The root `.env` stores deployment environment variables. Runtime data such as SQLite databases lives in `../data/`.

## OIDC clients

The local Web client is independent of `bot-gateway-web.yml`. To enable it, install a new random credential (32–4096 visible ASCII characters) in `configs/secrets/gateway-local-session-status.key` and the local Gateway's `session_status_token_file`. Set `enabled: true` in `oidc/clients/bot-gateway-local.yml` and restart the server. Without `OIDC_CLIENT_CONFIG_DIR`, set `LOCAL_GATEWAY_OIDC_ENABLED=true` and `LOCAL_GATEWAY_STATUS_TOKEN_FILE` to the absolute credential path instead. Set the switch to `false` and restart to disable local login and local status checks. Missing or invalid local configuration disables only the local client. Rotate its credential before re-enabling after revocation.

Configure `client_id` and `redirect_uri` (or `LOCAL_GATEWAY_CLIENT_ID` and `LOCAL_GATEWAY_REDIRECT_URI`). The exact callback must use a loopback IP and an explicit port. Set `official_auth.browser.authenticate_token_exchange` to `true` on the matching Gateway. Local token and revocation requests require the dedicated Bearer credential. The local client defaults to the Web ID token lifetime and has its own credentials and policy. Existing signed tokens are not retroactively invalidated by the switch.

Set `OIDC_CLIENT_CONFIG_DIR=/configs/oidc/clients` in the Compose environment, or set it to `configs/oidc/clients` when running from the repository root. The server loads these files at startup.

| File | Fields |
| --- | --- |
| `oidc/clients/desktop.yml` | Required. Set `client_id` and optionally `id_token_ttl` (default `24h`). Desktop uses the built-in loopback callback policy. |
| `oidc/clients/bot-gateway-web.yml` | Optional. Set `enabled: true`, `client_id`, the exact `redirect_uri`, and `session_status_token_file`. The optional `id_token_ttl` defaults to `36h`. |

The shipped web registration has `enabled: false` so a Desktop-only deployment can use the sample directory as shipped. To migrate a deployment with the web client enabled, copy its registered client ID and callback into the YAML and set `enabled: true` before switching. The server resolves a relative `session_status_token_file` from the web YAML's directory. The shipped path points to `secrets/gateway-session-status.key`.

### Client token policy

Each registration controls the allowed grant types and token lifetimes for its `client_id`. Restart the issuer after changing mounted files. Durations use Go syntax and must be positive whole seconds. Existing signed tokens keep their original expiry.

| YAML field | Behavior when omitted |
| --- | --- |
| `grant_types` | Authorization code and refresh. A primary Web client with the existing dedicated offline credential also retains token exchange. An explicit list replaces these defaults. |
| `allowed_scopes` | Native clients can request `openid`, `profile`, and `email`. Gateway web clients can request `openid email` for verified mailbox binding. The issuer checks this list again on refresh. |
| `service_scopes` | Native OIDC tokens include `market`, `tunnel`, `kanban` and `im`. Use a subset or an empty list to reduce these permissions. |
| `authorization_code_ttl` | Inherits `DESKTOP_SSO_TICKET_TTL`, normally 2 minutes. |
| `id_token_ttl` | Native 24 hours, primary Web 36 hours. Local Web inherits the primary Web lifetime. |
| `access_token_ttl` | Native inherits `SSO_JWT_TTL`. Web UserInfo tokens last 5 minutes. |
| `refresh_token_ttl` | Inherits `SESSION_TTL` for normal OIDC rotation. Web refresh also requires the original active session. |
| `token_exchange.access_token_ttl` | Inherits `OFFLINE_ACCESS_TOKEN_TTL` (30 minutes). |
| `token_exchange.refresh_token_ttl` | The offline grant remains valid until revoked or disabled. If set, this is an absolute age from initial enrollment, including existing grants. Rotation does not reset it. |

For a primary Web client that needs offline service access, merge the following fields into its registration, preserving the existing ID, callback and session status credential. Use a separate 32–4096 character visible ASCII service secret. The audience must match the receiving service. A client without refresh permission receives no refresh token.

```yaml
grant_types:
  - authorization_code
  - refresh_token
  - urn:ietf:params:oauth:grant-type:token-exchange
offline_grant_token_file: ../../secrets/gateway-offline-grant.key
token_exchange:
  scope: models:invoke
  audience: zenmind-services
  access_token_ttl: 30m
  # refresh_token_ttl: 720h
```

The issuer verifies the registered client credential, signed ID token, target audience, exact scope and active login before granting offline access. The client owns the mapping from its resources to grant IDs. An exchanged JWT carries `client_id`, `grant_id`, `sub`, `aud` and `scope`. A change of scope or audience requires a new authorization.

The service uses the OAuth token exchange grant at `POST /oauth2/token` with a signed ID token as `subject_token`. Offline enrollment extends this flow with a random `grant_id`, an initial `refresh_hash` and dedicated Bearer authentication. Refresh uses `grant_type=refresh_token` plus the grant ID, subject and a persisted `next_refresh_token` so the client can replay a lost response safely. Grant status and revocation use `POST /api/auth/grants/status` and `POST /api/auth/grants/revoke`. These are deployment-specific extensions. Ordinary authorization code and refresh flows are unchanged.

### Upgrading existing installations

Upgrade the issuer before the client. The issuer reuses the existing `auth_bot_model_grant` table and checks its columns at startup when the offline credential is enabled. No production schema is created. New rows store a policy fingerprint in the historical binding column. Legacy rows remain valid for the original service policy. Existing clients may continue using their original endpoints while upgrading. Direct legacy issuance remains disabled unless its separate `BOT_MODEL_TOKEN_FILE` credential is configured.

The issuer accepts `model_grant_token_file`, `OIDC_MODEL_GRANT_TOKEN_FILE` and `BOT_MODEL_TOKEN_TTL` for compatibility. Prefer `offline_grant_token_file`, `OIDC_OFFLINE_GRANT_TOKEN_FILE` and `OFFLINE_ACCESS_TOKEN_TTL`. With `OIDC_CLIENT_CONFIG_DIR` unset the existing environment registrations still apply.

The default container path for the Desktop SSO JWT private key is:

```dotenv
SSO_JWT_PRIVATE_KEY_FILE=/configs/secrets/zenmind-sso-jwt-private.pem
```
