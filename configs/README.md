# Server Configs

This directory stores file-based runtime configuration for the server.

- `oidc/clients/` stores the website's OIDC client registrations.
- `secrets/` stores deployment-provided files such as the JWT signing key and the Gateway session status token. Git ignores this directory's contents.
- The root `.env` stores deployment environment variables. Runtime data such as SQLite databases lives in `../data/`.

## OIDC clients

The local Web client is independent of `bot-gateway-web.yml`. To enable it, install a new random credential (32–4096 visible ASCII characters) in `configs/secrets/gateway-local-session-status.key` and the local Gateway's `session_status_token_file`. Set `enabled: true` in `oidc/clients/bot-gateway-local.yml` and restart the server. Without `OIDC_CLIENT_CONFIG_DIR`, set `LOCAL_GATEWAY_OIDC_ENABLED=true` and `LOCAL_GATEWAY_STATUS_TOKEN_FILE` to the absolute credential path instead. Set the switch to `false` and restart to disable local login and local status checks. Missing or invalid local configuration disables only the local client. Rotate its credential before re-enabling after revocation.

Configure `client_id` and `redirect_uri` (or `LOCAL_GATEWAY_CLIENT_ID` and `LOCAL_GATEWAY_REDIRECT_URI`). The exact callback must use a loopback IP and an explicit port. Set `official_auth.browser.authenticate_token_exchange` to `true` on the matching Gateway. Local token and revocation requests require the dedicated Bearer credential. The client shares the Web ID token lifetime, not the production status or model credentials. Existing signed tokens are not retroactively invalidated by the switch.

Set `OIDC_CLIENT_CONFIG_DIR=/configs/oidc/clients` in the Compose environment, or set it to `configs/oidc/clients` when running from the repository root. The server loads these files at startup.

| File | Fields |
| --- | --- |
| `oidc/clients/desktop.yml` | Required. Set `client_id` and optionally `id_token_ttl` (default `24h`). Desktop uses the built-in loopback callback policy. |
| `oidc/clients/bot-gateway-web.yml` | Optional. Set `enabled: true`, `client_id`, the exact `redirect_uri`, and `session_status_token_file`. The optional `id_token_ttl` defaults to `36h`. |

The shipped web registration has `enabled: false` so a Desktop-only deployment can use the sample directory as shipped. To migrate a deployment with the web client enabled, copy its registered client ID and callback into the YAML and set `enabled: true` before switching. The server resolves a relative `session_status_token_file` from the web YAML's directory. The shipped path points to `secrets/gateway-session-status.key`.

Set `BOT_MODEL_TOKEN_FILE` to enable Transit Hub token issuance for Cloud Bots. Mount the same dedicated random service credential in the issuer and Gateway. It must contain 32 to 4096 visible ASCII characters and be distinct from the web session status credential.

The Gateway verifies the Bot and resolves its owner from its database. It calls `POST /api/auth/bot-model-token` over HTTPS with the service credential and JSON fields `bot_id` and `sub`. The issuer verifies that the official account is active and returns a five-minute RS256 token with the owner as `sub`, the signed Bot UUID, a single shared service audience (default `zenmind-services`, see [branding and compatibility](../README.md#branding-and-compatibility)) and scope `models:invoke`. Issuance works independently of website sessions.

Use duration strings such as `24h` for `id_token_ttl`. The duration must be a positive whole number of seconds.

With `OIDC_CLIENT_CONFIG_DIR` set, the YAML files are the source for client registration and ID token lifetimes. With it unset, the server uses the existing OIDC environment variables. Recreate the Compose container when changing `.env`, and restart the service after editing the mounted YAML files.

The default container path for the Desktop SSO JWT private key is:

```dotenv
SSO_JWT_PRIVATE_KEY_FILE=/configs/secrets/zenmind-sso-jwt-private.pem
```
