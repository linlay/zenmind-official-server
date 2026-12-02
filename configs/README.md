# Server Configs

This directory stores file-based runtime configuration for the server.

- `secrets/` is for local or deployment-provided key files such as JWT PEM files.
- Keep real private keys, tokens, certificates, and generated secrets out of Git.
- Keep environment variable values in the root `.env`; this directory is for files referenced by `.env`.
- Runtime data such as SQLite databases belongs in `../data/`, not in `configs/`.

The default container path for the Desktop SSO JWT private key is:

```dotenv
SSO_JWT_PRIVATE_KEY_FILE=/configs/secrets/zenmind-sso-jwt-private.pem
```

For interactive Cloud Bot grants, set `OIDC_MODEL_GRANT_TOKEN_FILE` on the server. Generate a dedicated random service credential with at least 32 visible ASCII characters and mount it on both servers, separately from the session status credential. Leave the setting absent to disable issuance. The Gateway checks the signed-in owner's explicit action on their ready Bot and calls `POST /api/auth/bot-model-grant` over HTTPS with this Bearer credential and a JSON body containing `sid`, `sub` and `bot_id`. The issuer resolves the live website session and its stable subject, then returns an RS256 access token with that subject, a signed Bot UUID, sole audience `zenmind-services`, scope `models:invoke` and a five-minute lifetime. For offline consent, the Gateway also supplies a fresh grant UUID and the SHA-256 digest of its random Bot-specific refresh token. The issuer binds the digest to the Bot and owner. The grant has no fixed or idle expiry. The Gateway uses the same service credential for the `/refresh`, `/status` and `/revoke` subpaths. Refresh proves possession of the current token and registers its successor. The Gateway persists that successor encrypted before sending it, so a retry after a lost response proves possession of the successor already registered. Status checks enforce account disablement on cached access tickets. Revocation retires the grant ID permanently. Ordinary web authorization still requests `openid`.
