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

Set `BOT_MODEL_TOKEN_FILE` to enable Transit Hub token issuance for Cloud Bots. Mount the same dedicated random service credential in the issuer and Gateway. It must contain 32 to 4096 visible ASCII characters and be distinct from the web session status credential.

The Gateway verifies the Bot and resolves its owner from its database. It calls `POST /api/auth/bot-model-token` over HTTPS with the service credential and JSON fields `bot_id` and `sub`. The issuer verifies that the official account is active and returns a five-minute RS256 token with the owner as `sub`, the signed Bot UUID, sole audience `zenmind-services` and scope `models:invoke`. Issuance works independently of website sessions.
