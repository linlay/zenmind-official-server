# ZenMind Official Server

Go 1.26 backend for the ZenMind official site login flow.

## Features

- MySQL-backed users and sessions
- Google OIDC with server-side State, Nonce, and PKCE verification
- Email verification-code login and verified-email identity linking
- Initial administrator bootstrap from environment variables
- Argon2id for member passwords, bcrypt for existing local credentials
- 24-hour Secure, HttpOnly, SameSite=Lax, host-only cookie sessions
- Desktop authorization code with PKCE, rotating refresh tokens and multi-service JWTs
- Same-origin Market gateway with 90-second Market-only JWTs
- Temporary Authentik forward-auth bridge for rollback only

## API

- `GET /api/health`
- `POST /api/desktop/errors` and [Desktop error administration](docs/接口.md)
- `GET /api/updates/desktop-latest.json`
- `POST /api/auth/login` for local administrators
- `POST /api/auth/password/login` with email and password
- `POST /api/auth/password/register` or `/api/auth/password/reset` with email, password and code
- `POST /api/auth/password/set` with email, password and code, or `/api/auth/password/change` with email, password and currentPassword. Both require a session and CSRF token.
- `POST /api/auth/email-code/start`
- `POST /api/auth/email-code/verify`
- `GET /api/auth/google/start`
- `GET /api/auth/google/callback`
- `GET /.well-known/openid-configuration` and `GET /oauth2/jwks`
- `GET /oauth2/authorize`, `POST /oauth2/token` and `POST /oauth2/revoke`
- `GET /api/auth/sso/session`
- `GET /api/auth/csrf`
- `GET /api/auth/me`
- `POST /oauth2/token` handles code redemption, refresh and authorized token exchange according to each [client policy](configs/README.md#oidc-clients).
- `POST /api/auth/session-status` with a service credential for session-bound web clients
- `GET /api/userinfo`
- `GET /api/auth/avatar/{version}`
- `POST /api/auth/logout`
- `/api/market/*`
- `GET /api/downloads/stats`
- `POST /api/downloads/events`

## Member passwords

Use the existing credential table. No schema migration is needed. New passwords take 9–128 Unicode code points with at least two of uppercase letters, lowercase letters, decimal digits and punctuation (including ASCII symbols). Use the matching `purpose` on email-code/start (`register`, `set`, `reset` or the default `login`). Only the latest code for a mailbox is valid. Registration signs in immediately. Reset requires signing in again.

The profile uses `user.hasPassword` from /api/auth/me. Password operations normally require one enabled member per normalized email. If two enabled members share an email, only a Google or email-code member with a verified email-code identity matching that mailbox can manage passwords, and only when the other member is an Authentik account without linked identities or local credentials. Linking new identities still requires an unambiguous email. Administrators must use local login. Password updates invalidate existing sessions, pending desktop SSO tickets and refresh grants. Already issued standalone access tokens may remain valid until expiry.

## Branding and compatibility

Set `BRAND_NAME` in the deployment environment to change the email sender name, verification and password messages, startup log and avatar proxy User-Agent. Restart the process after changing environment variables (recreate the Compose container). Existing installations inherit defaults embedded from [brand.yaml](internal/config/brand.yaml) at build time. Overriding them via environment variables requires no rebuild.

- Changing the display name leaves cookies, identity headers, token audiences, database names, service addresses and release paths unchanged.
- Keep `COOKIE_NAME` stable for existing sessions. Coordinate changes to `SSO_HEADER_PREFIX` with nginx. Only the active prefix authenticates bridge requests. The Market proxy removes identity and bridge headers for both the original and active prefixes.
- `SSO_JWT_AUDIENCES` sets Desktop audiences. With one audience, UserInfo uses it as the shared service audience. Each offline exchange has its own explicit audience in YAML. With several, set `SSO_SERVICE_AUDIENCE` to one listed value, or include the original shared audience to retain the default. Market has its own audience. The Web OIDC UserInfo audience remains issuer + `/api/userinfo`.
- SMTP requires explicit `SMTP_USERNAME` and `SMTP_PASSWORD`. The sender address defaults to the username. Set `SMTP_FROM` if they differ. Deployments relying on the former built-in email address must supply it before rollout.
- Use `MYSQL_USER`, `MYSQL_DATABASE`, `MARKET_SERVER_URL`, and the release CLI's `SQLITE_DB_PATH` and `RELEASE_ROOT` for deployment overrides. Changing the database name also requires provisioning the matching database.

## Environment

Copy `.env.example` and provide production values before deployment.

```bash
cp .env.example .env
```

Configuration and runtime files are split by responsibility:

- `.env` is the main local and deployment configuration entrypoint; it is not committed.
- `configs/` stores OIDC client registrations and deployment-provided key files.
- `data/` stores runtime data only, such as the SQLite site data store and WAL files.

Required values:

- `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_DATABASE`, `MYSQL_USER`, `MYSQL_PASSWORD`
- `INIT_ADMIN_EMAIL`, `INIT_ADMIN_PASSWORD`
- `COOKIE_NAME`, `COOKIE_SECURE`, `SESSION_TTL`
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URL`
- `SSO_BRIDGE_TOKEN` matching the website nginx bridge token only while the Authentik rollback bridge remains enabled
- `OIDC_CLIENT_CONFIG_DIR` pointing to the directory of YAML client registrations
- `DESKTOP_SSO_PROVIDER`, defaulting to `first_party`
- `DESKTOP_SSO_TICKET_TTL`, defaulting to `2m`
- `SSO_JWT_PRIVATE_KEY_FILE` or `SSO_JWT_PRIVATE_KEY_PEM`, plus explicit `SSO_JWT_ISSUER`, for Desktop and Market gateway JWT signing. The default file path is `/configs/secrets/zenmind-sso-jwt-private.pem` in the container.
- `SSO_JWT_AUDIENCES` defaults to `zenmind-services`. `SSO_JWT_TTL` sets the Desktop business JWT lifetime and defaults to `12h`. `SSO_JWT_KEY_ID` defaults to `default`.
- `MARKET_SERVER_URL`, `MARKET_JWT_AUDIENCE=market`, and `MARKET_JWT_TTL=90s`
- `TRUSTED_PROXY_CIDRS`, restricted to the deployment Docker network such as `172.20.0.0/16`
- `AUTH_SUCCESS_URL`, `AUTH_FAILURE_URL`
- `AUTH_PUBLIC_ORIGIN` for absolute public API URLs such as the authenticated avatar endpoint
- `AVATAR_PROXY_ENABLED`, `AVATAR_UPSTREAM_ORIGINS`, and `AVATAR_CACHE_DIR`; production
  serves provider avatars through the authenticated `/api/auth/avatar/{version}` route
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`
- `SQLITE_DB_PATH` for the local SQLite site data store, defaulting to `/data/data.sqlite` in the container

### OIDC client registration

Set `OIDC_CLIENT_CONFIG_DIR=/configs/oidc/clients` in Compose or `OIDC_CLIENT_CONFIG_DIR=configs/oidc/clients` when running from this directory. Each enabled YAML file declares a `client_id`, a `client_type` (`native` or `web`) and its policy. Keep at least one native registration enabled. Add or change a client by editing its YAML and restarting the server. Already signed tokens retain their original expiry.

**Upgrade requirement.** [Migrate all registrations](configs/README.md#upgrading-existing-installations) before upgrading. Environment-only registration and the old model grant endpoints have been removed. Users with unbound offline grants must sign in again.

Desktop signs in through the system browser using authorization code and S256 PKCE. Registering the Desktop client retires the old Desktop ticket routes. Ship the website proxy, API and Desktop configuration together. Desktop requests `openid profile email` by default. The token endpoint returns a client-audience ID token, the resource-audience business JWT, and a refresh token on both authorization-code exchange and refresh. The current website account and configured subject format are reused. Refresh credentials are stored as hashes in MySQL, scoped to the client ID, and rotated on use using `SESSION_TTL`. Replay revokes the grant family. Desktop logout revokes that family and leaves the system browser session available.

All clients use the published authorization, token and JWKS endpoints. The web application requests `openid` with S256 PKCE, state and nonce. Its ID token carries the web client audience, the existing account subject and a website session ID. With only openid, the five-minute access token permits a subject-only UserInfo lookup. Gateway registrations that allow and request the additional email scope receive email and a boolean email_verified from UserInfo. Verification requires a matching verified identity for the current unique mailbox. Existing client YAML must include email in allowed_scopes before upgrading Gateway. The web application receives a refresh token on authorization-code exchange and replaces it with the new one after each successful `grant_type=refresh_token` request. Web refresh requires the original website session to remain active. The optional discovery field `session_status_endpoint` advertises the service-authenticated JSON endpoint that accepts `sub` and `sid` and returns `active` for that website session.

Consumers verify the RS256 signature with the official public PEM and check the issuer, expiration and shared audience. For a rolling migration, first append `zenmind-services` to the issuer’s existing audiences. After outstanding tokens expire and all consumers accept the shared audience, set the issuer to that single value.

Desktop and Market gateway JWTs use `sub` as the stable account identifier. The default `SSO_JWT_SUBJECT_FORMAT=legacy` emits `user:<id>`. With `SSO_JWT_SUBJECT_FORMAT=uuid`, the issuer emits a random UUID v4 persisted for that account in `auth_user_subject`. Key rotation, profile changes, and new login sessions preserve the UUID.

`GET /api/userinfo` accepts an official Bearer JWT with the configured shared service audience and `profile` scope. It returns the token's `sub` and the current enabled account's `name`, `email`, and `picture`. UUID, `user:<id>`, and legacy numeric-string subjects resolve to the same account. Clients can use the same Bearer token to retrieve a proxied `picture` URL on the official site.

General Desktop identity JWTs omit `email`, `name`, and `picture`. Consumers that need profile data can call `GET /api/userinfo` with the issued token. General identity JWTs also omit `role` for ordinary users. Consumers must treat an absent role as unprivileged. The native client reads profile data from UserInfo. The short-lived Market gateway JWT retains its existing claims.

For the UUID rollout, deploy the schema with legacy issuance still active. Run `/app/zenmind-subjectmap` in the deployed server's environment after the schema is ready. The command assigns missing UUIDs and writes a CSV containing only `public_sub` and `legacy_sub`. Store it as a private deployment artifact and use it to seed consumer account aliases. Market's existing IDs use the numeric part of `legacy_sub`. Coordinate the final export with the issuer cutover so every account that could have legacy consumer data is included. Verify account continuity in each consumer, then enable UUID issuance. Legacy-format tokens remain readable for their original lifetime.

Optional values:

- `GOOGLE_DESKTOP_CLIENT_ID` when the desktop app uses a separate Google OAuth client id

Avatar proxy downloads are restricted to the exact HTTPS origins in
`AVATAR_UPSTREAM_ORIGINS`. Cached files are stored under `AVATAR_CACHE_DIR`
(`/data/avatars` by default); the raw provider URL remains server-side and
authenticated user responses expose only the `AUTH_PUBLIC_ORIGIN` avatar URL.
`GET /api/auth/avatar/{version}` requires the current website session Cookie;
accounts without an avatar URL continue to receive an empty `avatarUrl`.

The Google web client must register the exact callback configured by
`GOOGLE_REDIRECT_URL`; production uses
`https://www.zenmind.cc/api/auth/google/callback`.

For Gmail delivery, set `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_USERNAME=sender@example.com`, `SMTP_FROM=sender@example.com`, and use a Google App Password as `SMTP_PASSWORD`. Do not use the normal Google account password.

Compose only deploys the Go server. MySQL is expected to be provided separately; set `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_DATABASE`, `MYSQL_USER`, and `MYSQL_PASSWORD` to the provided database server. The schema initialization script lives in `deploy/mysql/init/01-auth.sql`.

## Development

```bash
go test ./...
go run ./cmd/server
```

## Container

Create the shared deployment network once:

```bash
docker network create zenmind-official-net
```

Run the server container:

```bash
docker compose up --build
```

The `server` service joins `zenmind-official-net` as `zenmind-official-server`. The host port defaults to `8080` and can be overridden with `SERVER_PORT`.
The SQLite site data store is persisted through `./data:/data`, and file-based configuration is mounted read-only through `./configs:/configs:ro`; override the container user with `SERVER_USER` if the host deployment user is not `1000:1000`.

## Installer releases

The public installer catalog is served from `GET /api/installers`. Installer records live in the `installer` table inside the site SQLite database, while download event details and aggregate counts live in `download` and `download_stat`. Release files should live under `/docker/zenmind-releases/desktop/{version}/{fileName}` on the host, which maps to `/install/releases/desktop/{version}/{fileName}` publicly.

Initialize or repair the current macOS record:

```bash
go run ./cmd/releasectl upsert \
  --key mac \
  --version 0.2.4 \
  --source /docker/zenmind-releases/v0.2/ZenMind-0.2.4-arm64.dmg \
  --filename ZenMind-macOS-arm64.dmg
```

Upload and publish a Windows installer:

```bash
scp -p ./ZenMind-0.2.4-x64.exe singapore02:/tmp/ZenMind-0.2.4-x64.exe
ssh singapore02 'cd /docker/zenmind-official-server && go run ./cmd/releasectl upsert --key windows --version 0.2.4 --source /tmp/ZenMind-0.2.4-x64.exe --filename ZenMind-0.2.4-x64.exe'
```

For a standalone image build:

```bash
docker build -t zenmind-official-server .
docker run --env-file .env -p 8080:8080 zenmind-official-server
```

## File-based update feeds and Admin

`UPDATES_DIR` sets the directory of public JSON files (default `/data/updates` in
containers). Compose already mounts `./data:/data`, so the host directory is
`./data/updates` relative to the server deployment directory.

```text
data/updates/
  desktop-latest.json
  desktop-beta.json
  .disabled/               # Disabled files, not public
  .admin/                  # Private descriptions and Admin history
```

For example, on a server deployed at `/docker/zenmind-official-server`, put a file
at `/docker/zenmind-official-server/data/updates/desktop-latest.json`. It becomes
available at `/api/updates/desktop-latest.json` immediately. No database registration,
Admin action or restart is required. Replace files using temporary files and rename
so clients cannot read a partially copied file. Remove a public file to return 404.
Only regular files with lowercase letters/numbers/hyphens ending in `.json` are
exposed; nested paths, symlinks and directory listings are not served. Valid JSON
up to 256 KiB is returned verbatim with `application/json` and `Cache-Control:
no-store`; malformed/oversized files return 503. Public access does not depend on
Admin metadata or database state, and permits future JSON document schemas.

Admin maintains Desktop v1 manifests in the same directory. Saving replaces a
file atomically; disabling moves the content into `.disabled/`, enabling puts it
back in the public directory. Directly added Desktop manifests appear in Admin.
Descriptions and history are private sidecar files in `.admin/` and never make a
missing public file accessible. Admin retains its last-20-history view and restore
workflow. Manual filesystem changes are not automatically recorded as revisions.

Admin APIs require an enabled administrator Cookie session:

- `GET /api/admin/updates`: list files and metadata.
- `GET /api/admin/updates/{name}`: current file and metadata.
- `GET /api/admin/updates/{name}/history`: latest 20 Admin revisions.
- `PUT /api/admin/updates/{name}`: save `{description, enabled, revision, etag,
  manifest}` with a valid session `X-CSRF-Token` and Origin. Echo revision and etag
  from the loaded file; new files use revision zero and no etag. Stale editors
  receive 409, including when a file was manually replaced after loading.

On the first start, existing SQLite feeds are exported to the directory along
with ALL history and descriptions. Existing files are never overwritten. SQLite
records remain intact. `.admin/.sqlite-exported` prevents repeated export: deleting
an exported file will not resurrect it on restart. Keep the entire updates
directory, including hidden files, when backing up or migrating a deployment.

Use one backend writer instance and coordinate manual publishing with Admin;
external filesystem writes cannot participate in the Admin process lock. The
public file and history sidecar are separate atomic replacements, not a single
transaction. If a filesystem error interrupts saving, inspect the public file and
reload before retrying. Public serving always reflects the file actually present.

Desktop manifests use schemaVersion/productId/version/publishedAt/
releaseNotes/artifacts with HTTPS URLs, byte sizes and SHA-256. macOS uses ZIP;
Windows uses EXE. The Admin validates this schema; Desktop validates downloaded
content and signatures. Upload signed installers separately. No releasectl command
is added. The existing `/api/installers` catalog is unchanged.

Test and production feeds are isolated by their configured URLs/domains. Manifests accept valid SemVer prereleases; the production publishing workflow owns release selection.

### Desktop login-session proof

Desktop SSO JWTs omit the website login session creation time. Deploy the Tunnel Hub and update Desktop before removing the claim at issuance.

## Desktop 异常监控

官网直接处理[异常接口 v1](docs/接口.md)，使用现有管理员会话和单实例进程。默认关闭。启用前先在测试环境完成以下配置。

1. 将 `DESKTOP_ERRORS_ENABLED` 设为 `true`，确认官网容器用户能在已有数据卷创建独立文件 `DESKTOP_ERRORS_DB_PATH=/data/desktop-errors.sqlite`。不要指向安装包与下载统计库、静态目录或共享网络文件系统。SQLite 打开失败时官网仍启动，异常接口返回 503。修复路径或权限后重新部署官网服务。
2. 如需源码定位，把可信构建归档按[私有目录格式](internal/errormaps/README.md)放入网站和构建上下文之外的宿主机目录。Compose 使用 `DESKTOP_ERROR_MAPS_HOST_DIR` 指定该目录，只读挂载到容器的 `/private-error-maps`。将 `DESKTOP_ERROR_MAPS_DIR` 设为此容器路径，留空即关闭定位。映射缺失或损坏时保留打包位置。不要让静态资源或安装包下载服务访问这些文件。
3. 网关沿用官网 API 上游，限制允许的 Host，并保留外部域名和端口。只在 `TRUSTED_PROXY_CIDRS` 中信任真实网关，由它覆盖 `X-Real-IP` 和 `X-Forwarded-Proto`。公网仅开放 HTTPS。关闭异常路径的访问日志、请求正文采样、缓存及重定向。匿名接收路径移除 Cookie 和 Authorization，管理路径保留会话、Origin 和防跨站令牌。不要开放后端直连。
4. 用合成事件核对接收、重复提交、筛选、状态和映射，确认登录、下载与更新清单仍可用，再分环境启用客户端地址。客户端需用户主动授权。紧急停收可先在网关阻断匿名 POST。关闭服务端开关会同时停用查询和状态更新，回滚时保留数据库和私有映射。

在本仓库用 Go 1.26 运行下列离线回归。依赖应已缓存，测试仅使用进程内请求、合成会话和临时目录。

```sh
GOPROXY=off go test -mod=readonly -count=1 -race ./internal/desktoperrors ./internal/errormaps
GOPROXY=off go test -mod=readonly -count=1 -race -run 'Test(DesktopErrors|DesktopErrorConfiguration|OptionalDesktopErrorStore|AdminNamedUpdates)' ./internal/auth ./internal/config ./cmd/server
```
