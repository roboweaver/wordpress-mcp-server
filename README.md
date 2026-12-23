[![MseeP.ai Security Assessment Badge](https://mseep.net/pr/prathammanocha-wordpress-mcp-server-badge.png)](https://mseep.ai/app/prathammanocha-wordpress-mcp-server)

# Comprehensive WordPress MCP Server

A Model Context Protocol (MCP) server that lets AI assistants interact with a WordPress site through the WordPress REST API. It provides tools for managing users, posts, comments, and categories, plus a set of Jetpack/WP.com site-stats tools.

> **Breaking change:** Tools no longer accept `siteUrl`, `username`, or `password` parameters. The site URL is supplied via environment variables (see [Server configuration](#server-configuration-environment-variables)), and WordPress now owns the login: the default is OAuth with a browser login (see [Logging in](#logging-in)). Application passwords are a legacy opt-in (`WP_AUTH_METHOD=app-password`). Update your MCP client configuration accordingly.

<a href="https://glama.ai/mcp/servers/@prathammanocha/wordpress-mcp-server">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/@prathammanocha/wordpress-mcp-server/badge" alt="WordPress Server MCP server" />
</a>

## Security model

Credentials and the target site URL are **not** part of the tool surface. The site URL comes from environment variables (or a JSON config file). Credentials are an OAuth bearer token that WordPress issues after you log in on a WordPress page. The token lives in the macOS Keychain and is never passed as a tool parameter, so it never flows through the model context. In addition, the server:

- Enforces `https:` for all requests (plain `http:` is allowed only to loopback addresses, and only when explicitly enabled for local development).
- Blocks requests to private, loopback, link-local, and unique-local IP ranges (SSRF protection), unless explicitly enabled.
- Supports an optional host allowlist.
- Gates destructive operations (deleting users, force-deleting posts, deleting categories) behind an explicit opt-in.
- Does not follow redirects (`maxRedirects: 0`) so the `Authorization` header cannot leak to another host. The `Authorization` header is attached per request, never as a client default.
- Sends OAuth discovery, token and revocation requests only to endpoints with the same origin as `WP_SITE_URL`, validated by the same HTTPS/SSRF policy as every other call.
- Uses PKCE (S256) and a random `state` on every login, and a one-shot listener bound to `127.0.0.1` only.
- Makes no network call at startup (the decision to log in automatically is made from the Keychain only) and never retries in a loop: at most one retry after a 401, then a "login required" error or an automatic login attempt (see [Automatic login](#automatic-login)).
- Returns sanitized errors (HTTP status + a short upstream message only), never URLs with query params, headers, or credentials.

## Prerequisites

- Node.js v20 or higher (the build runs on v18+, but the test toolchain requires v20+)
- A WordPress site with the REST API enabled (default in WordPress 4.7+)
- macOS (the token store is the Keychain, via `/usr/bin/security`)
- The **IndieAuth** plugin (5.1.0 tested) and the [**`accuweaver-mcp-auth`**](https://github.com/roboweaver/accuweaver-mcp-auth) plugin on the WordPress site

## Installation
Install the three pieces in this order: (1) the IndieAuth plugin, (2) the `accuweaver-mcp-auth` plugin, (3) this server. Steps 1 and 2 are WordPress plugins (see [WordPress configuration](#wordpress-configuration)); this section covers step 3.

### With npx (recommended)
Requires Node.js 20+. Nothing is published to the npm registry; npx installs straight from the GitHub release, pinned to an exact version. Your MCP client runs the command for you (see [MCP configuration](#mcp-configuration)); the command is:
```bash
npx -y https://github.com/roboweaver/wordpress-mcp-server/releases/download/v2.0.1/wordpress-mcp-server-2.0.1.tgz
```

> **Warning: never run `npx wordpress-mcp-server` or `npm i wordpress-mcp-server`.** The npm registry name `wordpress-mcp-server` belongs to an unrelated third party. Always use the full release URL above.

- The first start downloads the dependencies and is slower; later starts use the npx cache.
- **To update**, change the version in the URL (both places: the `v2.0.1` tag and the `2.0.1` in the file name) to the new release. The URL is the pin.
- Checksums for each release are in `SHA256SUMS` on the [release page](https://github.com/roboweaver/wordpress-mcp-server/releases).
- GUI apps such as Kiro may not inherit your shell `PATH`. If the server does not start, use the absolute path of npx as `command` (for example `/opt/homebrew/bin/npx`, or the output of `which npx`).

### From source (alternative)
```bash
git clone https://github.com/roboweaver/wordpress-mcp-server.git
cd wordpress-mcp-server
npm ci
npm run build
```
Then run `node path/to/wordpress-mcp-server/build/index.js` (see [MCP configuration](#mcp-configuration)).
## WordPress configuration
1. Install and activate the **IndieAuth** plugin (slug `indieauth`, 5.1.0 tested). It is open source and acts as the OAuth 2.0 server with PKCE, refresh tokens and token revocation. No client registration or secret is needed: IndieAuth clients are public and identified by a URL.
2. Install and activate **`accuweaver-mcp-auth`** from [roboweaver/accuweaver-mcp-auth](https://github.com/roboweaver/accuweaver-mcp-auth): download <https://github.com/roboweaver/accuweaver-mcp-auth/releases/latest/download/accuweaver-mcp-auth.zip> and upload it under **Plugins → Add New → Upload Plugin** (choose "Replace current with uploaded" when updating). It requires IndieAuth and does nothing but show an admin notice if IndieAuth is inactive. It:
   - serves the client document at `https://example.com/wp-json/accuweaver-mcp/v1/client`, listing the redirect URI `http://127.0.0.1:53682/callback`;
   - grants the few extra capabilities the MCP tools need (category management, and user management only when the opt-in `users` scope is requested; no page or comment-moderation caps) to tokens issued to the MCP client. The logged-in user's role still bounds them;
   - sets the default token lifetime to 4 hours;
   - revokes the user's MCP tokens when they log out of WordPress.
3. Set `WP_OAUTH_CLIENT_ID` to the client document URL from step 2 (it must be a URL, and IndieAuth must be able to fetch it from the WordPress server).
Authorization is the WordPress user's own: the logged-in user's role limits what the token can do. Log in as a user with the lowest role that covers the tools you use. Content-only workflows work at the **Editor** level; user-management and stats tools need admin-level capabilities. WordPress enforces these limits server-side.
### Token lifetime
The default is **4 hours** (14400 s). IndieAuth's own default is 14 days. A refresh token lives for the access lifetime plus 5 minutes and is replaced on each refresh, so the lifetime is also the idle timeout: after a gap longer than that you must log in again in the browser. Change it in **Settings → IndieAuth**, or with `wp option update indieauth_expires_in <seconds>`. Values are clamped to 300 s to 14 days, and 0 (which would disable refresh tokens) is not allowed.
### Default scope and user-management capabilities
The default `WP_OAUTH_SCOPE` (`read create update delete media`) does **not** grant `create_users`, `edit_users`, `promote_users` or `delete_users`. A prompt-injected model could otherwise create or promote administrators from an admin login. The `create-user`, `update-user` and `delete-user` tools therefore fail with a WordPress permission error by default. To use them, add the opt-in `users` scope (for example `WP_OAUTH_SCOPE="read create update delete media users"`) and log in again. The logged-in user's role still bounds the caps, and `WP_ALLOW_DESTRUCTIVE` still gates delete-user. Reinstall the plugin on each site after updating it.
### Logout revocation scope
When a user logs out of WordPress, the plugin deletes that user's IndieAuth access tokens, refresh tokens and unused authorization codes issued to the MCP client, whichever host name it was issued under (the client document echoes the request host when it is on the allowlist, so matching ignores the host). Tokens of other IndieAuth clients (Micropub apps, for example) are not touched. The client document is served with `Cache-Control: no-store` and uses the request host only if it is the home or site URL host or a host listed in the `accuweaver_mcp_client_ids` option (needed when IndieAuth fetches it by a container host name such as `wordpress` or `wp-web-pod:8090`); any other host gets the canonical URL. To cover more than one MCP client ID, set the option `accuweaver_mcp_client_ids` (comma-separated URLs) or use the `accuweaver_mcp_client_ids` filter.
### Another OAuth/OIDC server
Nothing is specific to IndieAuth except endpoint discovery. Set `WP_OAUTH_AUTHORIZE_URL` and `WP_OAUTH_TOKEN_URL` (and `WP_OAUTH_REVOCATION_URL` for logout) to use another standard authorization-code + PKCE server on the same origin as `WP_SITE_URL`, such as `oauth2-provider` or an OIDC plugin. Set `WP_OAUTH_CLIENT_SECRET` for the first `login` if that server needs a client secret; it is then stored in the Keychain.
## Server configuration (environment variables)
Configuration is read from environment variables. A JSON file referenced by `WP_MCP_CONFIG` may override individual values.

| Variable                 | Required | Default | Description                                                                                 |
| ------------------------ | -------- | ------- | ------------------------------------------------------------------------------------------- |
| `WP_SITE_URL`            | yes      | —       | Base URL of the WordPress site. Must be `https:` unless an insecure-http override is set.    |
| `WP_AUTH_METHOD`         | no       | `oauth` | `oauth` or `app-password` (legacy, explicit opt-in; never auto-detected).                    |
| `WP_OAUTH_CLIENT_ID`     | yes (oauth) | —    | Client ID: the URL of the client document (`<site>/wp-json/accuweaver-mcp/v1/client`).      |
| `WP_OAUTH_REDIRECT_PORT` | no       | `53682` | Fixed loopback port; must match the redirect URI in the client document (checked at login, see below). Integer 1024-65535. |
| `WP_OAUTH_SCOPE`         | no       | `read create update delete media` | Scope requested at login.                                          |
| `WP_OAUTH_AUTHORIZE_URL` | no       | discovered | Authorize endpoint override. Same origin as `WP_SITE_URL`.                                |
| `WP_OAUTH_TOKEN_URL`     | no       | discovered | Token endpoint override. Same origin as `WP_SITE_URL`.                                    |
| `WP_OAUTH_REVOCATION_URL`| no       | discovered | Revocation endpoint override (used by `logout`). Same origin as `WP_SITE_URL`.            |
| `WP_OAUTH_CLIENT_SECRET` | no       | —       | Only for servers that need a client secret. Read only by `login`, then stored in the Keychain. Not needed for IndieAuth. |
| `WP_USERNAME`            | legacy only | —    | Required only with `WP_AUTH_METHOD=app-password`.                                            |
| `WP_APP_PASSWORD`        | legacy only | —    | Required only with `WP_AUTH_METHOD=app-password`. Ignored under `oauth`.                     |
| `WP_OAUTH_AUTO_LOGIN`    | no       | `true`  | Start the browser login automatically when credentials are missing or expired (macOS only). Only the string `false` (case-insensitive) disables it; config file key `oauthAutoLogin`. |
| `WP_ALLOW_INSECURE_HTTP` | no       | `false` | Allow `http:` to loopback hosts only (local development). Non-loopback `http:` is rejected.  |
| `WP_ALLOW_PRIVATE_HOSTS` | no       | `false` | Allow private / loopback / link-local / unique-local IP targets (SSRF protection off).       |
| `WP_ALLOW_DESTRUCTIVE`   | no       | `false` | Allow destructive tools: `delete-user`, `delete-post` (force), `delete-category`. Independent of the auth method. |
| `WP_ALLOWED_HOSTS`       | no       | —       | Comma-separated host allowlist. When set, only these hosts may be targeted.                  |
| `WP_MCP_LOG_FILE`        | no       | `~/.wordpress-mcp/server.log` | Path of the server log file. `off` (also `false`, `none`, `0`) disables the file; stderr output stays. See [Server log](#server-log). |
| `WP_MCP_CONFIG`          | no       | —       | Path to a JSON config file whose values override the environment (`authMethod`, `oauthClientId`, `oauthAuthorizeUrl`, `oauthTokenUrl`, `oauthRevocationUrl`, `oauthScope`, `oauthRedirectPort` also work there). |

Boolean toggles are truthy only for the string `true` (case-insensitive); any other value is treated as `false`. The exception is `WP_OAUTH_AUTO_LOGIN`, which is on unless set to `false`. The server fails fast on startup (exit 1) if a required variable is missing or invalid; error messages name the missing keys but never their values.

> **Note:** Connecting to a loopback `http:` WordPress instance for local development requires **both** `WP_ALLOW_INSECURE_HTTP=true` and `WP_ALLOW_PRIVATE_HOSTS=true`, since a loopback address is also a private range.

## Server log

The server writes every diagnostic line (auto-login reasons, `Login tool failed: ...`, the one-time `MCP client elicitation capability: ...` line) to stderr and to a log file, because MCP clients such as Kiro do not show server stderr in their own MCP log. Default file: `~/.wordpress-mcp/server.log`, one file shared by all server processes. Each line is `<ISO timestamp> pid=<pid> site=<origin> <message>`, so you can filter by site. Set `WP_MCP_LOG_FILE` to another path, or to `off` to disable the file.

- The directory is created `0700` and the file `0600`. Lines are appended one per write, so several servers can share the file.
- At 5 MB the file is renamed to `server.log.1` (replacing the previous one) and a new file starts, so the log holds at most about 10 MB.
- All lines pass one sanitizer: URLs (including the authorization URL), bearer tokens, `token=`/`code=`/`state=`/secret values and long token-like strings are replaced, and only messages are logged, never response bodies. Logging failures are ignored and nothing is written to stdout, which is reserved for MCP.
- The `login` and `logout` commands still print to your terminal (the login command prints the authorize URL there) and do not write the log file.
- Tool replies that point to the log name this file path (or stderr when the file is disabled).

## Logging in
The server can start the browser login itself (see [Automatic login](#automatic-login)). You can also run the `login` command in a terminal at any time; it ignores the cooldown described below:
```bash
WP_SITE_URL=https://example.com \
WP_OAUTH_CLIENT_ID=https://example.com/wp-json/accuweaver-mcp/v1/client \
  npx -y https://github.com/roboweaver/wordpress-mcp-server/releases/download/v2.0.1/wordpress-mcp-server-2.0.1.tgz login
```
From a source checkout, use `node path/to/wordpress-mcp-server/build/index.js login` instead. The messages the server prints show the form that matches how it was started.
The command discovers the authorization server (see below), prints the WordPress authorize URL to stderr and opens it in your browser (use `--no-browser` to skip opening). You log in on the WordPress page and approve the request, and WordPress redirects to `http://127.0.0.1:<port>/callback`, which the command listens on once. The command then exchanges the code (PKCE S256, no client secret), stores the tokens in the Keychain, and exits 0.
Endpoint discovery runs only at `login`, `logout` and refresh, never at startup. Order: explicit `WP_OAUTH_*_URL` overrides, then the `Link: rel="indieauth-metadata"` header of the site home page, then `/.well-known/oauth-authorization-server/wp-json/indieauth/1.0`, then `/.well-known/oauth-authorization-server`, then `/.well-known/openid-configuration`. Redirects are never followed. The metadata must advertise `S256` and every endpoint must be on the `WP_SITE_URL` origin, or the login is refused.

If WordPress is installed in a subdirectory and discovery fails, set `WP_OAUTH_AUTHORIZE_URL` and `WP_OAUTH_TOKEN_URL` (same origin as `WP_SITE_URL`) instead. When `WP_OAUTH_TOKEN_URL` is set, token refresh uses it directly and runs no discovery.

**Client document check.** At login (the `login` command, automatic login and the login tool), before the browser opens, the server fetches the client document at `WP_OAUTH_CLIENT_ID` (same safety rules as other requests: HTTPS unless `WP_ALLOW_INSECURE_HTTP` allows loopback, no redirects, 8 s timeout, 256 KB cap, one request per attempt) and stops with a clear message if its `redirect_uris` does not list `http://127.0.0.1:<WP_OAUTH_REDIRECT_PORT>/callback`. If `WP_OAUTH_CLIENT_ID` is not fetchable under those rules (for example a container-internal host name such as `http://wordpress/...`), or the document cannot be fetched or read, the check is skipped, the login continues and a line is written to the server log, because WordPress checks the same document at approval. There is no check at startup. Loaded tokens are cached in memory for 5 seconds, so a login or logout from another process is noticed within that time.
If the port is busy the command exits with "another login may be in progress or the port is in use". There is no random-port fallback, because the client document lists one redirect URI.
When a tool call finds no usable token and automatic login is off, disabled by a logout, or cannot run, it returns "Not logged in to WordPress, or the login expired. Run: npx -y <release URL> login" (or `node ... login` from source). There is no retry loop and no startup probe. After you log in, tool calls work without restarting the server. An expired access token or a 401 triggers at most one refresh using the stored refresh token. If the server rejects the refresh token (400/401 `invalid_grant`, for example because it was revoked), the same "login required" message appears and later calls make no network request until a new token is stored. Temporary failures (timeout, DNS, 5xx, discovery) return a normal "try again" error and do not latch. If a rotated token cannot be saved to the Keychain, it is kept in memory for the running server and a warning is written to the server log. Refresh runs under a cross-process lock that contains a unique owner token; a process waits up to 45 s for the lock and then returns a "busy, try again" error (shorter than a typical 60 s MCP client timeout; the holder's refresh, which can take about 60 s, still completes for the next call), and locks older than 2 minutes are removed through a claim file, so after a crash refreshes can fail for up to 2 minutes. If an access token is rejected and the refresh fails temporarily, the next call tries the refresh again instead of asking you to log in. Each Keychain call times out after 10 s with a message to unlock the Keychain. A wrong or missing `state` on the login callback gets a 400 and the login keeps waiting until it times out. WordPress REST requests time out after 30 s and responses over 20 MB are rejected.
### Automatic login
On macOS the server starts the login itself, so Reconnect in your MCP client takes you to the WordPress approval page. Set `WP_OAUTH_AUTO_LOGIN=false` to turn this off. Stdout stays reserved for MCP; everything is logged to stderr and the [server log](#server-log), and no reply contains the login URL.

- **Triggers.** (1) At startup, in the background (it never delays `initialize`), when the Keychain has no tokens, or the access token is expired and there is no refresh token, or the access token expired more than 10 minutes ago on a site using default IndieAuth discovery (no `WP_OAUTH_*_URL` overrides; IndieAuth refresh tokens die about 5 minutes after the access token). The startup decision reads only the Keychain. (2) When a tool call finds no usable credentials or the refresh token is rejected.
- **Tool calls never wait for you.** They return within 15 s: "A WordPress login page was opened in your browser. Approve it, then retry this request." After you approve, the next call works without restarting the server.
- **Single flight.** The fixed loopback port 53682 is the guard: the one process that binds it opens the browser, the others report that another login is in progress. If the port is shared by a login for another site, that login is reported as in progress too.
- **Cooldown.** One automatic launch per site every 120 s, across processes. Reconnecting again inside that window opens nothing; run the `login` command to retry immediately.
- **Logout marker.** `logout` (the command or the `logout` tool) writes a marker in `~/.wordpress-mcp` and removes the launch record, so the 120 s cooldown does not hold back the next start. While the marker exists, tool calls in running servers start no login. The next server start (a Reconnect, disable/enable or restart in your MCP client) removes the marker and opens the browser login by itself, once, as a [switch-user](#switch-user) login, so you do not have to call the `login` tool. If `WP_OAUTH_AUTO_LOGIN=false` or the platform is not macOS, the marker stays. A successful `login` also removes it. Tool replies say why no login page opened: you logged out with `logout`, automatic login is off (`WP_OAUTH_AUTO_LOGIN=false`), the platform is not macOS, a login is already pending, no browser could be opened, or one started a moment ago.
- **`login` tool.** Opens the browser login on request (the model is told to call it only when you ask to log in or a tool reported that login is required). It returns within 15 s without waiting for you, uses the same port 53682 guard (parallel servers open at most one browser), clears the logout marker after a successful login, and ignores the 120 s cooldown but not a 10 s minimum gap between launches. If you are already logged in it says so and opens nothing; it also opens a login without `force` when the server rejected the stored token (a 401 with no working refresh, or a revoked refresh token). The optional `force` argument logs in again. The optional `switchUser` argument signs in as a different user (see [Switch user](#switch-user)). It never returns the login URL. If a start fails, a one-line reason (message only) is written to the server log.
  - **Overriding a logout, auto-login off, `force`, or `switchUser`.** In these cases the server asks you to confirm through MCP form elicitation and opens nothing unless you accept (declined, cancelled, or no answer in 60 s means no login page). Kiro declares form elicitation (confirmed in the server log). **The server fails closed:** a client that does not declare form elicitation (none, or URL-only) cannot be asked, so the login is not started; the reply tells the model not to retry and tells you to run the `login` command yourself (`npx -y <release URL> login`, or `node <path>/build/index.js login` from source). When a logout or `WP_OAUTH_AUTO_LOGIN=false` blocks a request, the reply tells the model to ask you whether to sign in again rather than to call `login`.
  - **`WP_MCP_LOGIN_NO_CONFIRM=true` (opt-in, off by default).** Lets the tool open the login without confirmation when the client cannot ask. Risk: a prompt-injected model can then open a WordPress approval tab on your Mac after you logged out. It cannot approve it, receive the URL, or obtain a token. Leave it unset unless your client has no elicitation and you accept that.
  - **Confirmation log.** The outcome is written to the server log: asked, accepted, declined, cancelled, timed out, failed, or unavailable (blocked). No URLs or secrets.
- **No GUI.** With `SSH_CONNECTION`, `SSH_CLIENT` or `SSH_TTY` set, or when `open` fails, no browser is opened and the reply tells you to run the `login` command. The listener stays on port 53682 until it times out (5 minutes) or the server exits, so a terminal `login` reports "port busy" until then.
- **URL elicitation fallback.** If no browser could be opened and the MCP client declared URL-mode elicitation support, the server asks the client to show the login URL (20 s timeout, errors ignored). Clients without support get only the normal reply.
- **Cleanup.** A pending login is cancelled when the client closes stdin.
- Only `https:` URLs (or `http:` with `WP_ALLOW_INSECURE_HTTP`) on the site's own origin are ever opened. Other platforms and `app-password` mode never auto-login.

### Switch user
A browser that is still signed in to WordPress as user A would otherwise approve the MCP login as A without asking. To sign in as someone else, call the `login` tool with `switchUser: true`, or run the `login` command with `--switch-user`. The browser is sent to `<WP_SITE_URL>/wp-login.php?action=logout&redirect_to=<authorize URL>`. WordPress shows "Do you really want to log out?"; confirm it, sign in as the other user, then approve the MCP request. The WordPress logout also revokes the previous user's MCP tokens (see [Logout revocation scope](#logout-revocation-scope)), and after the new login succeeds the stored previous tokens are revoked as well (best effort). A failed login leaves the stored tokens untouched. The tool always asks you to confirm and fails closed like `force`.

The server does not send `prompt=login` or `max_age=0`, because the IndieAuth plugin and accuweaver-mcp-auth ignore them and the request would only look safer than it is. Side effect: you are signed out of WordPress in that browser. The URL stays on the site origin. This flow is covered by unit tests for the URL; try it once by hand on your site.
### Logging out
```bash
npx -y https://github.com/roboweaver/wordpress-mcp-server/releases/download/v2.0.1/wordpress-mcp-server-2.0.1.tgz logout
```
From a source checkout: `node path/to/wordpress-mcp-server/build/index.js logout`.

The `logout` MCP tool does the same: it asks you to confirm when the client can ask (declined or cancelled changes nothing; a client that cannot ask proceeds, because logging out only reduces access), cancels a login still waiting in the browser, revokes the tokens, removes the Keychain entry, writes the logout marker, clears the launch record and drops cached tokens. The reply says whether the tokens were revoked or removed locally only. The confirmation is shown at most once per 60 s, like the `login` tool's. A login still waiting in another server process or in the terminal is not cancelled, but it stores nothing: `logout` records the time in `~/.wordpress-mcp`, and a login that started earlier checks it before and after the code exchange, revokes any tokens it was issued and fails with "you logged out after this login started". If the Keychain cannot be read, `logout` keeps the marker (so no login starts), says the logout is incomplete and tells you to run the CLI `logout` from a terminal. After it, the browser login opens by itself on the next reconnect or restart.
`logout` also writes the logout marker that suppresses tool-triggered automatic login until the server next starts. It revokes the refresh token and then the access token at the server's revocation endpoint (RFC 7009), then always removes the Keychain entry. If the server has no revocation endpoint or the call fails, it says the tokens were removed locally only and exits 1. It never prints tokens. Logging out of WordPress in the browser also revokes the MCP tokens (see [Logout revocation scope](#logout-revocation-scope)).
### Token storage
Tokens are stored in the macOS Keychain under service `wordpress-mcp-oauth`, account = the site origin (`https://example.com`). A client secret, if one is used, is stored under the account `https://example.com#client-secret`. Writes go through `security -i` on stdin, so secrets never appear in process arguments. `logout` removes the token entry. Logging in again overwrites the stored token without revoking the earlier one; run `logout` first if you want that.
### Open points (your decision)
- **Legacy app-password provider.** It is kept as an explicit opt-in (`WP_AUTH_METHOD=app-password`). Remove it if you never want it; the OAuth path does not depend on it.
- **Automatic login.** On by default. Set `WP_OAUTH_AUTO_LOGIN=false` if you prefer to always run `login` yourself.
- **Not yet tested here:** HTTPS sites and Wordfence on a live site (see the end-to-end results file for what was run).
## MCP configuration
Add the server to your MCP settings. No credential goes in `env`; log in once with the `login` command above (and use `logout` when done):
```json
{
  "mcpServers": {
    "wordpress": {
      "command": "npx",
      "args": ["-y", "https://github.com/roboweaver/wordpress-mcp-server/releases/download/v2.0.1/wordpress-mcp-server-2.0.1.tgz"],
      "env": {
        "WP_SITE_URL": "https://example.com",
        "WP_OAUTH_CLIENT_ID": "https://example.com/wp-json/accuweaver-mcp/v1/client"
      }
    }
  }
}
```
If Kiro or another GUI app cannot find `npx`, set `"command"` to its absolute path (for example `/opt/homebrew/bin/npx`, or the output of `which npx`).

From a source checkout, use `"command": "node"` and `"args": ["path/to/wordpress-mcp-server/build/index.js"]` with the same `env`.

## Available tools

A failed WordPress call is returned as a tool error (`isError: true`) with a short message. A 403, or a list that WordPress empties for your token (for example `get-users` with `context=edit` without the opt-in `users` scope, where WordPress answers 200 with `[]` and `X-WP-Total` above 0), is reported as a permission error rather than "No ... found". A genuinely empty list still says "No ... found".

Tools take only domain parameters (such as `postId`, `perPage`, `userId`). Site URL and credentials come from configuration, not from tool arguments.

### Login
| Tool    | Description                                                                                          |
| ------- | ---------------------------------------------------------------------------------------------------- |
| `login` | Open the WordPress login page in your browser (optional `force` to log in again, optional `switchUser` to sign in as a different user). Only on request. |
| `logout` | Revoke the stored tokens at the server and remove them from the Keychain. Only on request; may ask you to confirm. |

### User management
| Tool          | Description                                                        |
| ------------- | ------------------------------------------------------------------ |
| `get-users`   | Get a list of users with advanced filtering options.               |
| `get-user`    | Get a specific user by ID.                                         |
| `create-user` | Create a new WordPress user.                                       |
| `update-user` | Update an existing WordPress user.                                 |
| `delete-user` | Delete a WordPress user. *(requires `WP_ALLOW_DESTRUCTIVE=true`)*   |

### Post management
| Tool          | Description                                                                       |
| ------------- | --------------------------------------------------------------------------------- |
| `list-posts`  | Get a list of posts with comprehensive filtering options.                         |
| `get-post`    | Get a specific post by ID.                                                        |
| `create-post` | Create a new WordPress post.                                                      |
| `update-post` | Update an existing WordPress post.                                                |
| `delete-post` | Delete a post (move to trash). Permanent `force` deletion requires `WP_ALLOW_DESTRUCTIVE=true`. |

### Comment management
| Tool             | Description                              |
| ---------------- | ---------------------------------------- |
| `get-comments`   | Get a list of comments from the site.    |
| `create-comment` | Create a new comment on a post.          |

### Category management
| Tool              | Description                                                              |
| ----------------- | ------------------------------------------------------------------------ |
| `list-categories` | Get a list of categories with filtering options.                         |
| `get-category`    | Get a specific category by ID.                                           |
| `create-category` | Create a new WordPress category.                                         |
| `update-category` | Update an existing WordPress category.                                   |
| `delete-category` | Delete a WordPress category. *(requires `WP_ALLOW_DESTRUCTIVE=true`)*     |

### Site stats (Jetpack / WP.com)
These tools require a Jetpack-connected site and elevated privileges.

| Tool                    | Description                                                       |
| ----------------------- | ---------------------------------------------------------------- |
| `get-stats-highlights`  | Highlight metrics for the last seven days.                       |
| `get-stats-summary`     | Summarized views, visitors, likes, and comments.                 |
| `get-top-posts`         | Top posts and pages by views.                                    |
| `get-referrers`         | Site referrers.                                                  |
| `get-country-views`     | Views by country.                                                |
| `get-post-stats`        | Views for a specific post.                                       |
| `get-site-stats`        | Comprehensive site stats.                                        |
| `report-referrer-spam`  | Report a referrer as spam.                                       |
| `remove-referrer-spam`  | Unreport a referrer as spam.                                     |
| `get-clicks`            | Outbound clicks.                                                 |
| `get-search-terms`      | Search terms used to find the site.                              |
| `get-streak-stats`      | Calendar-heatmap stats showing publishing activity.              |

## Security considerations

- Use HTTPS for your WordPress site (enforced by default).
- Log in as a dedicated, least-privilege WordPress user. Never put a password, token, or client secret in the MCP configuration.
- Keep `WP_ALLOW_DESTRUCTIVE`, `WP_ALLOW_INSECURE_HTTP`, and `WP_ALLOW_PRIVATE_HOSTS` off unless you specifically need them.
- Use `WP_ALLOWED_HOSTS` to pin the server to known hosts.
- Keep the token lifetime short (default 4 hours) and run `logout` when you stop working. If you use the legacy app-password method, rotate Application Passwords periodically.
- Known limitation (DNS rebinding, #17): the SSRF guard validates the resolved addresses before each request but does not pin them for the connection, so DNS rebinding is not fully prevented. The risk is limited: the server only talks to the configured site's origin, and HTTPS with certificate checks is required by default. `WP_ALLOW_INSECURE_HTTP` and `WP_ALLOW_PRIVATE_HOSTS` are meant only for local testing.

## Development

```bash
npm run build   # compile TypeScript to build/
npm test        # run the vitest unit tests
npm run dev     # watch mode (recompile on change)
```

To check the switch-user URL against a real WordPress without credentials, run `WP_LIVE_SITE_URL=http://localhost:8089 npm test`: it confirms WordPress shows its logout confirmation and keeps the authorize URL in `redirect_to`. Signing in as the other user and approving still has to be tried by hand.

Unit tests cover target validation / SSRF guard (`validateTarget`), configuration loading (`loadConfig`), the Keychain store, the OAuth helpers (PKCE, token requests, loopback listener), the auth providers, the request client, and the `login` and `logout` commands and endpoint discovery.

## Plugin versioning and release

The plugin is versioned and released in [roboweaver/accuweaver-mcp-auth](https://github.com/roboweaver/accuweaver-mcp-auth); see its README.

## Releasing the server
Set `version` in `package.json`, merge, then push a tag `vX.Y.Z` that matches it. The Release workflow builds and tests, packs the package with `npm pack`, smoke-tests it with `npx -y` and an MCP initialize request, then publishes `wordpress-mcp-server-X.Y.Z.tgz`, a version-less `wordpress-mcp-server.tgz`, and `SHA256SUMS`. It fails if the tag and `package.json` version differ.
## License

This project is licensed under the ISC License.

## Contributing

Contributions are welcome. Please fork the repository, create a feature branch, run `npm run build` and `npm test`, and submit a pull request.
