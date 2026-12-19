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
- Sends the OAuth token request only to endpoints with the same origin as `WP_SITE_URL`, validated by the same HTTPS/SSRF policy as every other call.
- Uses PKCE (S256) and a random `state` on every login, and a one-shot listener bound to `127.0.0.1` only.
- Makes no network call at startup and never retries in a loop: at most one retry after a 401, then a "login required" error.
- Returns sanitized errors (HTTP status + a short upstream message only), never URLs with query params, headers, or credentials.

## Prerequisites

- Node.js v20 or higher (the build runs on v18+, but the test toolchain requires v20+)
- A WordPress site with the REST API enabled (default in WordPress 4.7+)
- macOS (the token store is the Keychain, via `/usr/bin/security`)
- The **WP OAuth Server** plugin (`oauth2-provider`, free tier) on the WordPress site

## Installation

1. Clone this repository:
   ```bash
   git clone [repository-url]
   cd wordpress-mcp-server
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
   In CI, prefer `npm ci` for a reproducible install from the lockfile.
3. Build the server:
   ```bash
   npm run build
   ```

## WordPress configuration
1. Install and activate **WP OAuth Server** (plugin slug `oauth2-provider`, free tier tested at 4.5.3). No licence is needed.
2. In **OAuth Server → Settings**, enable the server and the **Authorization Code** grant. Save, then save **Settings → Permalinks** once so `/oauth/*` routes work.
3. In **OAuth Server → Clients**, add one client:
   - Grant type: Authorization Code.
   - Redirect URI: `http://127.0.0.1:53682/callback` (the port is fixed; the plugin rejects any other redirect URI). Use your own port if 53682 is taken, and set `WP_OAUTH_REDIRECT_PORT` to match.
   - Scope: leave empty (the free tier has only `basic`).
4. Note the client ID and client secret. The free tier has no public clients, so the token request needs the secret.

Authorization is the WordPress user's own: the logged-in user's role limits what the token can do. Log in as a user with the lowest role that covers the tools you use. Content-only workflows work at the **Editor** level; the `create-user` / `update-user` / `delete-user` tools and the stats tools need admin-level capabilities. WordPress enforces these limits server-side.

The `miniOrange` OAuth server plugin was evaluated and does not work for this flow.

## Server configuration (environment variables)
Configuration is read from environment variables. A JSON file referenced by `WP_MCP_CONFIG` may override individual values.

| Variable                 | Required | Default | Description                                                                                 |
| ------------------------ | -------- | ------- | ------------------------------------------------------------------------------------------- |
| `WP_SITE_URL`            | yes      | —       | Base URL of the WordPress site. Must be `https:` unless an insecure-http override is set.    |
| `WP_AUTH_METHOD`         | no       | `oauth` | `oauth` or `app-password` (legacy, explicit opt-in; never auto-detected).                    |
| `WP_OAUTH_CLIENT_ID`     | yes (oauth) | —    | OAuth client ID (not secret).                                                                |
| `WP_OAUTH_REDIRECT_PORT` | no       | `53682` | Fixed loopback port; must match the registered redirect URI. Integer 1024-65535.             |
| `WP_OAUTH_AUTHORIZE_URL` | no       | `<site>/oauth/authorize/` | Authorize endpoint. Must have the same origin as `WP_SITE_URL`.            |
| `WP_OAUTH_TOKEN_URL`     | no       | `<site>/oauth/token/` | Token endpoint. Must have the same origin as `WP_SITE_URL`.                    |
| `WP_OAUTH_CLIENT_SECRET` | login only | —     | Read only by `login`, for the first login. It is then stored in the Keychain; the server never reads it from the environment. |
| `WP_USERNAME`            | legacy only | —    | Required only with `WP_AUTH_METHOD=app-password`.                                            |
| `WP_APP_PASSWORD`        | legacy only | —    | Required only with `WP_AUTH_METHOD=app-password`. Ignored under `oauth`.                     |
| `WP_ALLOW_INSECURE_HTTP` | no       | `false` | Allow `http:` to loopback hosts only (local development). Non-loopback `http:` is rejected.  |
| `WP_ALLOW_PRIVATE_HOSTS` | no       | `false` | Allow private / loopback / link-local / unique-local IP targets (SSRF protection off).       |
| `WP_ALLOW_DESTRUCTIVE`   | no       | `false` | Allow destructive tools: `delete-user`, `delete-post` (force), `delete-category`. Independent of the auth method. |
| `WP_ALLOWED_HOSTS`       | no       | —       | Comma-separated host allowlist. When set, only these hosts may be targeted.                  |
| `WP_MCP_CONFIG`          | no       | —       | Path to a JSON config file whose values override the environment (`authMethod`, `oauthClientId`, `oauthAuthorizeUrl`, `oauthTokenUrl`, `oauthRedirectPort` also work there). |

Boolean toggles are truthy only for the string `true` (case-insensitive); any other value is treated as `false`. The server fails fast on startup (exit 1) if a required variable is missing or invalid; error messages name the missing keys but never their values.

> **Note:** Connecting to a loopback `http:` WordPress instance for local development requires **both** `WP_ALLOW_INSECURE_HTTP=true` and `WP_ALLOW_PRIVATE_HOSTS=true`, since a loopback address is also a private range.

## Logging in
The MCP server never opens a browser. Stdout is the MCP channel, and the MCP host starts several server processes at once, so login is a separate command you run in a terminal:

```bash
WP_SITE_URL=https://example.com WP_OAUTH_CLIENT_ID=<client id> \
  node path/to/wordpress-mcp-server/build/index.js login
```

The command prompts for the client secret (hidden) on the first run, or reads `WP_OAUTH_CLIENT_SECRET`. It prints the WordPress authorize URL to stderr and opens it in your browser (use `--no-browser` to skip opening). You log in on the WordPress page, and WordPress redirects to `http://127.0.0.1:<port>/callback`, which the command listens on once. The command then exchanges the code (PKCE S256), stores the tokens in the Keychain, and exits 0.

If the port is busy the command exits with "another login may be in progress or the port is in use". There is no random-port fallback, because the plugin accepts only the registered redirect URI.

When a tool call finds no usable token it returns "Not logged in to WordPress, or the login expired. Run: node ... login". Nothing else happens: no browser, no retry loop, no startup probe. After you log in again, tool calls work without restarting the server. A 401 from WordPress triggers at most one retry (only if a refresh token exists); otherwise the same "login required" message appears, and later calls make no network request until a new token is stored.

### Token storage
Tokens are stored in the macOS Keychain under service `wordpress-mcp-oauth`, account = the site origin (`https://example.com`). The client secret uses the account `https://example.com#client-secret`. Writes go through `security -i` on stdin, so secrets never appear in process arguments. To log out:

```bash
security delete-generic-password -s wordpress-mcp-oauth -a "https://example.com"
security delete-generic-password -s wordpress-mcp-oauth -a "https://example.com#client-secret"
```

Logging in again overwrites the stored token. It does not revoke the earlier one.

### Open points (your decision)
- **Token lifetime and no refresh.** On the free tier the access token lasts 3600 seconds (observed locally: `expires_in` 3600). The plugin issues a refresh token but refuses the refresh grant (HTTP 400), so you must run `login` again about every hour. The server tries one refresh when a stored refresh token exists, treats a refusal as "login required", and does not retry it. Pro is said to add working refresh, public clients, and longer lifetimes; that is a purchase decision and nothing here buys or enters a licence.
- **Legacy app-password provider.** It is kept as an explicit opt-in (`WP_AUTH_METHOD=app-password`). Remove it if you never want it; the OAuth path does not depend on it.
- **Login inside a tool call.** Not done. A tool call returns "login required" instead of opening a browser.
- **Not tested:** HTTPS sites, Wordfence, and `Authorization` header pass-through on accuweaver.com / dev.accuweaver.com. The plugin is not installed there, and the end-to-end test ran only against a local WordPress at `http://localhost:8089`. Refresh was covered by unit tests with a fake token server only.

## MCP configuration
Add the server to your MCP settings. No credential goes in `env`; log in once with the `login` command above:

```json
{
  "mcpServers": {
    "wordpress": {
      "command": "node",
      "args": ["path/to/wordpress-mcp-server/build/index.js"],
      "env": {
        "WP_SITE_URL": "https://example.com",
        "WP_OAUTH_CLIENT_ID": "your-oauth-client-id"
      }
    }
  }
}
```

## Available tools

Tools take only domain parameters (such as `postId`, `perPage`, `userId`). Site URL and credentials come from configuration, not from tool arguments.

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
- Revoke unused OAuth clients and tokens in WordPress. If you use the legacy app-password method, rotate Application Passwords periodically.

## Development

```bash
npm run build   # compile TypeScript to build/
npm test        # run the vitest unit tests
npm run dev     # watch mode (recompile on change)
```

Unit tests cover target validation / SSRF guard (`validateTarget`), configuration loading (`loadConfig`), the Keychain store, the OAuth helpers (PKCE, token requests, loopback listener), the auth providers, the request client, and the `login` command.

## License

This project is licensed under the ISC License.

## Contributing

Contributions are welcome. Please fork the repository, create a feature branch, run `npm run build` and `npm test`, and submit a pull request.
