=== AccuWeaver MCP Auth ===
Requires at least: 6.5
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 0.2.1
License: MIT

Companion plugin for the WordPress MCP server's IndieAuth login. Requires the IndieAuth plugin (5.1.0 or later).

== Description ==

* Serves the MCP server's client document at /wp-json/accuweaver-mcp/v1/client. That URL is the OAuth client_id. It lists the loopback redirect URI http://127.0.0.1:53682/callback.
* Sets the default token lifetime to 4 hours (14400 s) when the IndieAuth option `indieauth_expires_in` has never been saved. Change it in Settings > IndieAuth or with `wp option update indieauth_expires_in <seconds>`. Values are clamped to 300 to 1209600 seconds. 0 is not allowed, because IndieAuth issues no refresh token then. The refresh token lives for the lifetime plus 300 s and rotates on use, so the lifetime is also the idle timeout of the MCP login.
* Grants MCP clients only (not other IndieAuth clients) the capabilities the MCP tools need beyond the IndieAuth scopes: list_users (read scope); manage_categories (create, update or delete scope); create_users, edit_users, promote_users, delete_users only with the opt-in `users` scope, which is not in the MCP server's default scope (so a default login cannot create or promote administrators; add `users` to WP_OAUTH_SCOPE to enable the user tools). No page or comment-moderation caps are granted. The client document is served with Cache-Control: no-store and uses the request host only if it is the home or site host or listed in the accuweaver_mcp_client_ids option; other hosts get the canonical URL.
* On WordPress logout, deletes the user's access tokens, refresh tokens and unused authorization codes issued to MCP clients. Other IndieAuth clients keep their tokens. A token counts as MCP when its client_id equals this plugin's client URL, or has the same path on any host (the client document echoes the request host), or is listed in the option. MCP clients are this plugin's client URL under every allowed host (home, site and option hosts) plus the option `accuweaver_mcp_client_ids` (comma list) and the filter `accuweaver_mcp_client_ids`.
* Shows an admin notice and does nothing else while IndieAuth is inactive.

* On the IndieAuth approval page, hides IndieAuth's "redirect URL does not match the domain of the client ID" warning and shows "Returns to the MCP server on this computer (127.0.0.1)." instead, only when the client_id is an MCP client and the redirect URI exactly matches one in the client document. It is a login_head stylesheet that restyles the notice (IndieAuth has no template filter). If IndieAuth changes its markup, the warning shows again. Every other client or redirect keeps the warning.
== Follow-ups ==
* Upstream: open a PR to https://github.com/indieweb/wordpress-indieauth so the "redirect URL does not match the domain of the client ID" warning (templates/indieauth-notices.php) is skipped when the redirect_uri is listed in the client's published metadata (redirect_uris of the client document). Then remove the redirect-note stylesheet from this plugin. Not opened yet.
== Changelog ==

= 0.2.1 =
* Declares IndieAuth as a required plugin (`Requires Plugins: indieauth`, WordPress 6.5+). WordPress now blocks activating this plugin without IndieAuth and stops IndieAuth being deactivated or deleted while this plugin is active, so the MCP plugin cannot run, or be kept, without IndieAuth. The "IndieAuth missing" admin notice stays as a fallback for older WordPress.
= 0.2.0 =
* Replaces IndieAuth's "redirect URL does not match the domain of the client ID" warning with a neutral note for MCP clients whose redirect URI exactly matches the client document (login_head stylesheet; other clients keep the warning).
* Builds the client document through one function and checks redirect URIs against it.
* Adds a readme follow-up for the upstream IndieAuth change.
* Version is now bumped with `npm run plugin:bump` in the repo and checked in CI.
= 0.1.0 =
Initial release.
