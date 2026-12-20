=== AccuWeaver MCP Auth ===
Requires at least: 6.4
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 0.1.0
License: MIT

Companion plugin for the WordPress MCP server's IndieAuth login. Requires the IndieAuth plugin (5.1.0 or later).

== Description ==

* Serves the MCP server's client document at /wp-json/accuweaver-mcp/v1/client. That URL is the OAuth client_id. It lists the loopback redirect URI http://127.0.0.1:53682/callback.
* Sets the default token lifetime to 4 hours (14400 s) when the IndieAuth option `indieauth_expires_in` has never been saved. Change it in Settings > IndieAuth or with `wp option update indieauth_expires_in <seconds>`. Values are clamped to 300 to 1209600 seconds. 0 is not allowed, because IndieAuth issues no refresh token then. The refresh token lives for the lifetime plus 300 s and rotates on use, so the lifetime is also the idle timeout of the MCP login.
* Grants MCP clients only (not other IndieAuth clients) the capabilities the MCP tools need beyond the IndieAuth scopes: list_users (read scope); manage_categories (create, update or delete scope); create_users, edit_users, promote_users (create or update scope); delete_users (delete scope). No page or comment-moderation caps are granted. The user-admin caps are part of the default scope and accepted as such: the user's role still limits them, and the server's destructive switch still gates delete-user. Use a narrower WP_OAUTH_SCOPE (for example `read`) to leave them out.
* On WordPress logout, deletes the user's access tokens, refresh tokens and unused authorization codes issued to MCP clients. Other IndieAuth clients keep their tokens. A token counts as MCP when its client_id equals this plugin's client URL, or has the same path on any host (the client document echoes the request host), or is listed in the option. MCP clients are this plugin's client URL plus the option `accuweaver_mcp_client_ids` (comma list) and the filter `accuweaver_mcp_client_ids`.
* Shows an admin notice and does nothing else while IndieAuth is inactive.

== Changelog ==

= 0.1.0 =
Initial release.
