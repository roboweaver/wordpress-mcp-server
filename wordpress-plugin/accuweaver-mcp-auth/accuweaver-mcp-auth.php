<?php
/**
 * Plugin Name:       AccuWeaver MCP Auth
 * Description:       Companion for the WordPress MCP server login via IndieAuth: serves the MCP client document, sets a short default token lifetime, grants the extra capabilities the MCP tools need, and revokes the MCP tokens when the user logs out of WordPress.
 * Version:           0.2.1
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Requires Plugins:  indieauth
 * License:           MIT
 * Text Domain:       accuweaver-mcp-auth
 *
 * @package AccuWeaverMcpAuth
 */

namespace AccuWeaver\McpAuth;

use IndieAuth\Token\User as Token_User;

defined( 'ABSPATH' ) || exit;

const REST_NAMESPACE   = 'accuweaver-mcp/v1';
const REST_ROUTE       = '/client';
const DEFAULT_LIFETIME = 4 * HOUR_IN_SECONDS;
const MIN_LIFETIME     = 5 * MINUTE_IN_SECONDS;
const MAX_LIFETIME     = 2 * WEEK_IN_SECONDS;
const USER_ADMIN_SCOPE = 'users';
const REDIRECT_URI     = 'http://127.0.0.1:53682/callback';

/**
 * Whether the IndieAuth plugin is loaded.
 *
 * @return bool
 */
function indieauth_active() {
	return class_exists( 'IndieAuth\IndieAuth' ) && class_exists( 'IndieAuth\Token\User' );
}

/**
 * URL of the client document. This is the OAuth client_id of the MCP server.
 *
 * @return string
 */
function client_url() {
	return rest_url( trim( REST_NAMESPACE . REST_ROUTE, '/' ) );
}

/**
 * Hosts (host[:port], lower case) the client document may be served under: the home and site URLs and the hosts of
 * the accuweaver_mcp_client_ids option, for container host names such as `wordpress` or `wp-web-pod:8090`.
 *
 * @return string[]
 */
function allowed_client_hosts() {
	$urls = array( home_url(), site_url() );
	$opt  = get_option( 'accuweaver_mcp_client_ids', '' );
	if ( is_string( $opt ) && '' !== $opt ) {
		$urls = array_merge( $urls, explode( ',', $opt ) );
	}
	$hosts = array();
	foreach ( $urls as $url ) {
		$parts = wp_parse_url( trim( (string) $url ) );
		if ( is_array( $parts ) && ! empty( $parts['host'] ) ) {
			$hosts[] = strtolower( $parts['host'] ) . ( isset( $parts['port'] ) ? ':' . $parts['port'] : '' );
		}
	}
	return array_values( array_unique( $hosts ) );
}
/**
 * The client document URL as the requester reached it. IndieAuth requires the client_id in the document to equal
 * the URL it was fetched from, so the request host is used, but only when it is on the allowlist. Anything else
 * (a forged Host header) gets the canonical URL.
 *
 * @return string
 */
function requested_client_url() {
	$url  = client_url();
	$host = isset( $_SERVER['HTTP_HOST'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) ) : '';
	if ( '' === $host || ! preg_match( '/^[a-z0-9.\-]+(:[0-9]{1,5})?$/', $host ) || ! in_array( $host, allowed_client_hosts(), true ) ) {
		return $url;
	}
	$parts = wp_parse_url( $url );
	if ( empty( $parts['scheme'] ) ) {
		return $url;
	}
	return $parts['scheme'] . '://' . $host . ( $parts['path'] ?? '' ) . ( isset( $parts['query'] ) ? '?' . $parts['query'] : '' );
}
/**
 * Admin notice shown while IndieAuth is missing. The plugin registers nothing else in that case.
 */
function missing_indieauth_notice() {
	if ( ! current_user_can( 'activate_plugins' ) ) {
		return;
	}
	echo '<div class="notice notice-warning"><p>'
		. esc_html__( 'AccuWeaver MCP Auth needs the IndieAuth plugin to be installed and active. It does nothing until then.', 'accuweaver-mcp-auth' )
		. '</p></div>';
}

/**
 * Bootstrap once all plugins are loaded.
 */
function boot() {
	if ( ! indieauth_active() ) {
		add_action( 'admin_notices', __NAMESPACE__ . '\missing_indieauth_notice' );
		add_action( 'network_admin_notices', __NAMESPACE__ . '\missing_indieauth_notice' );
		return;
	}
	add_action( 'rest_api_init', __NAMESPACE__ . '\register_routes' );
	add_filter( 'default_option_indieauth_expires_in', __NAMESPACE__ . '\default_lifetime' );
	add_filter( 'option_indieauth_expires_in', __NAMESPACE__ . '\clamp_lifetime' );
	add_filter( 'indieauth_allowed_caps', __NAMESPACE__ . '\allowed_caps', 10, 2 );
	add_action( 'wp_logout', __NAMESPACE__ . '\revoke_on_logout', 10, 1 );
	add_action( 'login_head', __NAMESPACE__ . '\redirect_note_styles' );
}
add_action( 'plugins_loaded', __NAMESPACE__ . '\boot' );

/**
 * Seed the lifetime option on activation, only if it has never been saved.
 */
function activate() {
	if ( false === get_option( 'indieauth_expires_in', false ) ) {
		add_option( 'indieauth_expires_in', DEFAULT_LIFETIME );
	}
}
register_activation_hook( __FILE__, __NAMESPACE__ . '\activate' );

/**
 * Default lifetime when the option has never been saved.
 *
 * @return int
 */
function default_lifetime() {
	return DEFAULT_LIFETIME;
}

/**
 * Clamp the lifetime. IndieAuth issues no refresh token for 0, so 0 and junk fall back to the default.
 *
 * @param mixed $value Stored option value.
 * @return int
 */
function clamp_lifetime( $value ) {
	$value = (int) $value;
	if ( $value <= 0 ) {
		return DEFAULT_LIFETIME;
	}
	return max( MIN_LIFETIME, min( MAX_LIFETIME, $value ) );
}

/**
 * Register the public client document route.
 */
function register_routes() {
	register_rest_route(
		REST_NAMESPACE,
		REST_ROUTE,
		array(
			'methods'             => \WP_REST_Server::READABLE,
			'callback'            => __NAMESPACE__ . '\client_document',
			'permission_callback' => '__return_true',
		)
	);
}

/**
 * Client document served at the client_id URL.
 *
 * @return \WP_REST_Response
 */
function client_document() {
	return new \WP_REST_Response(
		build_client_document(),
		200,
		array(
			'Content-Type'  => 'application/json',
			'Cache-Control' => 'no-store',
			'Vary'          => 'Host',
		)
	);
}
/**
 * The client document data, after the accuweaver_mcp_client_document filter.
 *
 * @return array
 */
function build_client_document() {
	$document = array(
		'client_id'     => requested_client_url(),
		'client_name'   => 'WordPress MCP server',
		'client_uri'    => home_url( '/' ),
		'redirect_uris' => array( REDIRECT_URI ),
	);
	/**
	 * Filters the client document.
	 *
	 * @param array $document Client document.
	 */
	return apply_filters( 'accuweaver_mcp_client_document', $document );
}

/**
 * Client IDs treated as the MCP server: this plugin's own URL under every allowed host, the option (comma list)
 * and the filter.
 *
 * @return string[]
 */
function mcp_client_ids() {
	$ids = array( client_url() );
	// The client document is served under every allowed host, so each of them is an MCP client id.
	$parts = wp_parse_url( client_url() );
	if ( is_array( $parts ) && ! empty( $parts['scheme'] ) ) {
		foreach ( allowed_client_hosts() as $host ) {
			$ids[] = $parts['scheme'] . '://' . $host . ( $parts['path'] ?? '' ) . ( isset( $parts['query'] ) ? '?' . $parts['query'] : '' );
		}
	}
	$opt = get_option( 'accuweaver_mcp_client_ids', '' );
	if ( is_string( $opt ) && '' !== $opt ) {
		$ids = array_merge( $ids, explode( ',', $opt ) );
	}
	/**
	 * Filters the client IDs treated as the MCP server.
	 *
	 * @param string[] $ids Client IDs.
	 */
	$ids = apply_filters( 'accuweaver_mcp_client_ids', $ids );
	return array_values( array_filter( array_map( __NAMESPACE__ . '\normalize_client_id', (array) $ids ) ) );
}

/**
 * Normalize a client ID for comparison.
 *
 * @param mixed $id Client ID.
 * @return string
 */
function normalize_client_id( $id ) {
	return is_string( $id ) ? untrailingslashit( trim( $id ) ) : '';
}

/**
 * Whether a client ID is an MCP client.
 *
 * @param mixed $client_id Client ID.
 * @return bool
 */
function is_mcp_client( $client_id ) {
	$client_id = normalize_client_id( $client_id );
	return '' !== $client_id && in_array( $client_id, mcp_client_ids(), true );
}
/**
 * Path and query of a URL, without scheme and host.
 *
 * @param string $url URL.
 * @return string
 */
function document_path( $url ) {
	$parts = wp_parse_url( $url );
	if ( ! is_array( $parts ) || empty( $parts['path'] ) ) {
		return '';
	}
	return untrailingslashit( $parts['path'] ) . ( isset( $parts['query'] ) ? '?' . $parts['query'] : '' );
}
/**
 * Whether a stored client ID is an MCP client, ignoring the host. The client document echoes the request host,
 * so tokens issued under another host name (www vs apex, origin vs CDN) carry a different client_id. Used only
 * to revoke tokens on logout, never to grant capabilities.
 *
 * @param mixed $client_id Client ID.
 * @return bool
 */
function is_mcp_client_any_host( $client_id ) {
	if ( is_mcp_client( $client_id ) ) {
		return true;
	}
	$client_id = normalize_client_id( $client_id );
	return '' !== $client_id && document_path( $client_id ) === document_path( client_url() );
}

/**
 * Capabilities the MCP tools need that no IndieAuth scope grants. Each group needs one of the listed
 * scopes on the token. The user's real role still limits them.
 *
 * Only what the tools in src/index.ts use: users (list, create, update, delete) and categories. Posts and
 * comments need no extra caps. The user-management caps (create, edit, promote, delete users) are NOT part of
 * the default scope: they need the opt-in `users` scope (set WP_OAUTH_SCOPE to include it), so a default login
 * cannot be used to create or promote administrators.
 *
 * @return array<int,array{scopes:string[],caps:string[]}>
 */
function cap_groups() {
	return array(
		array(
			'scopes' => array( 'read' ),
			'caps'   => array( 'list_users' ),
		),
		array(
			'scopes' => array( 'create', 'update', 'delete' ),
			'caps'   => array( 'manage_categories' ),
		),
		array(
			'scopes' => array( USER_ADMIN_SCOPE ),
			'caps'   => array( 'create_users', 'edit_users', 'promote_users', 'delete_users' ),
		),
	);
}

/**
 * Filter for indieauth_allowed_caps. Only applies to MCP clients.
 *
 * @param string[] $allowed Allowed caps.
 * @param string[] $scopes  Token scopes.
 * @return string[]
 */
function allowed_caps( $allowed, $scopes ) {
	if ( ! function_exists( 'IndieAuth\indieauth_get_client_id' ) || ! is_mcp_client( \IndieAuth\indieauth_get_client_id() ) ) {
		return $allowed;
	}
	$scopes = (array) $scopes;
	foreach ( cap_groups() as $group ) {
		if ( array_intersect( $group['scopes'], $scopes ) ) {
			$allowed = array_merge( (array) $allowed, $group['caps'] );
		}
	}
	return array_values( array_unique( (array) $allowed ) );
}

/**
 * Delete the user's access tokens, refresh tokens and unused auth codes issued to MCP clients.
 * Tokens of other IndieAuth clients stay.
 *
 * @param int $user_id User being logged out.
 */
function revoke_on_logout( $user_id ) {
	$user_id = (int) $user_id;
	if ( $user_id <= 0 || ! indieauth_active() ) {
		return;
	}
	foreach ( array( '_indieauth_token_', '_indieauth_refresh_', '_indieauth_code_' ) as $prefix ) {
		$store = new Token_User( $prefix, $user_id );
		foreach ( $store->get_all() as $key => $info ) {
			if ( is_array( $info ) && isset( $info['client_id'] ) && is_mcp_client_any_host( $info['client_id'] ) ) {
				$store->destroy( $key );
			}
		}
	}
}

/**
 * Whether an approval request is for an MCP client and returns to a redirect URI its client document publishes.
 * The redirect URI must match one published URI exactly.
 *
 * @param mixed $client_id    client_id of the request.
 * @param mixed $redirect_uri redirect URI of the request.
 * @return bool
 */
function is_published_redirect( $client_id, $redirect_uri ) {
	if ( ! is_string( $redirect_uri ) || '' === $redirect_uri || ! is_mcp_client( $client_id ) ) {
		return false;
	}
	$document = build_client_document();
	$uris     = isset( $document['redirect_uris'] ) ? (array) $document['redirect_uris'] : array();
	return in_array( $redirect_uri, $uris, true );
}
/**
 * Escape a string for use inside a double-quoted CSS string.
 *
 * @param string $text Text.
 * @return string
 */
function css_string( $text ) {
	return preg_replace_callback(
		'/[^A-Za-z0-9 .,()]/',
		static function ( $m ) {
			return '\\' . dechex( ord( $m[0] ) ) . ' ';
		},
		$text
	);
}
/**
 * CSS that replaces IndieAuth's "redirect URL does not match the client ID" warning with a neutral note. IndieAuth
 * has no filter for that template, so the warning is restyled instead of removed. It only applies on the IndieAuth
 * approval page, for an MCP client whose redirect URI the client document publishes. If IndieAuth changes its markup the
 * selector stops matching and the original warning shows again.
 *
 * @param string $client_id    client_id of the request.
 * @param string $redirect_uri redirect URI of the request.
 * @return string CSS, or '' when the warning must stay.
 */
function redirect_note_css( $client_id, $redirect_uri ) {
	if ( ! is_published_redirect( $client_id, $redirect_uri ) ) {
		return '';
	}
	$host = wp_parse_url( $redirect_uri, PHP_URL_HOST );
	$note = sprintf(
		/* translators: %s: host name of the redirect URI, such as 127.0.0.1 */
		__( 'Returns to the MCP server on this computer (%s).', 'accuweaver-mcp-auth' ),
		is_string( $host ) ? $host : ''
	);
	return '.notices > p.notice.redirect > strong{display:none}'
		. '.notices > p.notice.redirect{border-left-color:#72aee6}'
		. '.notices > p.notice.redirect::after{content:"' . css_string( $note ) . '"}';
}
/**
 * login_head callback: print the note CSS on the IndieAuth approval page only.
 */
function redirect_note_styles() {
	// phpcs:disable WordPress.Security.NonceVerification
	if ( ! isset( $_GET['action'], $_GET['client_id'], $_GET['redirect_to'] ) || 'indieauth' !== $_GET['action'] ) {
		return;
	}
	$css = redirect_note_css(
		esc_url_raw( wp_unslash( $_GET['client_id'] ) ),
		wp_unslash( $_GET['redirect_to'] )
	);
	// phpcs:enable
	if ( '' !== $css ) {
		echo '<style id="accuweaver-mcp-redirect-note">' . $css . '</style>'; // phpcs:ignore WordPress.Security.EscapeOutput -- Built from fixed selectors and a CSS-escaped string.
	}
}
