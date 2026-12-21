<?php
/**
 * Standalone checks, no WordPress needed: `php wordpress-plugin/accuweaver-mcp-auth/tests/run.php`.
 * WordPress and IndieAuth functions are stubbed. Exits 1 on failure.
 */
namespace {
	define( 'ABSPATH', __DIR__ );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'WEEK_IN_SECONDS', 604800 );
	$GLOBALS['opts']     = array();
	$GLOBALS['current']  = '';
	function add_action() {}
	function add_filter() {}
	function register_activation_hook() {}
	function rest_url( $p = '' ) { return 'https://example.com/wp-json/' . $p; }
	function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
	function untrailingslashit( $s ) { return rtrim( $s, '/' ); }
	function home_url( $p = '' ) { return 'https://example.com/'; }
	function site_url( $p = '' ) { return $GLOBALS['site'] ?? 'https://example.com'; }
	function sanitize_text_field( $s ) { return $s; }
	function wp_unslash( $s ) { return $s; }
	function get_option( $k, $d = false ) { return $GLOBALS['opts'][ $k ] ?? $d; }
	function apply_filters( $t, $v ) { return $v; }
	function __( $s ) { return $s; }
	function esc_url_raw( $s ) { return $s; }
}
namespace {
	class WP_REST_Response {
		public $headers;
		public $data;
		public function __construct( $d = null, $s = 200, $h = array() ) { $this->data = $d; $this->headers = $h; }
	}
}
namespace IndieAuth {
	class IndieAuth {}
	function indieauth_get_client_id() { return $GLOBALS['current']; }
}
namespace IndieAuth\Token {
	class User {
		public static $data = array();
		public static $destroyed = array();
		public $prefix;
		public function __construct( $prefix, $uid ) { $this->prefix = $prefix; }
		public function get_all() { return self::$data[ $this->prefix ] ?? array(); }
		public function destroy( $k ) { self::$destroyed[] = $this->prefix . $k; }
	}
}
namespace {
	require dirname( __DIR__ ) . '/accuweaver-mcp-auth.php';
	use AccuWeaver\McpAuth as M;
	$fail = 0;
	function check( $name, $ok ) { global $fail; echo ( $ok ? 'ok   ' : 'FAIL ' ) . $name . "\n"; if ( ! $ok ) { $fail++; } }

	// Lifetime clamp.
	check( 'clamp 0 -> default', M\clamp_lifetime( 0 ) === 14400 );
	check( 'clamp junk -> default', M\clamp_lifetime( 'abc' ) === 14400 );
	check( 'clamp 60 -> 300', M\clamp_lifetime( 60 ) === 300 );
	check( 'clamp 99999999 -> 1209600', M\clamp_lifetime( 99999999 ) === 1209600 );
	check( 'clamp 3600 unchanged', M\clamp_lifetime( 3600 ) === 3600 );

	// Capabilities.
	$mcp = 'https://example.com/wp-json/accuweaver-mcp/v1/client';
	$GLOBALS['current'] = $mcp;
	$caps = M\allowed_caps( array( 'edit_posts' ), array( 'read', 'create', 'update', 'delete', 'media' ) );
	foreach ( array( 'list_users', 'manage_categories', 'edit_posts' ) as $c ) {
		check( "MCP client gets $c", in_array( $c, $caps, true ) );
	}
	foreach ( array( 'create_users', 'edit_users', 'promote_users', 'delete_users', 'edit_pages', 'publish_pages', 'delete_pages', 'moderate_comments' ) as $c ) {
		check( "default scope: MCP client does not get $c", ! in_array( $c, $caps, true ) );
	}
	$caps = M\allowed_caps( array(), array( 'read', 'users' ) );
	foreach ( array( 'create_users', 'edit_users', 'promote_users', 'delete_users' ) as $c ) {
		check( "users scope grants $c", in_array( $c, $caps, true ) );
	}
	$GLOBALS['current'] = 'https://micropub.example.org/';
	check( 'other client unchanged', M\allowed_caps( array( 'edit_posts' ), array( 'read', 'delete' ) ) === array( 'edit_posts' ) );
	$GLOBALS['current'] = 'https://evil.example.org/wp-json/accuweaver-mcp/v1/client';
	check( 'other host gets no caps', M\allowed_caps( array(), array( 'read', 'delete' ) ) === array() );

	// Client document host allowlist.
	$GLOBALS['opts']['accuweaver_mcp_client_ids'] = 'http://wp-web-pod:8090/wp-json/accuweaver-mcp/v1/client, http://wordpress/wp-json/accuweaver-mcp/v1/client';
	$canon = 'https://example.com/wp-json/accuweaver-mcp/v1/client';
	$_SERVER['HTTP_HOST'] = 'example.com';
	check( 'home host used', M\requested_client_url() === $canon );
	$_SERVER['HTTP_HOST'] = 'wp-web-pod:8090';
	check( 'option host with port allowed', M\requested_client_url() === 'https://wp-web-pod:8090/wp-json/accuweaver-mcp/v1/client' );
	$_SERVER['HTTP_HOST'] = 'wordpress';
	check( 'option host without port allowed', M\requested_client_url() === 'https://wordpress/wp-json/accuweaver-mcp/v1/client' );
	$_SERVER['HTTP_HOST'] = 'evil.example.org';
	check( 'forged host falls back to canonical', M\requested_client_url() === $canon );
	$_SERVER['HTTP_HOST'] = 'wordpress:9999';
	check( 'allowed host on another port falls back', M\requested_client_url() === $canon );
	$_SERVER['HTTP_HOST'] = 'evil.example.org/x';
	check( 'malformed host falls back', M\requested_client_url() === $canon );
	$_SERVER['HTTP_HOST'] = 'EXAMPLE.com';
	check( 'host compare is case-insensitive', M\requested_client_url() === $canon );
	unset( $_SERVER['HTTP_HOST'] );
	check( 'no host falls back', M\requested_client_url() === $canon );
	$GLOBALS['opts']['accuweaver_mcp_client_ids'] = '';
	// A host that only site_url() knows still gets caps.
	$GLOBALS['site']    = 'https://site.example.com';
	$GLOBALS['current'] = 'https://site.example.com/wp-json/accuweaver-mcp/v1/client';
	check( 'site_url host is an MCP client', M\is_mcp_client( $GLOBALS['current'] ) );
	check( 'site_url host gets caps', M\allowed_caps( array(), array( 'read', 'delete' ) ) !== array() );
	unset( $GLOBALS['site'] );
	$resp = M\client_document();
	check( 'client document is no-store', ( $resp->headers['Cache-Control'] ?? '' ) === 'no-store' && ( $resp->headers['Vary'] ?? '' ) === 'Host' );
	// Revocation scope.
	foreach ( array( '_indieauth_token_', '_indieauth_refresh_', '_indieauth_code_' ) as $p ) {
		IndieAuth\Token\User::$data[ $p ] = array(
			'a' => array( 'client_id' => $mcp ),
			'b' => array( 'client_id' => 'https://www.example.com/wp-json/accuweaver-mcp/v1/client' ),
			'c' => array( 'client_id' => 'https://micropub.example.org/' ),
			'd' => array( 'client_id' => 'https://example.com/other/wp-json/accuweaver-mcp/v1/client' ),
		);
	}
	M\revoke_on_logout( 5 );
	$d = IndieAuth\Token\User::$destroyed;
	check( 'revokes MCP token', in_array( '_indieauth_token_a', $d, true ) );
	check( 'revokes MCP token under another host', in_array( '_indieauth_token_b', $d, true ) );
	check( 'revokes refresh and code too', in_array( '_indieauth_refresh_a', $d, true ) && in_array( '_indieauth_code_b', $d, true ) );
	check( 'keeps other client token', ! in_array( '_indieauth_token_c', $d, true ) );
	check( 'keeps different path', ! in_array( '_indieauth_token_d', $d, true ) );
	// Redirect warning note.
	$redir = 'http://127.0.0.1:53682/callback';
	check( 'note: MCP client + published redirect', M\is_published_redirect( $mcp, $redir ) );
	check( 'note: trailing-slash client id', M\is_published_redirect( $mcp . '/', $redir ) );
	check( 'note: other redirect port is not published', ! M\is_published_redirect( $mcp, 'http://127.0.0.1:1/callback' ) );
	check( 'note: other redirect path is not published', ! M\is_published_redirect( $mcp, 'http://127.0.0.1:53682/callback/x' ) );
	check( 'note: other redirect host is not published', ! M\is_published_redirect( $mcp, 'http://evil.example.org:53682/callback' ) );
	check( 'note: other client keeps warning', ! M\is_published_redirect( 'https://micropub.example.org/', $redir ) );
	check( 'note: empty or non-string redirect keeps warning', ! M\is_published_redirect( $mcp, '' ) && ! M\is_published_redirect( $mcp, null ) && ! M\is_published_redirect( $mcp, array( $redir ) ) );
	$css = M\redirect_note_css( $mcp, $redir );
	check( 'note css shows neutral note', false !== strpos( $css, 'Returns to the MCP server on this computer (127.0.0.1).' ) && false !== strpos( $css, 'display:none' ) );
	check( 'note css empty for non-match', '' === M\redirect_note_css( $mcp, 'http://evil.example.org/' ) );
	check( 'css_string escapes quotes, backslashes and tags', false === strpbrk( M\css_string( '"</style>\\' ), '"<>/' ) );
	exit( $fail ? 1 : 0 );
}
