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
	function wp_parse_url( $u ) { return parse_url( $u ); }
	function untrailingslashit( $s ) { return rtrim( $s, '/' ); }
	function get_option( $k, $d = false ) { return $GLOBALS['opts'][ $k ] ?? $d; }
	function apply_filters( $t, $v ) { return $v; }
	function __( $s ) { return $s; }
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
	$caps = M\allowed_caps( array( 'edit_posts' ), array( 'read', 'create', 'update', 'delete' ) );
	foreach ( array( 'list_users', 'manage_categories', 'create_users', 'delete_users', 'edit_posts' ) as $c ) {
		check( "MCP client gets $c", in_array( $c, $caps, true ) );
	}
	foreach ( array( 'edit_pages', 'publish_pages', 'delete_pages', 'moderate_comments' ) as $c ) {
		check( "MCP client does not get $c", ! in_array( $c, $caps, true ) );
	}
	check( 'read scope only: no delete_users', ! in_array( 'delete_users', M\allowed_caps( array(), array( 'read' ) ), true ) );
	$GLOBALS['current'] = 'https://micropub.example.org/';
	check( 'other client unchanged', M\allowed_caps( array( 'edit_posts' ), array( 'read', 'delete' ) ) === array( 'edit_posts' ) );
	$GLOBALS['current'] = 'https://evil.example.org/wp-json/accuweaver-mcp/v1/client';
	check( 'other host gets no caps', M\allowed_caps( array(), array( 'read', 'delete' ) ) === array() );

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
	exit( $fail ? 1 : 0 );
}
