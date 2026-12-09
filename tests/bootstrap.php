<?php
/**
 * PHPUnit bootstrap for the wp-env tests container.
 *
 * @package AIWithMeAgentLogin
 */

$aiwm_tests_dir = getenv( 'WP_TESTS_DIR' ) ?: '/wordpress-phpunit';

require_once dirname( __DIR__ ) . '/vendor/yoast/phpunit-polyfills/phpunitpolyfills-autoload.php';
require_once $aiwm_tests_dir . '/includes/functions.php';

tests_add_filter(
	'muplugins_loaded',
	static function () {
		// Core requires the MCP Adapter, and this plugin requires core, so they load in that order as active dependencies.
		require WP_PLUGIN_DIR . '/mcp-adapter/mcp-adapter.php';
		require WP_PLUGIN_DIR . '/ai-with-me/ai-with-me.php';
		// Booting installs the tables when the version option is missing. At load time that would make them real, not the
		// temporary ones each test gets, and a test could never drop them. So the plugin loads as if already installed.
		add_filter( 'pre_option_aiwm_agent_login_schema_version', static fn() => \AIWithMeAgentLogin\Schema::VERSION );
		require dirname( __DIR__ ) . '/ai-with-me-agent-login.php';
		remove_all_filters( 'pre_option_aiwm_agent_login_schema_version' );
	}
);

// Core's updater checks this add-on's own basename, so it reads as active, as it is on a site.
tests_add_filter(
	'option_active_plugins',
	static fn( $active ) => array_values( array_unique( array_merge( (array) $active, array( 'ai-with-me-agent-login/ai-with-me-agent-login.php' ) ) ) )
);

require $aiwm_tests_dir . '/includes/bootstrap.php';

// wp-login.php defines these and is not loaded in the suite; the handlers call them to frame a page.
if ( ! function_exists( 'login_header' ) ) {
	function login_header( $title = '' ) {
		echo '<html><body>';
	}
}
if ( ! function_exists( 'login_footer' ) ) {
	function login_footer() {
		echo '</body></html>';
	}
}
