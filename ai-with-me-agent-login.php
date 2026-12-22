<?php
/**
 * Plugin Name:       AI With Me Agent sign-in
 * Plugin URI:        https://ai-with-me.com
 * Description:       Lets AI agents you approve sign in with a one-time link sent to their own email. An add-on for AI With Me.
 * Version:           0.1.4
 * Requires at least: 6.9
 * Requires PHP:      8.1
 * Requires Plugins:  ai-with-me
 * Author:            Seth Shoultes
 * Author URI:        https://sethshoultes.com
 * License:           GPL-2.0-or-later
 * Text Domain:       ai-with-me-agent-login
 * Update URI:        https://ai-with-me.com/
 *
 * @package AIWithMeAgentLogin
 */

defined( 'ABSPATH' ) || exit;

if ( version_compare( PHP_VERSION, '8.1', '<' ) ) {
	add_action(
		'admin_notices',
		function () {
			if ( current_user_can( 'activate_plugins' ) ) {
				echo '<div class="notice notice-error"><p>' . esc_html__( 'AI With Me Agent sign-in needs PHP 8.1 or newer and has not loaded.', 'ai-with-me-agent-login' ) . '</p></div>';
			}
		}
	);
	return;
}

define( 'AIWM_AGENT_LOGIN_FILE', __FILE__ );

require_once __DIR__ . '/src/Schema.php';
require_once __DIR__ . '/src/Events.php';
require_once __DIR__ . '/src/Agents.php';
require_once __DIR__ . '/src/Guards.php';
require_once __DIR__ . '/src/Request.php';
require_once __DIR__ . '/src/Link.php';
require_once __DIR__ . '/src/Mail.php';
require_once __DIR__ . '/src/MailCheck.php';
require_once __DIR__ . '/src/Admin.php';
require_once __DIR__ . '/src/Plugin.php';

register_activation_hook( __FILE__, array( \AIWithMeAgentLogin\Plugin::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( \AIWithMeAgentLogin\Plugin::class, 'deactivate' ) );
\AIWithMeAgentLogin\Plugin::boot();
