<?php
/**
 * Runs when the plugin is deleted: revokes every agent user's AI connections, takes every agent's role away, drops the
 * tables and deletes the options. The users stay, with no role and no connection, for the owner to delete.
 *
 * @package AIWithMeAgentLogin
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

// This plugin's own files are not loaded during uninstall.
require_once __DIR__ . '/src/Schema.php';
require_once __DIR__ . '/src/Events.php';
require_once __DIR__ . '/src/Agents.php';
require_once __DIR__ . '/src/MailCheck.php';
require_once __DIR__ . '/src/Request.php';

\AIWithMeAgentLogin\Agents::reset_connections(); // before the meta that finds these users is deleted below (#97).
\AIWithMeAgentLogin\Agents::strip_all();
\AIWithMeAgentLogin\Agents::scramble_passwords(); // before the meta that finds these users is deleted below.
\AIWithMeAgentLogin\Schema::drop();
delete_option( \AIWithMeAgentLogin\Events::UNAPPROVED_OPTION );
delete_option( \AIWithMeAgentLogin\Agents::RESET_OPTION );
delete_option( \AIWithMeAgentLogin\Agents::RESTORE_PENDING_OPTION );
delete_metadata( 'user', 0, \AIWithMeAgentLogin\Agents::META, '', true );
// Core's rate-limit counters for this add-on's buckets (agent_link_ip, agent_login_address, _ip, _site, _mail_test). Core's own counters stay.
global $wpdb;
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'aiwm_rl_agent_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
delete_option( \AIWithMeAgentLogin\MailCheck::PENDING_OPTION );
delete_option( \AIWithMeAgentLogin\MailCheck::CONFIRMED_OPTION );
wp_clear_scheduled_hook( 'aiwm_agent_login_daily' );
wp_unschedule_hook( \AIWithMeAgentLogin\Request::SEND_EVENT );
