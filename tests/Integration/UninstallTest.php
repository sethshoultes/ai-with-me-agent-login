<?php
/**
 * Deleting the plugin revokes every agent user's connections and drops its tables and options.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\Schema;

class UninstallTest extends WP_UnitTestCase {

	/**
	 * In its own process: uninstall defines WP_UNINSTALL_PLUGIN.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_uninstall_drops_the_tables_and_deletes_the_options(): void {
		Schema::install();
		Events::count_unapproved();
		$admin     = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$agent     = \AIWithMeAgentLogin\Agents::approve( 'muse@example.com', 'editor', $admin );
		$agent_uid = (int) \AIWithMeAgentLogin\Agents::row( $agent )['user_id'];
		$this->assertSame( array( 'editor' ), get_userdata( $agent_uid )->roles, 'control: the agent holds a role' );
		update_option( 'aiwm_rl_agent_link_ip_abc_1', '3', false );
		update_option( 'aiwm_rl_agent_login_site_def_1', '3', false );
		update_option( 'aiwm_rl_oauth_token_ghi_1', '3', false );
		wp_set_password( 'old-pass', $agent_uid );
		$this->assertTrue( wp_check_password( 'old-pass', get_userdata( $agent_uid )->user_pass ), 'control: the old password validates' );
		$meta_user = self::factory()->user->create();
		update_user_meta( $meta_user, \AIWithMeAgentLogin\Agents::META, '5' );
		// Each agent user's AI connection, a user whose agent row is gone included (#97).
		$grants = array();
		foreach ( array( $agent_uid, $meta_user ) as $uid ) {
			$client   = \AIWithMe\OAuth\Clients::register( array( 'redirect_uris' => array( 'http://127.0.0.1:8123/cb' ), 'client_name' => 'Test app' ) );
			$grants[] = \AIWithMe\OAuth\Tokens::create_grant( $client['client_id'], $uid, array(), 'drafts' );
		}
		update_option( \AIWithMeAgentLogin\Agents::RESET_OPTION, '1' );
		update_option( \AIWithMeAgentLogin\Agents::RESTORE_PENDING_OPTION, '1' );
		update_option( \AIWithMeAgentLogin\MailCheck::PENDING_OPTION, array( 'hash' => 'x' ) );
		update_option( \AIWithMeAgentLogin\MailCheck::CONFIRMED_OPTION, '2026-01-01 00:00:00' );
		wp_schedule_single_event( time() + 60, \AIWithMeAgentLogin\Request::SEND_EVENT, array( 7 ) );
		$this->assertTrue( Schema::exists(), 'control: installed' );
		$this->assertNotFalse( get_option( Events::UNAPPROVED_OPTION ), 'control: option set' );

		define( 'WP_UNINSTALL_PLUGIN', 'ai-with-me-agent-login/ai-with-me-agent-login.php' );
		include dirname( __DIR__, 2 ) . '/uninstall.php';

		$this->assertFalse( Schema::exists() );
		$this->assertFalse( get_option( Schema::VERSION_OPTION ) );
		$this->assertFalse( get_option( Events::UNAPPROVED_OPTION ) );
		$this->assertFalse( get_option( \AIWithMeAgentLogin\MailCheck::PENDING_OPTION ) );
		$this->assertFalse( get_option( \AIWithMeAgentLogin\MailCheck::CONFIRMED_OPTION ) );
		wp_cache_flush(); // the counters are deleted with SQL, as core's own are written.
		$this->assertFalse( get_option( 'aiwm_rl_agent_link_ip_abc_1' ) );
		$this->assertFalse( get_option( 'aiwm_rl_agent_login_site_def_1' ) );
		$this->assertSame( '3', get_option( 'aiwm_rl_oauth_token_ghi_1' ), 'core\'s own counters stay' );
		clean_user_cache( $agent_uid );
		$this->assertFalse( wp_check_password( 'old-pass', get_userdata( $agent_uid )->user_pass ), 'the old hash no longer validates' );
		$this->assertSame( array(), get_userdata( $agent_uid )->roles, 'uninstall leaves the agent with no role' );
		$this->assertSame( '', get_user_meta( $meta_user, \AIWithMeAgentLogin\Agents::META, true ) );
		$this->assertFalse( wp_next_scheduled( \AIWithMeAgentLogin\Request::SEND_EVENT, array( 7 ) ) );
		$this->assertFalse( get_option( \AIWithMeAgentLogin\Agents::RESET_OPTION ) );
		$this->assertFalse( get_option( \AIWithMeAgentLogin\Agents::RESTORE_PENDING_OPTION ) );
		global $wpdb;
		foreach ( $grants as $grant ) {
			$this->assertNotNull( $wpdb->get_var( $wpdb->prepare( 'SELECT revoked_at FROM %i WHERE id = %d', $wpdb->prefix . 'aiwm_grants', $grant ) ), 'every agent user\'s grant is revoked' );
		}
	}
}
