<?php
/**
 * Boot rules: nothing on multisite, guards always, the rest only with core.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Plugin;

class PluginTest extends WP_UnitTestCase {

	/**
	 * One hook each class registers: tag, callback, priority. Link registers none; Request routes to it.
	 *
	 * @return array<string,array{0:string,1:array,2:int}>
	 */
	private function known(): array {
		return array(
			'Guards'    => array( 'authenticate', array( \AIWithMeAgentLogin\Guards::class, 'refuse_password' ), 30 ),
			'Admin'     => array( 'admin_menu', array( \AIWithMeAgentLogin\Admin::class, 'add_page' ), 10 ),
			'Request'   => array( 'login_form', array( \AIWithMeAgentLogin\Request::class, 'print_line' ), 10 ),
			'MailCheck' => array( 'admin_post_aiwm_agent_mail_test', array( \AIWithMeAgentLogin\MailCheck::class, 'post_test' ), 10 ),
		);
	}

	private function registered( string $class_name ): bool {
		[ $tag, $callback ] = $this->known()[ $class_name ];
		return false !== has_filter( $tag, $callback );
	}

	public function set_up(): void {
		parent::set_up();
		// The plugin file booted itself when the suite loaded it; start from a clean hook.
		remove_action( 'plugins_loaded', array( Plugin::class, 'start' ) );
		foreach ( $this->known() as [ $tag, $callback, $priority ] ) {
			remove_filter( $tag, $callback, $priority );
		}
	}

	public function tear_down(): void {
		remove_action( 'plugins_loaded', array( Plugin::class, 'start' ) );
		remove_all_actions( Plugin::DAILY_EVENT );
		wp_clear_scheduled_hook( Plugin::DAILY_EVENT );
		parent::tear_down();
	}

	public function test_boot_on_multisite_registers_no_hook(): void {
		Plugin::boot( true );
		$this->assertFalse( $this->registered( 'Guards' ) );
		$this->assertFalse( has_action( 'plugins_loaded', array( Plugin::class, 'start' ) ) );
	}

	public function test_boot_off_multisite_hooks_guards_at_once_and_start_on_plugins_loaded(): void {
		Plugin::boot( false );
		$this->assertTrue( $this->registered( 'Guards' ) );
		$this->assertFalse( $this->registered( 'Admin' ), 'the rest waits for plugins_loaded' );
		$this->assertNotFalse( has_action( 'plugins_loaded', array( Plugin::class, 'start' ) ) );
	}

	public function test_boot_defaults_to_the_sites_own_multisite_state(): void {
		Plugin::boot();
		$this->assertSame( ! is_multisite(), $this->registered( 'Guards' ) );
	}

	public function test_plugins_loaded_fired_through_wordpress_hooks_the_rest(): void {
		Plugin::boot( false );
		do_action( 'plugins_loaded' );
		$this->assertNotFalse( has_action( 'admin_menu', array( \AIWithMeAgentLogin\Admin::class, 'add_page' ) ) );
		$this->assertNotFalse( has_action( 'login_form_aiwm_agent_link', array( \AIWithMeAgentLogin\Request::class, 'handle_form' ) ) );
		$this->assertNotFalse( has_action( \AIWithMeAgentLogin\Request::SEND_EVENT, array( \AIWithMeAgentLogin\Request::class, 'send' ) ) );
		$this->assertTrue( $this->registered( 'MailCheck' ) );
	}

	public function test_without_core_guards_hook_but_no_route_or_page(): void {
		Plugin::boot( false );
		Plugin::start( false );
		$this->assertTrue( $this->registered( 'Guards' ) );
		foreach ( array( 'Admin', 'Request', 'MailCheck' ) as $name ) {
			$this->assertFalse( $this->registered( $name ), "{$name} needs core" );
		}
		$this->assertNotFalse( has_action( Plugin::DAILY_EVENT, array( \AIWithMeAgentLogin\Events::class, 'purge' ) ), 'the purge needs nothing from core' );
	}

	public function test_boot_schedules_the_purge_when_missing_and_not_on_multisite(): void {
		wp_clear_scheduled_hook( Plugin::DAILY_EVENT );
		Plugin::boot( true );
		$this->assertFalse( wp_next_scheduled( Plugin::DAILY_EVENT ), 'multisite schedules nothing' );
		Plugin::boot( false );
		$this->assertNotFalse( wp_next_scheduled( Plugin::DAILY_EVENT ) );
	}

	public function test_boot_applies_a_schema_change_when_the_stored_version_is_old(): void {
		\AIWithMeAgentLogin\Schema::install();
		update_option( \AIWithMeAgentLogin\Schema::VERSION_OPTION, '0' );
		Plugin::boot( true );
		$this->assertSame( '0', get_option( \AIWithMeAgentLogin\Schema::VERSION_OPTION ), 'control: multisite does not upgrade' );
		Plugin::boot( false );
		$this->assertSame( \AIWithMeAgentLogin\Schema::VERSION, get_option( \AIWithMeAgentLogin\Schema::VERSION_OPTION ) );
	}

	public function test_activation_and_deactivation_do_nothing_on_multisite(): void {
		\AIWithMeAgentLogin\Schema::drop();
		wp_clear_scheduled_hook( Plugin::DAILY_EVENT );
		Plugin::activate( false, true );
		$this->assertFalse( \AIWithMeAgentLogin\Schema::exists() );
		$this->assertFalse( wp_next_scheduled( Plugin::DAILY_EVENT ) );
		Plugin::activate( false, false );
		$this->assertTrue( \AIWithMeAgentLogin\Schema::exists(), 'control: off multisite it installs' );
		Plugin::deactivate( false, true );
		$this->assertNotFalse( wp_next_scheduled( Plugin::DAILY_EVENT ), 'multisite deactivation leaves the event' );
		Plugin::deactivate( false, false );
		$this->assertFalse( wp_next_scheduled( Plugin::DAILY_EVENT ) );
	}

	public function test_deactivation_leaves_agents_with_no_role(): void {
		Plugin::activate( false, false );
		$admin = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$id    = \AIWithMeAgentLogin\Agents::approve( 'muse@example.com', 'editor', $admin );
		$uid   = (int) \AIWithMeAgentLogin\Agents::row( $id )['user_id'];
		$this->assertSame( array( 'editor' ), get_userdata( $uid )->roles, 'control: the agent holds a role' );
		wp_set_password( 'old-pass', $uid );
		$this->assertTrue( wp_check_password( 'old-pass', get_userdata( $uid )->user_pass ), 'control: the old password validates' );
		Plugin::deactivate( false, false );
		$this->assertSame( array(), get_userdata( $uid )->roles );
		clean_user_cache( $uid );
		$this->assertFalse( wp_check_password( 'old-pass', get_userdata( $uid )->user_pass ), 'the old hash no longer validates' );
	}

	public function test_deactivation_clears_scheduled_sends_that_carry_an_agent_id(): void {
		wp_schedule_single_event( time() + 60, \AIWithMeAgentLogin\Request::SEND_EVENT, array( 5 ) );
		$this->assertNotFalse( wp_next_scheduled( \AIWithMeAgentLogin\Request::SEND_EVENT, array( 5 ) ), 'control: scheduled' );
		Plugin::deactivate( false, false );
		$this->assertFalse( wp_next_scheduled( \AIWithMeAgentLogin\Request::SEND_EVENT, array( 5 ) ) );
	}

	public function test_with_core_the_route_page_and_mail_card_hook_too(): void {
		$this->assertTrue( class_exists( '\AIWithMe\OAuth\RateLimit' ), 'control: core is loaded in the test site' );
		Plugin::start();
		foreach ( array( 'Admin', 'Request', 'MailCheck' ) as $name ) {
			$this->assertTrue( $this->registered( $name ), "{$name} is hooked with core" );
		}
		$this->assertFalse( $this->registered( 'Guards' ), 'control: start() does not hook the guards, boot() does' );
	}

	public function test_activation_creates_tables_and_schedules_the_purge_and_deactivation_unschedules_it(): void {
		Plugin::activate();
		$this->assertTrue( \AIWithMeAgentLogin\Schema::exists() );
		$this->assertNotFalse( wp_next_scheduled( Plugin::DAILY_EVENT ) );
		Plugin::deactivate();
		$this->assertFalse( wp_next_scheduled( Plugin::DAILY_EVENT ) );
	}
}
