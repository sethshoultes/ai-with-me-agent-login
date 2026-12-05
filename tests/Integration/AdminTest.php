<?php
/**
 * The settings page: capability, nonces, the role menu, warnings, approve and revoke.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Admin;
use AIWithMeAgentLogin\Agents;
use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\MailCheck;
use AIWithMeAgentLogin\Schema;

class AdminTest extends WP_UnitTestCase {

	private int $admin;

	/** @var string|null The address the suite started with. */
	private ?string $addr = null;

	public function set_up(): void {
		parent::set_up();
		$this->addr = $_SERVER['REMOTE_ADDR'] ?? null;
		Schema::install();
		$this->admin = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $this->admin );
		unset( $_POST['email'], $_POST['role'], $_POST['agent_id'], $_REQUEST['_wpnonce'] );
	}

	public function tear_down(): void {
		unset( $_POST['email'], $_POST['role'], $_POST['agent_id'], $_REQUEST['_wpnonce'] );
		if ( null === $this->addr ) {
			unset( $_SERVER['REMOTE_ADDR'] );
		} else {
			$_SERVER['REMOTE_ADDR'] = $this->addr;
		}
		parent::tear_down();
	}

	/** Sets a valid nonce for an action, as the form would. */
	private function nonce( string $action ): void {
		$_REQUEST['_wpnonce'] = wp_create_nonce( $action );
	}

	public function test_page_needs_manage_options(): void {
		$this->assertStringContainsString( 'Anyone who can read this inbox can sign in with this role.', Admin::page() );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertSame( '', Admin::page() );
		wp_set_current_user( 0 );
		$this->assertSame( '', Admin::page() );
	}

	public function test_each_form_refuses_without_its_nonce(): void {
		$_POST['email'] = 'muse@example.com';
		$_POST['role']  = 'author';
		$handlers       = array(
			array( Admin::APPROVE, array( Admin::class, 'approve' ) ),
			array( Admin::REVOKE, array( Admin::class, 'revoke' ) ),
			array( MailCheck::TEST, array( MailCheck::class, 'send_test' ) ),
		);
		$mailed         = 0;
		add_filter(
			'pre_wp_mail',
			static function () use ( &$mailed ) {
				++$mailed;
				return true;
			}
		);
		foreach ( $handlers as [ $action, $handler ] ) {
			// No nonce.
			$this->assertDies( $handler, $action . ' without a nonce' );
			// Another action's nonce.
			$this->nonce( 'some_other_action' );
			$this->assertDies( $handler, $action . ' with the wrong nonce' );
			// A right nonce, but a user without manage_options.
			wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
			$_REQUEST['_wpnonce'] = wp_create_nonce( $action );
			$this->assertDies( $handler, $action . ' without the capability' );
			wp_set_current_user( $this->admin );
			if ( MailCheck::TEST !== $action ) {
				// manage_options alone is not enough to approve or revoke.
				$only = self::factory()->user->create( array( 'role' => 'subscriber' ) );
				get_userdata( $only )->add_cap( 'manage_options' );
				wp_set_current_user( $only );
				$_REQUEST['_wpnonce'] = wp_create_nonce( $action );
				$this->assertDies( $handler, $action . ' with manage_options only' );
				wp_set_current_user( $this->admin );
			}
		}
		$this->assertSame( array(), Agents::all(), 'nothing was approved' );
		$this->assertSame( 0, $mailed, 'nothing was mailed' );
		$this->assertFalse( get_option( MailCheck::PENDING_OPTION ) );

		$this->nonce( Admin::APPROVE );
		Admin::approve();
		$this->assertCount( 1, Agents::all(), 'control: the same call works with its nonce' );
	}

	private function assertDies( callable $handler, string $label ): void {
		try {
			$handler();
		} catch ( WPDieException $e ) {
			$this->assertTrue( true );
			return;
		}
		$this->fail( "{$label}: did not refuse" );
	}

	public function test_role_select_lists_only_editable_roles_with_author_selected(): void {
		$page = Admin::page();
		preg_match( '#<select name="role".*?</select>#s', $page, $m );
		$this->assertNotEmpty( $m );
		preg_match_all( '#<option value="([^"]+)"#', $m[0], $values );
		$this->assertSame( array_keys( get_editable_roles() ), $values[1] );
		$this->assertSame( 1, preg_match( '#<option value="author" selected=\'selected\'>#', $m[0] ) );
		$this->assertStringContainsString( 'This agent can do anything you can, including changing users and plugins.', $page );

		add_filter(
			'editable_roles',
			static function ( $roles ) {
				unset( $roles['administrator'] );
				return $roles;
			}
		);
		$narrow = Admin::page();
		$this->assertStringNotContainsString( 'value="administrator"', $narrow );
		$this->assertStringNotContainsString( 'including changing users and plugins', $narrow );
	}

	public function test_warning_lines_show(): void {
		$proxy = 'may be behind a proxy';
		$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
		$this->assertStringContainsString( $proxy, Admin::page() );
		$_SERVER['REMOTE_ADDR'] = '10.1.2.3';
		$this->assertStringContainsString( $proxy, Admin::page() );
		$_SERVER['REMOTE_ADDR'] = '203.0.113.5';
		$this->assertStringNotContainsString( $proxy, Admin::page(), 'a public address needs no warning' );
		$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
		add_filter( 'aiwm_client_ip', static fn( $ip ) => $ip );
		$this->assertStringNotContainsString( $proxy, Admin::page(), 'a site that sets the filter has dealt with it' );

		$this->assertStringNotContainsString( 'Two Factor', Admin::page() );
		eval( 'class Two_Factor_Core {}' ); // phpcs:ignore Squiz.PHP.Eval.Discouraged -- a stand-in for the plugin's class.
		$page = Admin::page();
		$this->assertStringContainsString( 'Two Factor plugin is active', $page );
		$this->assertStringContainsString( 'stops an agent at its prompt', $page );
		$this->assertStringContainsString( 'exempt agent users', $page );
		$this->assertStringNotContainsString( 'not asked for a second factor', $page );
	}

	public function test_approve_and_revoke_through_the_forms(): void {
		$_POST['email'] = 'muse@example.com';
		$_POST['role']  = 'author';
		$this->nonce( Admin::APPROVE );
		Admin::approve();
		$page = Admin::page();
		$this->assertStringContainsString( 'Agent approved.', $page );
		$this->assertStringNotContainsString( 'Agent approved.', Admin::page(), 'the notice shows once' );
		$this->assertStringContainsString( 'muse@example.com', $page, 'the email comes from the user record' );
		$this->assertStringContainsString( 'value="revoke_placeholder"', str_replace( Admin::REVOKE, 'revoke_placeholder', $page ) );

		$_POST['email'] = 'muse@example.com';
		$this->nonce( Admin::APPROVE );
		Admin::approve();
		$this->assertStringContainsString( 'A user with this email already exists. Use another address.', Admin::page(), 'the refusal is shown' );

		$agent                = Agents::all()[0];
		$_POST['agent_id']    = $agent['id'];
		$this->nonce( Admin::REVOKE );
		Admin::revoke();
		$this->assertNotNull( Agents::row( (int) $agent['id'] )['revoked_at'] );
		$this->assertStringContainsString( 'Agent revoked.', Admin::page() );
		$this->assertCount( 1, array_filter( Events::recent( 1 ), static fn( $e ) => 'revoked' === $e['event'] ) );
		$this->assertStringContainsString( '>revoked<', Admin::page(), 'the event list shows it' );
	}

	public function test_a_manage_options_only_user_sees_no_approve_form_or_revoke_button(): void {
		$_POST['email'] = 'muse@example.com';
		$_POST['role']  = 'author';
		$this->nonce( Admin::APPROVE );
		Admin::approve();
		$this->assertStringContainsString( 'name="role"', Admin::page() );
		$this->assertStringContainsString( Admin::REVOKE, Admin::page() );

		$only = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		get_userdata( $only )->add_cap( 'manage_options' );
		wp_set_current_user( $only );
		$page = Admin::page();
		$this->assertStringNotContainsString( 'name="role"', $page );
		$this->assertStringNotContainsString( Admin::REVOKE, $page );
		$this->assertStringContainsString( 'needs a user who can manage options, create users and promote users', $page );
		$this->assertStringContainsString( 'muse@example.com', $page, 'control: the table still shows' );
	}

	public function test_the_page_has_no_duplicate_ids_and_the_role_column_is_translated(): void {
		$_POST['email'] = 'muse@example.com';
		$_POST['role']  = 'author';
		$this->nonce( Admin::APPROVE );
		Admin::approve();
		$page = Admin::page();
		$this->assertStringNotContainsString( 'id="_wpnonce"', $page );
		add_filter( 'gettext_with_context', static fn( $t, $o, $c ) => 'User role' === $c && 'Author' === $o ? 'Auteur' : $t, 10, 3 );
		$this->assertStringContainsString( '<td>Auteur</td>', Admin::page() );
	}
}
