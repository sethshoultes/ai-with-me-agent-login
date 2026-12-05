<?php
/**
 * Guards: every way into an agent user except the email link is closed; humans are untouched.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Agents;
use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\Guards;
use AIWithMeAgentLogin\Schema;

class GuardsTest extends WP_UnitTestCase {

	private int $agent_user;
	private int $human;

	public function set_up(): void {
		parent::set_up();
		Schema::install();
		Guards::hook();
		$admin            = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$id               = Agents::approve( 'muse@example.com', 'author', $admin );
		$this->agent_user = (int) get_user_by( 'email', 'muse@example.com' )->ID;
		wp_set_password( 'agent-pass', $this->agent_user );
		$this->assertIsInt( $id );
		$this->human = self::factory()->user->create(
			array(
				'role'       => 'author',
				'user_pass'  => 'human-pass',
				'user_email' => 'human@example.com',
			)
		);
	}

	public function tear_down(): void {
		global $wp_rest_application_password_status, $wp_rest_application_password_uuid;
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] );
		$wp_rest_application_password_status = null;
		$wp_rest_application_password_uuid   = null;
		parent::tear_down();
	}

	private function login( int $user_id, string $password ) {
		return wp_authenticate( get_userdata( $user_id )->user_login, $password );
	}

	public function test_no_password_passes_only_an_already_signed_in_agent(): void {
		$agent = get_userdata( $this->agent_user );
		$this->assertWPError( Guards::refuse_password( $agent, $agent->user_login, '' ), 'a WP_User from elsewhere with no password and no session' );
		$_COOKIE[ LOGGED_IN_COOKIE ] = wp_generate_auth_cookie( $agent->ID, time() + 3600, 'logged_in' );
		$this->assertSame( $agent, Guards::refuse_password( $agent, $agent->user_login, '' ), 'a signed-in agent opening wp-login.php' );
		$this->assertWPError( Guards::refuse_password( $agent, $agent->user_login, 'typed' ), 'the cookie covers only an empty password' );
		unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		$this->assertWPError( Guards::refuse_password( $agent, $agent->user_login, 'x' ), 'control: a typed password is refused' );
	}

	public function test_a_passwordless_plugin_sign_in_of_an_agent_is_refused_and_a_human_passes(): void {
		$agent = get_userdata( $this->agent_user );
		$human = get_userdata( $this->human );
		$sso   = static fn( $user, $name ) => 'sso-agent' === $name ? $agent : ( 'sso-human' === $name ? $human : $user );
		add_filter( 'authenticate', $sso, 20, 2 );
		$refused = apply_filters( 'authenticate', null, 'sso-agent', '' );
		$passed  = apply_filters( 'authenticate', null, 'sso-human', '' );
		remove_filter( 'authenticate', $sso, 20 );
		$this->assertWPError( $refused );
		$this->assertSame( $human, $passed );
	}

	public function test_agent_password_sign_in_fails_like_a_wrong_password(): void {
		$wrong = $this->login( $this->human, 'not-the-password' );
		$agent = $this->login( $this->agent_user, 'agent-pass' );
		$this->assertWPError( $agent );
		$this->assertSame( $wrong->get_error_code(), $agent->get_error_code() );
		$this->assertSame( 'incorrect_password', $agent->get_error_code() );
	}

	public function test_agent_error_matches_a_human_wrong_password_in_code_and_message(): void {
		$human_login = get_userdata( $this->human )->user_login;
		$agent_login = get_userdata( $this->agent_user )->user_login;
		foreach ( array( 'login', 'email' ) as $form ) {
			$h     = 'login' === $form ? $human_login : 'human@example.com';
			$a     = 'login' === $form ? $agent_login : 'muse@example.com';
			$human = wp_authenticate( $h, 'wrong' );
			$agent = wp_authenticate( $a, 'agent-pass' );
			$this->assertSame( $human->get_error_code(), $agent->get_error_code(), $form );
			$this->assertSame(
				str_replace( $h, 'X', $human->get_error_message() ),
				str_replace( $a, 'X', $agent->get_error_message() ),
				$form
			);
		}
	}

	/** The error REST would answer for Basic auth of $login with a password that matches nothing. */
	private function rest_app_password_error( string $login ): WP_Error {
		$_SERVER['PHP_AUTH_USER'] = $login;
		$_SERVER['PHP_AUTH_PW']   = 'not-an-app-password';
		wp_validate_application_password( null );
		$result = rest_application_password_check_errors( null );
		$this->assertWPError( $result );
		return $result;
	}

	public function test_agent_application_password_attempt_looks_like_a_wrong_password(): void {
		$other = self::factory()->user->create( array( 'role' => 'author' ) );
		WP_Application_Passwords::create_new_application_password( $other, array( 'name' => 'x' ) );
		$this->assertTrue( WP_Application_Passwords::is_in_use() );
		add_filter( 'application_password_is_api_request', '__return_true' );

		foreach ( array( 'login', 'email' ) as $form ) {
			$h     = 'login' === $form ? get_userdata( $this->human )->user_login : 'human@example.com';
			$a     = 'login' === $form ? get_userdata( $this->agent_user )->user_login : 'muse@example.com';
			$human = $this->rest_app_password_error( $h );
			$agent = $this->rest_app_password_error( $a );
			$this->assertSame( 'incorrect_password', $human->get_error_code(), $form );
			$this->assertSame( $human->get_error_code(), $agent->get_error_code(), $form );
			$this->assertSame( $human->get_error_message(), $agent->get_error_message(), $form );
			$this->assertSame( array( 'incorrect_password' ), $agent->get_error_codes(), $form );
		}
		remove_filter( 'application_password_is_api_request', '__return_true' );
	}

	public function test_authenticate_during_an_api_request_hides_the_app_password_refusal(): void {
		$other = self::factory()->user->create( array( 'role' => 'author' ) );
		WP_Application_Passwords::create_new_application_password( $other, array( 'name' => 'x' ) );
		add_filter( 'application_password_is_api_request', '__return_true' );

		foreach ( array( 'login', 'email' ) as $form ) {
			$h     = 'login' === $form ? get_userdata( $this->human )->user_login : 'human@example.com';
			$a     = 'login' === $form ? get_userdata( $this->agent_user )->user_login : 'muse@example.com';
			$human = wp_authenticate( $h, 'wrong' );
			$agent = wp_authenticate( $a, 'x' );
			$this->assertSame( 'incorrect_password', $human->get_error_code(), $form );
			$this->assertSame( $human->get_error_code(), $agent->get_error_code(), $form );
			$this->assertSame( $human->get_error_message(), $agent->get_error_message(), $form );
		}
		remove_filter( 'application_password_is_api_request', '__return_true' );
	}

	public function test_human_password_sign_in_still_works(): void {
		$user = $this->login( $this->human, 'human-pass' );
		$this->assertInstanceOf( WP_User::class, $user );
		$this->assertSame( $this->human, $user->ID );
	}

	public function test_reset_sends_no_mail_but_shows_the_normal_screen(): void {
		$mails   = array();
		$capture = static function ( $short, $args ) use ( &$mails ) {
			$mails[] = $args['to'];
			return true;
		};
		add_filter( 'pre_wp_mail', $capture, 10, 2 );
		$this->assertTrue( retrieve_password( get_userdata( $this->agent_user )->user_login ) );
		$this->assertSame( array(), $mails );

		$errors = new WP_Error();
		do_action( 'validate_password_reset', $errors, get_userdata( $this->agent_user ) );
		$this->assertTrue( $errors->has_errors() );
		remove_filter( 'pre_wp_mail', $capture, 10 );
	}

	public function test_human_reset_still_sends_mail_and_validates(): void {
		$mails   = array();
		$capture = static function ( $short, $args ) use ( &$mails ) {
			$mails[] = $args['to'];
			return true;
		};
		add_filter( 'pre_wp_mail', $capture, 10, 2 );
		$this->assertTrue( retrieve_password( get_userdata( $this->human )->user_login ) );
		$this->assertSame( array( 'human@example.com' ), $mails );
		remove_filter( 'pre_wp_mail', $capture, 10 );

		$errors = new WP_Error();
		do_action( 'validate_password_reset', $errors, get_userdata( $this->human ) );
		$this->assertFalse( $errors->has_errors() );
	}

	public function test_application_passwords_are_off_for_agents_only(): void {
		$this->assertFalse( wp_is_application_passwords_available_for_user( $this->agent_user ) );
		$this->assertTrue( wp_is_application_passwords_available_for_user( $this->human ) );
	}

	public function test_email_change_is_refused_on_profile_and_on_wp_update_user(): void {
		$agent  = get_userdata( $this->agent_user );
		$edit   = (object) array(
			'ID'         => $this->agent_user,
			'user_email' => 'other@example.com',
		);
		$errors = new WP_Error();
		do_action( 'user_profile_update_errors', $errors, true, $edit );
		$this->assertTrue( $errors->has_errors() );

		$same   = (object) array(
			'ID'         => $this->agent_user,
			'user_email' => $agent->user_email,
		);
		$errors = new WP_Error();
		do_action( 'user_profile_update_errors', $errors, true, $same );
		$this->assertFalse( $errors->has_errors() );

		$before = $this->events( 'email_mismatch' );
		$result = wp_update_user(
			array(
				'ID'         => $this->agent_user,
				'user_email' => 'other@example.com',
			)
		);
		$this->assertSame( $this->agent_user, $result );
		$this->assertSame( 'muse@example.com', get_userdata( $this->agent_user )->user_email );
		$this->assertSame( $before + 1, $this->events( 'email_mismatch' ) );
		foreach ( Events::recent() as $event ) {
			$this->assertStringNotContainsString( 'example.com', wp_json_encode( $event ) );
		}
	}

	public function test_an_agent_cannot_set_a_password_and_a_human_can(): void {
		$agent = get_userdata( $this->agent_user );
		$human = get_userdata( $this->human );
		$this->assertFalse( apply_filters( 'show_password_fields', true, $agent ), 'hidden for an agent' );
		$this->assertTrue( apply_filters( 'show_password_fields', true, $human ), 'control: shown for a human' );

		$_POST['pass1'] = 'new-pass';
		$errors         = new WP_Error();
		do_action( 'user_profile_update_errors', $errors, true, (object) array( 'ID' => $this->agent_user ) );
		$this->assertSame( array( 'aiwm_agent_password' ), $errors->get_error_codes() );
		$errors = new WP_Error();
		do_action( 'user_profile_update_errors', $errors, true, (object) array( 'ID' => $this->human ) );
		$this->assertSame( array(), $errors->get_error_codes(), 'a human may change a password' );
		unset( $_POST['pass1'] );

		$before = get_userdata( $this->agent_user )->user_pass;
		wp_update_user(
			array(
				'ID'        => $this->agent_user,
				'user_pass' => 'brand-new',
			)
		);
		$this->assertSame( $before, get_userdata( $this->agent_user )->user_pass, 'the stored hash is kept' );
		wp_update_user(
			array(
				'ID'        => $this->human,
				'user_pass' => 'brand-new',
			)
		);
		$this->assertTrue( wp_check_password( 'brand-new', get_userdata( $this->human )->user_pass ), 'control: a human password changes' );
	}

	public function test_no_password_changed_mail_goes_to_an_agent_whose_hash_was_kept(): void {
		$sent = array();
		$spy  = static function ( $short, $args ) use ( &$sent ) {
			$sent[] = $args['subject'];
			return true;
		};
		add_filter( 'pre_wp_mail', $spy, 10, 2 );
		wp_update_user(
			array(
				'ID'        => $this->human,
				'user_pass' => 'another-pass',
			)
		);
		$this->assertCount( 1, $sent, 'control: a human gets the password changed mail' );
		$sent = array();
		wp_update_user(
			array(
				'ID'        => $this->agent_user,
				'user_pass' => 'another-pass',
			)
		);
		remove_filter( 'pre_wp_mail', $spy, 10 );
		$this->assertSame( array(), $sent );
	}

	public function test_human_email_change_still_works(): void {
		$edit   = (object) array(
			'ID'         => $this->human,
			'user_email' => 'new@example.com',
		);
		$errors = new WP_Error();
		do_action( 'user_profile_update_errors', $errors, true, $edit );
		$this->assertFalse( $errors->has_errors() );

		$before = $this->events( 'email_mismatch' );
		wp_update_user(
			array(
				'ID'         => $this->human,
				'user_email' => 'new@example.com',
			)
		);
		$this->assertSame( 'new@example.com', get_userdata( $this->human )->user_email );
		$this->assertSame( $before, $this->events( 'email_mismatch' ) );
	}

	private function events( string $name ): int {
		return count( array_filter( Events::recent(), static fn( $e ) => $e['event'] === $name ) );
	}
}
