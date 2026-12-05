<?php
/**
 * The mail card: the test mail and its single-use confirm link, the cron line, the mailer line.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\MailCheck;
use AIWithMeAgentLogin\Request;
use AIWithMeAgentLogin\Schema;

class MailCheckTest extends WP_UnitTestCase {

	private int $admin;

	/** @var array<int,array> Mails captured. */
	private array $mails = array();

	public function set_up(): void {
		parent::set_up();
		Schema::install();
		$this->mails = array();
		foreach ( (array) _get_cron_array() as $time => $hooks ) {
			if ( isset( $hooks[ Request::SEND_EVENT ] ) ) {
				foreach ( $hooks[ Request::SEND_EVENT ] as $event ) {
					wp_unschedule_event( $time, Request::SEND_EVENT, $event['args'] );
				}
			}
		}
		$this->admin = self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( $this->admin );
		add_filter( 'pre_wp_mail', array( $this, 'mail' ), 10, 2 );
	}

	public function mail( $short, $args ) {
		$this->mails[] = $args;
		return true;
	}

	/** Presses "Send a test" with a valid nonce and returns the token mailed. */
	private function send(): ?string {
		$_REQUEST['_wpnonce'] = wp_create_nonce( MailCheck::TEST );
		$before               = count( $this->mails );
		MailCheck::send_test();
		if ( count( $this->mails ) === $before ) {
			return null;
		}
		preg_match( '#action=' . MailCheck::CONFIRM . '&(?:amp;)?t=([\w-]+)#', end( $this->mails )['message'], $m );
		return $m[1];
	}

	public function test_mail_test_is_limited_and_its_link_works_once(): void {
		$this->assertStringContainsString( 'Not confirmed', MailCheck::card() );
		$token = $this->send();
		$this->assertNotNull( $token );
		$this->assertSame( get_userdata( $this->admin )->user_email, $this->mails[0]['to'] );
		$pending = get_option( MailCheck::PENDING_OPTION );
		$this->assertSame( Request::token_hash( $token ), $pending['hash'], 'stored hashed like a sign-in token' );
		$this->assertStringNotContainsString( $token, serialize( $pending ) );

		// A forwarded link, opened by another admin, confirms nothing.
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertFalse( MailCheck::confirm( $token ) );
		// Nor can a signed-out visitor, nor a wrong token.
		wp_set_current_user( 0 );
		$this->assertFalse( MailCheck::confirm( $token ) );
		wp_set_current_user( $this->admin );
		$this->assertFalse( MailCheck::confirm( $token . 'x' ) );
		$this->assertStringContainsString( 'Not confirmed', MailCheck::card() );

		$this->assertTrue( MailCheck::confirm( $token ), 'the sender opening it confirms' );
		$this->assertFalse( get_option( MailCheck::PENDING_OPTION ), 'the hash is deleted' );
		$card = MailCheck::card();
		$this->assertStringContainsString( 'Your inbox received a test on', $card );
		$this->assertStringContainsString( 'not the agent&#039;s', $card );
		$this->assertFalse( MailCheck::confirm( $token ), 'the second open fails' );

		// Expiry.
		$token = $this->send();
		update_option( MailCheck::PENDING_OPTION, array_merge( get_option( MailCheck::PENDING_OPTION ), array( 'expires' => time() - 1 ) ) );
		$this->assertFalse( MailCheck::confirm( $token ), 'a 24 hour old link is dead' );

		// Three an hour for the site; the fourth sends nothing. Two were spent above.
		$this->assertNotNull( $this->send() );
		$count = count( $this->mails );
		$this->assertNull( $this->send() );
		$this->assertCount( $count, $this->mails );
	}

	public function test_confirm_link_with_an_array_token_is_the_not_valid_page(): void {
		wp_set_current_user( $this->admin );
		$_GET['t'] = array( 'x' );
		try {
			MailCheck::post_confirm();
			$this->fail( 'expected the not valid page' );
		} catch ( WPDieException $e ) {
			$this->assertStringContainsString( 'not valid for your account', $e->getMessage() );
		}
	}

	public function test_overdue_send_shows_the_hard_warning_only_then(): void {
		$hard = esc_html( "Sign-in links are not being sent: this site's scheduled tasks are not running." );
		$this->assertStringNotContainsString( $hard, MailCheck::card(), 'control: nothing overdue' );
		wp_schedule_single_event( time() - 100, Request::SEND_EVENT, array( 1 ) );
		$this->assertStringNotContainsString( $hard, MailCheck::card(), 'due a minute ago is not overdue' );
		wp_schedule_single_event( time() - 700, Request::SEND_EVENT, array( 2 ) );
		$this->assertStringContainsString( $hard, MailCheck::card() );
	}

	/**
	 * In its own process, so a constant defined here cannot leak into other tests.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_disabled_wp_cron_shows_the_soft_line_unless_a_send_is_overdue(): void {
		$soft = esc_html( "This site's built-in scheduler is off. Sign-in links are sent only if your host runs a server cron." );
		$hard = esc_html( "Sign-in links are not being sent: this site's scheduled tasks are not running." );
		// The suite's own config already defines it as true; define it here only if a setup does not.
		defined( 'DISABLE_WP_CRON' ) || define( 'DISABLE_WP_CRON', true );
		$this->assertTrue( DISABLE_WP_CRON );
		$card = MailCheck::card();
		$this->assertStringContainsString( $soft, $card );
		$this->assertStringNotContainsString( $hard, $card );
		wp_schedule_single_event( time() - 700, Request::SEND_EVENT, array( 2 ) );
		$card = MailCheck::card();
		$this->assertStringContainsString( $hard, $card, 'overdue wins' );
		$this->assertStringNotContainsString( $soft, $card );
	}

	public function test_card_names_the_mailer_and_counts_failed_sends(): void {
		remove_all_filters( 'pre_wp_mail' );
		remove_all_filters( 'phpmailer_init' );
		$this->assertStringContainsString( 'PHP mail on this server (often unreliable)', MailCheck::card() );
		add_filter( 'pre_wp_mail', '__return_true' );
		$card = MailCheck::card();
		$this->assertStringNotContainsString( 'PHP mail on this server', $card );
		$this->assertStringContainsString( 'Sending through', $card );

		$this->assertStringContainsString( 'Failed sends in the last 30 days: 0', $card );
		Events::log( 'send_failed', 1 );
		Events::log( 'link_sent', 1 );
		$this->assertStringContainsString( 'Failed sends in the last 30 days: 1', MailCheck::card() );
	}
}
