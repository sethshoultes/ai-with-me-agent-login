<?php
/**
 * The email layout: one card, inline styles, a plain-text part, and both mails sent through it.
 * The last three tests read the message WordPress's own mailer builds (the suite's mock PHPMailer), headers and both
 * parts, so the box proves what goes out without an inbox.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Agents;
use AIWithMeAgentLogin\Mail;
use AIWithMeAgentLogin\MailCheck;
use AIWithMeAgentLogin\Request;
use AIWithMeAgentLogin\Schema;

class MailTest extends WP_UnitTestCase {

	/** @return array{heading: string, line: string, action: string, url: string, footer: string} */
	private function parts( array $over = array() ): array {
		return array_merge(
			array(
				'heading' => 'Sign in to Test Site',
				'line'    => 'Use this link to sign in. It works once, for 15 minutes.',
				'action'  => 'Sign in',
				'url'     => 'https://example.com/wp-login.php?action=aiwm_agent_link&t=abc_DEF-123',
				'footer'  => 'Sent by Test Site.',
			),
			$over
		);
	}

	public function set_up(): void {
		parent::set_up();
		Schema::install();
		reset_phpmailer_instance();
		// wp-env's test site is at localhost, and PHPMailer refuses wordpress@localhost as a From address, so the mock
		// mailer would hold nothing. A From it accepts; Request's own From is covered in RequestTest.
		add_filter( 'wp_mail_from', static fn() => 'wordpress@example.com' );
	}

	public function test_html_is_the_wordmark_one_card_and_one_button_with_inline_styles_only(): void {
		$html = Mail::html( $this->parts() );
		$this->assertStringContainsString( '>AI With Me<', $html, 'the wordmark' );
		$this->assertSame( 1, substr_count( $html, '<h1' ), 'one heading' );
		$this->assertStringContainsString( 'Sign in to Test Site', $html );
		$this->assertStringContainsString( 'It works once, for 15 minutes.', $html );
		$this->assertStringContainsString( 'Sent by Test Site.', $html, 'the footer' );
		$this->assertSame( 2, substr_count( $html, 'href="https://example.com/wp-login.php?action=aiwm_agent_link&amp;t=abc_DEF-123"' ), 'the button and the written-out link' );
		$this->assertSame( 1, substr_count( $html, 'background:#0071E3' ), 'one blue button' );
		$this->assertStringContainsString( 'border-radius:20px', $html, 'the card' );
		$this->assertStringContainsString( 'background:#F5F5F7', $html, 'the grey ground' );
		$this->assertStringContainsString( 'role="presentation"', $html, 'table layout' );
		// Gmail drops a <style> block and class names; Outlook needs tables, not divs, for the layout.
		foreach ( array( '<style', '<link', '<script', ' class=', '<img' ) as $absent ) {
			$this->assertStringNotContainsString( $absent, $html, $absent );
		}
		foreach ( explode( "\n", $html ) as $line ) {
			$this->assertLessThan( 998, strlen( $line ), 'every line under the mail line limit' );
		}
	}

	public function test_html_escapes_every_value_and_drops_a_bad_scheme(): void {
		$html = Mail::html(
			$this->parts(
				array(
					'heading' => '<b>Hi</b> & "you"',
					'line'    => '<script>alert(1)</script>',
					'footer'  => '<a href="https://evil.test">x</a>',
					'url'     => 'javascript:alert(1)',
				)
			)
		);
		$this->assertStringNotContainsString( '<b>Hi', $html );
		$this->assertStringContainsString( '&lt;b&gt;Hi&lt;/b&gt; &amp; &quot;you&quot;', $html );
		$this->assertStringNotContainsString( '<script', $html );
		$this->assertStringNotContainsString( 'href="https://evil.test"', $html );
		$this->assertStringNotContainsString( 'javascript:', $html );
	}

	public function test_text_part_has_the_same_words_and_the_whole_link(): void {
		$text = Mail::text( $this->parts() );
		$this->assertSame(
			"AI With Me\n\nSign in to Test Site\n\nUse this link to sign in. It works once, for 15 minutes.\n\nSign in: https://example.com/wp-login.php?action=aiwm_agent_link&t=abc_DEF-123\n\n--\nSent by Test Site.\n",
			$text
		);
	}

	public function test_a_code_shows_above_the_button_in_html_and_on_its_own_line_in_text(): void {
		$parts = $this->parts( array( 'code' => 'AB12-CD34' ) );
		$html  = Mail::html( $parts );
		$this->assertSame( 1, preg_match( '#<p style="[^"]*monospace[^"]*font-size:28px[^"]*">AB12-CD34</p>#', $html ), 'a large monospace block' );
		$this->assertLessThan( strpos( $html, 'background:#0071E3' ), strpos( $html, 'AB12-CD34' ), 'above the button' );
		$this->assertSame(
			"AI With Me\n\nSign in to Test Site\n\nUse this link to sign in. It works once, for 15 minutes.\n\nCode: AB12-CD34\n\nSign in: https://example.com/wp-login.php?action=aiwm_agent_link&t=abc_DEF-123\n\n--\nSent by Test Site.\n",
			Mail::text( $parts )
		);
		$this->assertStringNotContainsString( 'monospace', Mail::html( $this->parts() ), 'control: no code, no block' );
	}

	/** The one message the mock mailer sent at $index: its headers and its whole MIME body. */
	private function sent( int $index ): object {
		$sent = tests_retrieve_phpmailer_instance()->get_sent( $index );
		$this->assertIsObject( $sent, "a message at $index" );
		return $sent;
	}

	public function test_sign_in_mail_goes_out_as_html_with_a_plain_text_part(): void {
		$admin = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$agent = Agents::approve( 'muse@example.com', 'author', $admin );
		$this->assertIsInt( $agent );
		Request::send( $agent );
		$sent = $this->sent( 0 );
		$this->assertStringContainsString( 'multipart/alternative', $sent->header );
		$this->assertStringContainsString( 'Content-Type: text/plain', $sent->body );
		$this->assertStringContainsString( 'Content-Type: text/html', $sent->body );
		$this->assertStringContainsString( 'Sign in to ', $sent->body );
		$this->assertSame( 1, preg_match( '#^Sign in: (https?://\S+)\r?$#m', $sent->body, $m ), 'the text part writes the link out' );
		parse_str( (string) wp_parse_url( $m[1], PHP_URL_QUERY ), $q );
		$this->assertSame( 'aiwm_agent_link', $q['action'] );
		$this->assertSame( 43, strlen( $q['t'] ) );
		$line = 'Use this link, or type this code at ' . site_url( 'wp-login.php', 'login' ) . '. Either works once, for 15 minutes. Nobody will ever ask you for this code.';
		$this->assertSame( 1, preg_match( '#^' . preg_quote( $line, '#' ) . '\r?$#m', $sent->body ), 'the text part: the login address as plain text, and the warning' );
		$this->assertStringContainsString( '>' . esc_html( $line ) . '<', $sent->body, 'the HTML part, the same line' );
		$this->assertSame( 1, preg_match( '#^Code: ([0-9A-Z]{4}-[0-9A-Z]{4})\r?$#m', $sent->body, $c ), 'the text part carries the code on its own line' );
		$this->assertSame( 1, preg_match( '#>' . $c[1] . '<#', $sent->body ), 'and the HTML part shows it' );
		global $wpdb;
		$stored = $wpdb->get_var( 'SELECT code_hash FROM ' . Schema::links() ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- own table.
		$this->assertSame( Request::code_hash( $agent, $c[1] ), $stored, 'the code in the text is the one stored' );
		$this->assertSame( hash_hmac( 'sha256', $agent . ':' . str_replace( '-', '', $c[1] ), wp_salt( 'auth' ) ), $stored );
	}

	public function test_mail_test_goes_out_in_the_same_layout(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_REQUEST['_wpnonce'] = wp_create_nonce( MailCheck::TEST );
		MailCheck::send_test();
		$sent = $this->sent( 0 );
		$this->assertStringContainsString( 'multipart/alternative', $sent->header );
		$this->assertStringContainsString( 'This site can email you', $sent->body );
		$this->assertSame( 1, preg_match( '#^Confirm: (https?://\S+)\r?$#m', $sent->body, $m ) );
		$this->assertStringContainsString( 'action=' . MailCheck::CONFIRM . '&t=', $m[1] );
		$this->assertStringNotContainsString( 'Code:', $sent->body, 'the test mail carries no code' );
		$this->assertStringNotContainsString( 'monospace', $sent->body );
	}

	public function test_a_mailer_that_reads_only_the_wp_mail_arguments_is_told_it_is_html(): void {
		// An API mailer plugin can take over in pre_wp_mail and never build a PHPMailer; the header is all it gets.
		$seen = array();
		add_filter(
			'pre_wp_mail',
			static function ( $short, $atts ) use ( &$seen ) {
				$seen[] = $atts;
				return true;
			},
			10,
			2
		);
		Mail::send( 'muse@example.com', 'Subject', $this->parts() );
		$this->assertCount( 1, $seen );
		$this->assertContains( 'Content-Type: text/html; charset=UTF-8', (array) $seen[0]['headers'] );
		$this->assertStringStartsWith( '<!DOCTYPE html>', $seen[0]['message'] );
	}

	public function test_the_text_part_belongs_to_that_one_send(): void {
		$hooked = has_action( 'phpmailer_init' );
		$admin  = self::factory()->user->create( array( 'role' => 'administrator' ) );
		Request::send( (int) Agents::approve( 'muse@example.com', 'author', $admin ) );
		$this->assertSame( $hooked, has_action( 'phpmailer_init' ), 'no hook is left behind, so the mail card still names the real mailer' );
		wp_mail( 'other@example.com', 'Plain', 'Just text.' );
		$other = $this->sent( 1 );
		$this->assertStringNotContainsString( 'multipart/alternative', $other->header );
		$this->assertStringNotContainsString( 'AI With Me', $other->body );
		$this->assertStringContainsString( 'Just text.', $other->body );
	}
}
