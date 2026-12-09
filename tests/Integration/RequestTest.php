<?php
/**
 * Request and send: one answer for everyone, a send that re-checks, and the three caps.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMe\OAuth\RateLimit;
use AIWithMeAgentLogin\Agents;
use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\Request;
use AIWithMeAgentLogin\Schema;

class RequestTest extends WP_UnitTestCase {

	private int $admin;
	private int $agent_id;

	/** @var array<int,array<string,mixed>> */
	private array $mails = array();

	public function set_up(): void {
		parent::set_up();
		Schema::install();
		$this->admin    = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$this->agent_id = Agents::approve( 'muse@example.com', 'author', $this->admin );
		$this->assertIsInt( $this->agent_id );
		$this->mails = array();
		add_filter( 'pre_wp_mail', array( $this, 'capture' ), 10, 2 );
	}

	public function tear_down(): void {
		remove_filter( 'pre_wp_mail', array( $this, 'capture' ), 10 );
		unset( $_SERVER['HTTP_HOST'] );
		parent::tear_down();
	}

	/** Records the message and the From address the wp_mail_from filters give while the mail runs. */
	public function capture( $short, $args ) {
		$args['from']  = apply_filters( 'wp_mail_from', 'default@example.com' );
		$this->mails[] = $args;
		return true;
	}

	private function live_links(): int {
		global $wpdb;
		$table = Schema::links();
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE used_at IS NULL AND expires_at > UTC_TIMESTAMP()" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	private function events( string $name ): int {
		return count( array_filter( Events::recent( 1 ), static fn( $e ) => $name === $e['event'] ) );
	}

	/** The page a POST for $email produces, as handle_form builds it. */
	private function posted_page( string $email ): string {
		Request::handle( $email );
		return Request::page( true );
	}

	public function test_answer_is_identical_for_approved_unknown_revoked_and_limited(): void {
		$revoked = Agents::approve( 'gone@example.com', 'author', $this->admin );
		Agents::revoke( $revoked, $this->admin );
		$pages = array(
			'approved' => $this->posted_page( 'muse@example.com' ),
			'unknown'  => $this->posted_page( 'nobody@example.com' ),
			'revoked'  => $this->posted_page( 'gone@example.com' ),
		);
		for ( $i = 0; $i < 5; $i++ ) {
			$limited = $this->posted_page( 'muse@example.com' );
		}
		$pages['limited'] = $limited;
		$this->assertStringContainsString( esc_html( Request::ANSWER ), $pages['approved'], 'control: the page carries the answer' );
		foreach ( $pages as $case => $html ) {
			$this->assertSame( $pages['approved'], $html, $case );
		}
		$this->assertNotSame( $pages['approved'], Request::page( false ), 'control: the form page differs' );
		$this->assertSame( 2, Events::unapproved_total(), 'unknown and revoked each counted; approved and limited did not' );
	}

	public function test_the_answer_shows_the_code_form_and_the_request_form_offers_it(): void {
		$answer = Request::page( true, 'Muse@Example.com"><b>' );
		$this->assertStringContainsString( esc_html( Request::ANSWER ), $answer );
		$this->assertLessThan( strpos( $answer, '<form' ), strpos( $answer, esc_html( Request::ANSWER ) ), 'the answer comes first' );
		$this->assertStringContainsString( 'action=aiwm_agent_link"', $answer );
		$this->assertStringContainsString( '<input type="hidden" name="email" value="Muse@Example.com&quot;&gt;&lt;b&gt;">', $answer, 'the address as typed, escaped' );
		$this->assertSame( 1, preg_match( '#<label for="aiwm_agent_code">Code from the email</label><input type="text" name="code" id="aiwm_agent_code"[^>]* autocomplete="one-time-code"#', $answer ) );
		$this->assertStringContainsString( 'value="Sign in"', $answer );

		$form = Request::page( false );
		$this->assertSame( 1, preg_match( '#<a href="([^"]+)">Have a code\? Type it</a>#', $form, $m ) );
		$this->assertStringContainsString( 'action=aiwm_agent_link&#038;code=1', $m[1] );
		$this->assertStringNotContainsString( 'name="code"', $form, 'control: the request form has no code field' );

		$alone = Request::code_form( '', true );
		$this->assertStringContainsString( '<input type="email" name="email"', $alone, 'on its own page the address is a field' );
		$this->assertStringNotContainsString( 'type="hidden"', $alone );
	}

	public function test_a_non_string_input_gets_the_unknown_answer_and_no_error(): void {
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$page                      = static function ( $email ) {
			$_POST['email'] = $email;
			ob_start();
			Request::respond_form();
			return ob_get_clean();
		};
		$unknown = $page( 'nobody@example.com' );
		$this->assertStringContainsString( esc_html( Request::ANSWER ), $unknown, 'control: the answer page' );
		// The code form carries the address back; an array carries none, so only that value differs.
		$this->assertSame( str_replace( 'value="nobody@example.com"', 'value=""', $unknown ), $page( array( 'muse@example.com' ) ), 'an array gets the normal answer, not an error' );
		unset( $_POST['email'] );
		$_SERVER['REQUEST_METHOD'] = 'GET';
		$this->assertFalse( wp_next_scheduled( Request::SEND_EVENT, array( $this->agent_id ) ), 'an array for the approved address sends nothing' );
	}

	public function test_request_schedules_only_the_agent_id_and_mints_nothing(): void {
		Request::handle( 'muse@example.com' );
		$this->assertNotFalse( wp_next_scheduled( Request::SEND_EVENT, array( $this->agent_id ) ) );
		$this->assertSame( 0, $this->live_links() );
		$this->assertSame( array(), $this->mails );
		Request::handle( 'nobody@example.com' );
		$this->assertFalse( wp_next_scheduled( Request::SEND_EVENT, array( 0 ) ) );
	}

	public function test_address_limit_is_three_per_fifteen_minutes_and_ip_limit_is_ten_an_hour(): void {
		for ( $i = 0; $i < 4; $i++ ) {
			Request::handle( 'nobody@example.com' );
		}
		$this->assertSame( 3, Events::unapproved_total(), 'the 4th request for one address is refused before it is counted' );
		for ( $i = 0; $i < 20; $i++ ) {
			Request::handle( "x{$i}@example.com" );
		}
		$this->assertSame( 10, Events::unapproved_total(), 'ten requests an hour from one bucket, in all' );
	}

	public function test_the_form_post_schedules_exactly_one_send_and_mails_nothing_itself(): void {
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST['email']            = 'muse@example.com';
		ob_start();
		try {
			Request::respond_form();
		} finally {
			ob_end_clean();
			unset( $_POST['email'] );
			$_SERVER['REQUEST_METHOD'] = 'GET';
		}
		$scheduled = 0;
		foreach ( (array) _get_cron_array() as $at ) {
			$scheduled += count( $at[ Request::SEND_EVENT ] ?? array() );
		}
		$this->assertSame( 1, $scheduled );
		$this->assertSame( array(), $this->mails, 'nothing is mailed inside the request' );
	}

	public function test_mail_goes_only_to_a_stored_agent(): void {
		Request::handle( 'nobody@example.com' );
		$this->assertSame( array(), array_filter( (array) _get_cron_array(), static fn( $at ) => isset( $at[ Request::SEND_EVENT ] ) ), 'nothing is scheduled for a non-agent' );
		Request::send( 0 );
		Request::send( 999999 );
		$this->assertSame( array(), $this->mails, 'no mail for a non-agent' );
		Request::send( $this->agent_id );
		$this->assertCount( 1, $this->mails, 'control: the stored agent gets one' );
	}

	public function test_send_mints_one_hashed_token_and_mails_a_site_url_link(): void {
		$_SERVER['HTTP_HOST'] = 'evil.test';
		Request::send( $this->agent_id );
		$this->assertCount( 1, $this->mails );
		$this->assertSame( 'muse@example.com', $this->mails[0]['to'] );
		$this->assertStringNotContainsString( 'evil.test', $this->mails[0]['message'] );
		// The message is HTML: the link is the button's href, entities decoded.
		$this->assertSame( 1, preg_match( '#href="(https?://[^"]+wp-login\.php\?[^"]+)"#', $this->mails[0]['message'], $m ) );
		$parts = wp_parse_url( html_entity_decode( $m[1] ) );
		$this->assertSame( wp_parse_url( site_url( 'wp-login.php', 'login' ), PHP_URL_HOST ), $parts['host'] );
		parse_str( $parts['query'], $q );
		$this->assertSame( 'aiwm_agent_link', $q['action'] );
		$this->assertSame( 43, strlen( $q['t'] ), '32 bytes, base64url, no padding' );
		global $wpdb;
		$table = Schema::links();
		$rows  = $wpdb->get_results( "SELECT * FROM {$table}", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$this->assertCount( 1, $rows );
		$this->assertSame( hash_hmac( 'sha256', $q['t'], wp_salt( 'auth' ) ), $rows[0]['token_hash'] );
		$this->assertNotSame( $q['t'], $rows[0]['token_hash'] );
		$ttl = strtotime( $rows[0]['expires_at'] . ' UTC' ) - strtotime( $rows[0]['created_at'] . ' UTC' );
		$this->assertSame( 900, $ttl );
		$this->assertSame( 1, $this->events( 'link_sent' ) );
	}

	public function test_from_comes_from_home_url_not_server_name(): void {
		$_SERVER['SERVER_NAME'] = 'evil.test';
		Request::send( $this->agent_id );
		unset( $_SERVER['SERVER_NAME'] );
		$this->assertSame( 'wordpress@' . wp_parse_url( home_url(), PHP_URL_HOST ), $this->mails[0]['from'] );
		$this->assertFalse( has_filter( 'wp_mail_from', array( Request::class, 'from_address' ) ), 'removed after the one mail' );

		$theirs = static fn() => 'mailer@example.com';
		add_filter( 'wp_mail_from', $theirs );
		Request::send( $this->agent_id );
		remove_filter( 'wp_mail_from', $theirs );
		$this->assertSame( 'mailer@example.com', $this->mails[1]['from'] );
	}

	public function test_site_cap_counts_real_sends_only(): void {
		$gone = Agents::approve( 'gone@example.com', 'author', $this->admin );
		Agents::revoke( $gone, $this->admin );
		for ( $i = 0; $i < 60; $i++ ) {
			Request::send( $gone );
		}
		for ( $i = 0; $i < 50; $i++ ) {
			Request::send( $this->agent_id );
		}
		$this->assertCount( 50, $this->mails, 'skipped sends did not use the cap' );
		Request::send( $this->agent_id );
		$this->assertCount( 50, $this->mails, 'the 51st real send is refused' );
	}

	public function test_at_most_three_live_links(): void {
		for ( $i = 1; $i <= 5; $i++ ) {
			Request::send( $this->agent_id );
			$this->assertSame( min( $i, 3 ), $this->live_links(), "after send {$i}" );
		}
	}

	public function test_send_rechecks_a_revoke_and_an_email_change(): void {
		Agents::revoke( $this->agent_id, $this->admin );
		Request::send( $this->agent_id );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( 0, $this->events( 'email_mismatch' ) );

		$other = Agents::approve( 'other@example.com', 'author', $this->admin );
		global $wpdb;
		$user_id = (int) Agents::row( $other )['user_id'];
		$wpdb->update( $wpdb->users, array( 'user_email' => 'changed@example.com' ), array( 'ID' => $user_id ) );
		clean_user_cache( $user_id );
		Request::send( $other );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( 1, $this->events( 'email_mismatch' ) );
		$this->assertSame( 0, $this->live_links() );
	}

	public function test_failed_wp_mail_logs_send_failed(): void {
		remove_filter( 'pre_wp_mail', array( $this, 'capture' ), 10 );
		add_filter( 'pre_wp_mail', '__return_false' );
		Request::send( $this->agent_id );
		remove_filter( 'pre_wp_mail', '__return_false' );
		$this->assertSame( 1, $this->events( 'send_failed' ) );
		$this->assertSame( 0, $this->events( 'link_sent' ) );
	}

	public function test_failed_insert_logs_send_failed_and_uses_no_site_slot(): void {
		$throw = static function ( $query ) {
			if ( false !== strpos( $query, 'INSERT INTO `' . Schema::links() . '`' ) ) {
				throw new RuntimeException( 'no entropy' );
			}
			return $query;
		};
		add_filter( 'query', $throw );
		Request::send( $this->agent_id );
		remove_filter( 'query', $throw );
		$this->assertSame( 1, $this->events( 'send_failed' ) );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( 1, RateLimit::record( 'agent_login_site', 'site', 3600 ), 'the failed send left the site counter at 0' );
	}

	public function test_a_send_refused_by_the_site_cap_leaves_no_live_link(): void {
		for ( $i = 0; $i < 50; $i++ ) {
			RateLimit::record( 'agent_login_site', 'site', 3600 );
		}
		Request::send( $this->agent_id );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( 0, $this->live_links() );
	}

	public function test_a_link_trimmed_or_refused_by_the_cap_is_expired_not_used(): void {
		global $wpdb;
		$table = Schema::links();
		for ( $i = 0; $i < 4; $i++ ) {
			Request::send( $this->agent_id );
		}
		$this->assertSame( 0, (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE used_at IS NOT NULL" ), 'trim leaves used_at NULL' ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$this->assertSame( 1, (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE expires_at <= UTC_TIMESTAMP()" ), 'the one trimmed link is expired' ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		for ( $i = 0; $i < 50; $i++ ) {
			RateLimit::record( 'agent_login_site', 'site', 3600 );
		}
		Request::send( $this->agent_id );
		$this->assertSame( 0, (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE used_at IS NOT NULL" ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$this->assertSame( 3, (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE expires_at <= UTC_TIMESTAMP()" ), 'the cap-refused link and one more trimmed are expired too' ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}
}
