<?php
/**
 * The link: a GET writes nothing, a POST claims once and signs in, every refusal names its reason.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMe\OAuth\RateLimit;
use AIWithMeAgentLogin\Agents;
use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\Link;
use AIWithMeAgentLogin\Request;
use AIWithMeAgentLogin\Schema;

class LinkTest extends WP_UnitTestCase {

	private int $admin;
	private int $agent_id;
	private int $user_id;

	/** @var array<int,string> */
	private array $cookies = array();

	/** @var array<int,string> */
	private array $redirects = array();

	public function set_up(): void {
		parent::set_up();
		Schema::install();
		$this->admin    = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$this->agent_id = Agents::approve( 'muse@example.com', 'author', $this->admin );
		$this->assertIsInt( $this->agent_id );
		$this->user_id   = (int) Agents::row( $this->agent_id )['user_id'];
		$this->cookies   = array();
		$this->redirects = array();
		add_filter( 'pre_wp_mail', array( $this, 'mail' ), 10, 2 );
		add_filter( 'send_auth_cookies', '__return_false' );
		add_filter( 'wp_redirect', array( $this, 'redirect' ) );
		add_action( 'set_auth_cookie', array( $this, 'cookie' ) );
		$_SERVER['REQUEST_METHOD'] = 'GET';
		wp_set_current_user( 0 );
	}

	public function tear_down(): void {
		remove_filter( 'pre_wp_mail', array( $this, 'mail' ), 10 );
		remove_filter( 'send_auth_cookies', '__return_false' );
		remove_filter( 'wp_redirect', array( $this, 'redirect' ) );
		remove_action( 'set_auth_cookie', array( $this, 'cookie' ) );
		unset( $_REQUEST['redirect_to'], $_POST['redirect_to'] );
		parent::tear_down();
	}

	/** @var string The token in the last mail. */
	private string $token = '';

	/** @var string The code in the last mail, as shown. */
	private string $code = '';

	public function mail( $short, $args ) {
		preg_match( '#[?&]t=([\w-]+)#', html_entity_decode( $args['message'] ), $m );
		$this->token = $m[1];
		preg_match( '#>([0-9A-Z]{4}-[0-9A-Z]{4})<#', $args['message'], $c );
		$this->code = $c[1] ?? '';
		return true;
	}

	public function cookie( $cookie ): void {
		$this->cookies[] = $cookie;
	}

	public function redirect( $location ) {
		$this->redirects[] = $location;
		return false;
	}

	/** Mints a link for the agent through the real send and returns its token. */
	private function mint( ?int $agent_id = null ): string {
		Request::send( $agent_id ?? $this->agent_id );
		return $this->token;
	}

	private function post( string $token ): ?string {
		$was                       = $_SERVER['REQUEST_METHOD'] ?? null;
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$out                       = Link::claim( $token );
		$this->restore_method( $was );
		return $out;
	}

	private function restore_method( ?string $was ): void {
		if ( null === $was ) {
			unset( $_SERVER['REQUEST_METHOD'] );
		} else {
			$_SERVER['REQUEST_METHOD'] = $was;
		}
	}

	private function signed_in_user(): int {
		$cookie = end( $this->cookies );
		return false === $cookie ? 0 : (int) wp_validate_auth_cookie( $cookie, 'auth' );
	}

	private function events( string $name ): int {
		return count( array_filter( Events::recent( 1 ), static fn( $e ) => $name === $e['event'] ) );
	}

	private function link_rows(): array {
		global $wpdb;
		$table = Schema::links();
		return (array) $wpdb->get_results( "SELECT * FROM {$table} ORDER BY id", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	public function test_get_never_signs_in_or_writes(): void {
		$token  = $this->mint();
		$before = array( $this->link_rows(), Events::recent( 1 ) );
		$page   = Link::view( $token );
		$this->assertStringContainsString( 'Sign in as', $page );
		$this->assertStringContainsString( esc_html( get_userdata( $this->user_id )->display_name ), $page );
		$this->assertSame( 1, preg_match( '#<input type="hidden" name="t" value="' . preg_quote( $token, '#' ) . '">#', $page ) );
		$this->assertStringNotContainsString( '_wpnonce', $page );
		$this->assertSame( array( $this->link_rows(), Events::recent( 1 ) ), $before, 'no link row or event changed' );
		$this->assertSame( array(), $this->cookies );
		$this->assertSame( 0, get_current_user_id() );
	}

	public function test_the_link_page_sends_a_same_origin_referrer_policy(): void {
		$this->assertContains( 'Referrer-Policy: same-origin', Link::headers() );
		$this->assertContains( 'X-Robots-Tag: noindex', Link::headers() );
		$this->assertNotContains( 'Referrer-Policy: no-referrer', Link::headers() );
	}

	public function test_a_get_of_a_live_link_never_claims_it_and_a_post_still_signs_in(): void {
		$token = $this->mint();
		$this->assertNotNull( Link::body( $token, false ) );
		foreach ( $this->link_rows() as $row ) {
			$this->assertNull( $row['used_at'] );
		}
		$this->assertSame( array(), $this->cookies );
		$this->assertNull( Link::body( $token, true ), 'control: a POST of the same token signs in' );
		$this->assertSame( $this->user_id, $this->signed_in_user() );
	}

	public function test_a_post_with_a_foreign_origin_is_refused_and_claims_nothing(): void {
		$token                  = $this->mint();
		$_SERVER['HTTP_ORIGIN'] = 'https://evil.example';
		$page                   = $this->post( $token );
		$this->assertStringContainsString( esc_html( 'not valid' ), (string) $page );
		foreach ( $this->link_rows() as $row ) {
			$this->assertNull( $row['used_at'] );
		}
		$this->assertSame( array(), $this->cookies );
		$lookalike = rtrim( site_url(), '/' ) . '.evil.test';
		foreach ( array( 'null', $lookalike ) as $origin ) {
			$_SERVER['HTTP_ORIGIN'] = $origin;
			$this->assertStringContainsString( 'not valid', (string) $this->post( $token ), $origin );
			foreach ( $this->link_rows() as $row ) {
				$this->assertNull( $row['used_at'], $origin );
			}
		}
		$this->assertSame( array(), $this->cookies );
		$_SERVER['HTTP_ORIGIN'] = rtrim( site_url(), '/' );
		$this->assertNull( $this->post( $token ), 'our own origin passes' );
		unset( $_SERVER['HTTP_ORIGIN'] );
		$this->assertNull( $this->post( $this->mint() ), 'no Origin passes' );
	}

	public function test_cross_origin_posts_past_the_ip_limit_write_no_event(): void {
		$token                  = $this->mint();
		$_SERVER['HTTP_ORIGIN'] = 'https://evil.example';
		for ( $i = 0; $i < 30; $i++ ) {
			$this->post( $token );
		}
		$this->assertSame( 30, $this->events( 'refused_origin' ), 'control: the first 30 are logged' );
		$this->post( $token );
		$this->assertSame( 30, $this->events( 'refused_origin' ), 'the 31st writes nothing' );
		unset( $_SERVER['HTTP_ORIGIN'] );
	}

	public function test_sign_in_sets_a_session_cookie_not_a_remembered_one(): void {
		$seen = array();
		$spy  = static function ( $seconds, $user_id, $remember ) use ( &$seen ) {
			$seen[] = $remember;
			return $seconds;
		};
		add_filter( 'auth_cookie_expiration', $spy, 10, 3 );
		$this->post( $this->mint() );
		remove_filter( 'auth_cookie_expiration', $spy, 10 );
		$this->assertNotSame( array(), $seen, 'control: the cookie was set through the filter' );
		$this->assertSame( array( false ), array_values( array_unique( $seen ) ) );
	}

	public function test_post_signs_in_once_and_the_second_post_is_refused_as_used(): void {
		$token = $this->mint();
		$this->assertNull( $this->post( $token ) );
		$this->assertSame( $this->user_id, $this->signed_in_user(), 'control: the cookie is a valid auth cookie for the agent' );
		$this->assertSame( array( admin_url() ), $this->redirects );
		$this->assertSame( 1, $this->events( 'signed_in' ) );
		$signed = array_values( array_filter( Events::recent( 1 ), static fn( $e ) => 'signed_in' === $e['event'] ) )[0];
		$this->assertSame( 'author', $signed['roles'] );
		$this->assertNotEmpty( $signed['ip_bucket'] );

		global $wpdb;
		$wpdb->update( Schema::links(), array( 'used_at' => gmdate( 'Y-m-d H:i:s', time() - 60 ) ), array( 'token_hash' => Request::token_hash( $token ) ) ); // So a second claim would change the row, as MySQL counts affected rows.
		$again = $this->post( $token );
		$this->assertStringContainsString( 'already used', $again );
		$this->assertCount( 1, $this->cookies, 'the second post set no cookie' );
		$this->assertSame( 1, $this->events( 'refused_used' ) );
		$this->assertStringContainsString( 'already used', Link::view( $token ), 'GET gives the same reason, with no button' );
		$this->assertStringNotContainsString( '<form', Link::view( $token ) );
	}

	public function test_unknown_token_is_not_valid(): void {
		$this->assertStringContainsString( 'not valid', Link::view( 'nope' ) );
		$this->assertStringContainsString( 'not valid', $this->post( 'nope' ) );
		$this->assertSame( 1, $this->events( 'refused_invalid' ) );
		$this->assertSame( array(), $this->cookies );
	}

	public function test_expired_link_is_refused(): void {
		global $wpdb;
		$token = $this->mint();
		$wpdb->update( Schema::links(), array( 'expires_at' => gmdate( 'Y-m-d H:i:s', time() - 5 ) ), array( 'token_hash' => Request::token_hash( $token ) ) );
		$this->assertStringContainsString( 'expired', Link::view( $token ) );
		$this->assertStringContainsString( 'expired', $this->post( $token ) );
		$this->assertSame( 1, $this->events( 'refused_expired' ) );
		$this->assertSame( array(), $this->cookies );
		$this->assertNull( $this->link_rows()[0]['used_at'], 'a refused claim does not mark it used' );
	}

	/** Asserts a claimed-then-refused link left no cookie and now reads "expired" with used_at NULL. */
	private function assert_refused_and_expired( string $token, string $event, string $page ): void {
		$this->assertStringNotContainsString( '<form', $page );
		$this->assertSame( 1, $this->events( $event ), $event );
		$this->assertSame( 0, $this->events( 'signed_in' ) );
		$this->assertSame( array(), $this->cookies );
		$this->assertStringContainsString( 'expired', Link::view( $token ) );
		$this->assertStringNotContainsString( 'already used', Link::view( $token ) );
		$this->assertNull( $this->link_rows()[0]['used_at'] );
	}

	public function test_revoked_agent_is_refused_at_claim_and_reads_expired(): void {
		global $wpdb;
		$token = $this->mint();
		$wpdb->update( Schema::agents(), array( 'revoked_at' => gmdate( 'Y-m-d H:i:s' ) ), array( 'id' => $this->agent_id ) );
		$this->assert_refused_and_expired( $token, 'refused_invalid', $this->post( $token ) );
	}

	public function test_deleted_row_is_refused_at_claim_and_reads_expired(): void {
		global $wpdb;
		$token = $this->mint();
		$wpdb->update( Schema::agents(), array( 'deleted' => 1 ), array( 'id' => $this->agent_id ) );
		$this->assert_refused_and_expired( $token, 'refused_invalid', $this->post( $token ) );
	}

	public function test_role_less_agent_is_refused_at_claim_and_reads_expired(): void {
		$token               = $this->mint();
		Agents::$syncing_off = true;
		foreach ( get_userdata( $this->user_id )->roles as $role ) {
			get_userdata( $this->user_id )->remove_role( $role );
		}
		Agents::$syncing_off = false;
		$this->assert_refused_and_expired( $token, 'refused_invalid', $this->post( $token ) );
	}

	public function test_missing_or_wrong_agent_meta_is_refused_at_claim_and_reads_expired(): void {
		$token = $this->mint();
		delete_user_meta( $this->user_id, Agents::META );
		$this->assert_refused_and_expired( $token, 'refused_invalid', $this->post( $token ) );

		$this->tear_down_state();
		$token = $this->mint();
		update_user_meta( $this->user_id, Agents::META, (string) ( $this->agent_id + 99 ) );
		$this->assertStringContainsString( 'not valid', $this->post( $token ) );
		$this->assertSame( 1, $this->events( 'refused_invalid' ) );
		$this->assertStringContainsString( 'expired', Link::view( $token ) );
	}

	/** Puts the agent back to a clean state between two cases in one test. */
	private function tear_down_state(): void {
		global $wpdb;
		$wpdb->query( 'DELETE FROM ' . Schema::events() ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- own table.
		$wpdb->query( 'DELETE FROM ' . Schema::links() ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- own table.
		update_user_meta( $this->user_id, Agents::META, (string) $this->agent_id );
	}

	public function test_a_deleted_user_is_refused_at_claim_and_reads_expired(): void {
		global $wpdb;
		$token = $this->mint();
		$wpdb->delete( $wpdb->users, array( 'ID' => $this->user_id ) );
		clean_user_cache( $this->user_id );
		$this->assert_refused_and_expired( $token, 'refused_invalid', $this->post( $token ) );
	}

	public function test_an_email_changed_agent_is_refused_at_claim_and_reads_expired(): void {
		global $wpdb;
		$token = $this->mint();
		$wpdb->update( $wpdb->users, array( 'user_email' => 'changed@example.com' ), array( 'ID' => $this->user_id ) );
		clean_user_cache( $this->user_id );
		$this->assert_refused_and_expired( $token, 'email_mismatch', $this->post( $token ) );
	}

	public function test_a_plugin_refusal_on_wp_authenticate_user_blocks_sign_in(): void {
		$ban   = static fn( $user ) => new WP_Error( 'banned', 'no' );
		add_filter( 'wp_authenticate_user', $ban );
		$token = $this->mint();
		$page  = $this->post( $token );
		remove_filter( 'wp_authenticate_user', $ban );
		$this->assertStringContainsString( 'cannot sign in', $page );
		$this->assert_refused_and_expired( $token, 'refused_auth', $page );
	}

	public function test_sign_in_voids_other_live_links(): void {
		$first  = $this->mint();
		$second = $this->mint();
		$this->assertNull( $this->post( $second ) );
		$this->assertStringContainsString( 'expired', Link::view( $first ) );
		$this->assertStringNotContainsString( 'already used', Link::view( $first ), 'a voided link is not "already used"' );
		$this->assertStringContainsString( 'expired', $this->post( $first ) );
		$this->assertStringContainsString( 'already used', Link::view( $second ), 'control: the used one still says used' );
		$this->assertSame( 1, $this->events( 'refused_expired' ) );
	}

	public function test_links_are_voided_and_signed_in_logged_before_wp_login_runs(): void {
		$other = $this->mint();
		$token = $this->mint();
		$boom  = static function () {
			throw new RuntimeException( 'two-factor exits here' );
		};
		add_action( 'wp_login', $boom );
		try {
			$this->post( $token );
			$this->fail( 'control: the wp_login callback ran' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( 'two-factor exits here', $e->getMessage() );
		} finally {
			remove_action( 'wp_login', $boom );
		}
		$this->assertSame( 1, $this->events( 'signed_in' ) );
		$this->assertStringContainsString( 'expired', Link::view( $other ), 'the other link is already void' );
	}

	public function test_redirect_to_is_ignored(): void {
		$_REQUEST['redirect_to'] = 'https://evil.test/';
		$_POST['redirect_to']    = 'https://evil.test/';
		$this->assertNull( $this->post( $this->mint() ) );
		$this->assertSame( array( admin_url() ), $this->redirects );
	}

	public function test_claim_get_and_post_are_ip_limited(): void {
		$token = $this->mint();
		for ( $i = 0; $i < 30; $i++ ) {
			$this->assertStringContainsString( '<form', Link::view( $token ) );
		}
		$this->assertStringContainsString( 'Too many', Link::view( $token ) );
		$this->assertStringContainsString( 'Too many', $this->post( $token ) );
		$this->assertSame( array(), $this->cookies, 'a limited POST does not sign in' );
		$this->assertNull( $this->link_rows()[0]['used_at'], 'and does not claim' );
	}

	public function test_requests_past_the_ip_limit_log_one_summary_event(): void {
		for ( $i = 0; $i < 45; $i++ ) {
			$this->post( 'no-such-token-' . $i );
		}
		$this->assertSame( 30, $this->events( 'refused_invalid' ), 'the first 30 are refused and logged each' );
		$this->assertSame( 1, $this->events( 'refused_limited' ), 'the 15 after the limit give one summary row' );
	}

	public function test_handle_sends_the_link_headers(): void {
		$sent         = array();
		Link::set_sender(
			static function ( $line ) use ( &$sent ) {
				$sent[] = $line;
			}
		);
		ob_start();
		try {
			Link::respond( $this->mint() );
		} finally {
			ob_end_clean();
			Link::set_sender( null );
		}
		$this->assertSame( Link::headers(), $sent );
		$this->assertContains( 'Referrer-Policy: same-origin', $sent );
	}

	public function test_two_concurrent_claims_only_one_wins(): void {
		global $wpdb;
		$token = $this->mint();
		$table = Schema::links();
		$sql   = $wpdb->prepare( "UPDATE {$table} SET used_at = %s WHERE token_hash = %s AND used_at IS NULL AND expires_at > %s", gmdate( 'Y-m-d H:i:s' ), Request::token_hash( $token ), gmdate( 'Y-m-d H:i:s' ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$this->assertSame( 1, $wpdb->query( $sql ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$this->assertSame( 0, $wpdb->query( $sql ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$this->assertStringContainsString( 'already used', $this->post( $token ), 'the loser, through the real claim, signs nobody in' );
		$this->assertSame( array(), $this->cookies );
	}

	public function test_no_page_carries_the_token_outside_the_hidden_field(): void {
		global $wpdb;
		$expired = $this->mint();
		$used    = $this->mint();
		$this->post( $used );
		$live = $this->mint();
		$wpdb->update( Schema::links(), array( 'expires_at' => gmdate( 'Y-m-d H:i:s', time() - 5 ) ), array( 'token_hash' => Request::token_hash( $expired ) ) );
		$unknown = 'unknown-token-value';

		$get = Link::view( $live );
		$this->assertSame( 1, substr_count( $get, $live ), 'the GET page names the token exactly once' );
		$stripped = str_replace( '<input type="hidden" name="t" value="' . $live . '">', '', $get );
		$this->assertStringNotContainsString( $live, $stripped, 'and that once is the hidden field' );
		$this->assertStringNotContainsString( Request::token_hash( $live ), $get );

		$pages = array(
			Link::view( $used ),
			Link::view( $expired ),
			Link::view( $unknown ),
			$this->post( $used ),
			$this->post( $expired ),
			$this->post( $unknown ),
		);
		foreach ( array( $used, $expired, $unknown, $live ) as $token ) {
			foreach ( $pages as $i => $page ) {
				$this->assertStringNotContainsString( $token, $page, "refusal page {$i}" );
			}
		}
		$this->assertStringNotContainsString( 'href=', implode( '', $pages ) );
		$this->assertStringNotContainsString( '<form', implode( '', $pages ) );
	}

	/** The one refusal a code gets, escaped as the page shows it. */
	private function code_refusal(): string {
		return esc_html( 'That code is not valid or has expired. Ask for a new one.' );
	}

	private function claim_code( string $email, string $code ): ?string {
		$was                       = $_SERVER['REQUEST_METHOD'] ?? null;
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$out                       = Link::claim_code( $email, $code );
		$this->restore_method( $was );
		return $out;
	}

	public function test_a_code_from_the_mail_signs_in_once(): void {
		$this->mint();
		$this->assertMatchesRegularExpression( '#^[0-9A-Z]{4}-[0-9A-Z]{4}$#', $this->code, 'control: the mail carried a code' );
		$this->assertNull( $this->claim_code( 'muse@example.com', $this->code ) );
		$this->assertSame( $this->user_id, $this->signed_in_user() );
		$this->assertSame( array( add_query_arg( 'aiwm_agent_signed_in', '1', admin_url() ) ), $this->redirects, 'a code sign-in redirects with the notice arg' );
		$this->assertSame( 1, $this->events( 'signed_in' ) );

		$this->assertStringContainsString( $this->code_refusal(), (string) $this->claim_code( 'muse@example.com', $this->code ), 'a second use' );
		$this->assertCount( 1, $this->cookies );
		$this->assertSame( 1, $this->events( 'refused_code' ) );
	}

	public function test_an_expired_code_is_refused(): void {
		global $wpdb;
		$token = $this->mint();
		$wpdb->update( Schema::links(), array( 'expires_at' => gmdate( 'Y-m-d H:i:s', time() - 5 ) ), array( 'token_hash' => Request::token_hash( $token ) ) );
		$this->assertStringContainsString( $this->code_refusal(), (string) $this->claim_code( 'muse@example.com', $this->code ) );
		$this->assertSame( array(), $this->cookies );
		$this->assertNull( $this->link_rows()[0]['used_at'] );
	}

	public function test_a_code_is_bound_to_its_agent_and_an_unknown_address_reads_the_same(): void {
		$other = Agents::approve( 'other@example.com', 'author', $this->admin );
		$this->assertIsInt( $other );
		$this->mint();
		$wrong   = $this->claim_code( 'other@example.com', $this->code );
		$unknown = $this->claim_code( 'nobody@example.com', $this->code );
		$this->assertStringContainsString( $this->code_refusal(), (string) $wrong, 'another approved agent\'s address' );
		$this->assertSame( $wrong, $unknown, 'an unknown address gets the same page' );
		$this->assertSame( array(), $this->cookies );
		$this->assertSame( 1, $this->events( 'refused_code' ), 'only the approved agent\'s miss is logged' );
		$this->assertNull( $this->claim_code( 'muse@example.com', $this->code ), 'control: the right address still signs in' );
	}

	public function test_a_typed_code_is_read_loosely(): void {
		global $wpdb;
		$shown  = '01AB-CD10';
		$typed  = array(
			'lower case'  => '01ab-cd10',
			'spaces'      => ' 01AB CD10 ',
			'no dash'     => '01ABCD10',
			'O for 0'     => 'O1AB-CD1O',
			'I and L'     => '0IAB-CDL0',
			'all at once' => 'oiab - cdlo',
			'en dash'     => "01AB\u{2013}CD10",
			'nbsp'        => "01AB\u{00A0}CD10",
			'zero width'  => "01AB\u{200B}CD10",
		);
		$failed = array();
		foreach ( $typed as $case => $code ) {
			$wpdb->query( 'DELETE FROM ' . Schema::links() ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- own table.
			// Each case is its own try: the agent's 5 tries per window would close the route at the 6th case.
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( RateLimit::OPTION_PREFIX . 'agent_code_try_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$token = $this->mint();
			$wpdb->update( Schema::links(), array( 'code_hash' => Request::code_hash( $this->agent_id, $shown ) ), array( 'token_hash' => Request::token_hash( $token ) ) );
			if ( null !== $this->claim_code( 'muse@example.com', $code ) ) {
				$failed[] = $case;
			}
		}
		$this->assertSame( array(), $failed );
		$this->assertSame( '01ABCD10', Request::normalise_code( 'oi-ab cd-lo' ) );
	}

	public function test_five_code_tries_close_the_code_route_but_never_the_link(): void {
		$token = $this->mint();
		for ( $i = 0; $i < 5; $i++ ) {
			$this->assertStringContainsString( $this->code_refusal(), (string) $this->claim_code( 'muse@example.com', 'ZZZZ-ZZZZ' ), "try {$i}" );
		}
		$this->assertSame( 0, $this->events( 'refused_code_limited' ), 'control: five tries close nothing yet' );
		$this->assertStringContainsString( $this->code_refusal(), (string) $this->claim_code( 'muse@example.com', $this->code ), 'the 6th try, the right code, is refused' );
		$this->assertNull( $this->link_rows()[0]['used_at'], 'and claims nothing' );
		$this->assertSame( array(), $this->cookies );
		$this->claim_code( 'muse@example.com', 'ZZZZ-ZZZZ' );
		$this->claim_code( 'muse@example.com', $this->code );
		$this->assertSame( 1, $this->events( 'refused_code_limited' ), 'logged once over 8 tries' );
		$this->assertSame( 5, $this->events( 'refused_code' ), 'a try on the closed route reaches no claim' );
		$this->assertStringContainsString( '<form', Link::view( $token ), 'the link from the same mail is still live' );
		$this->assertNull( $this->post( $token ), 'and still signs in' );
		$this->assertSame( $this->user_id, $this->signed_in_user() );
	}

	/** The admin_notices output for the current user, with or without the arg. */
	private function notice( bool $with_arg ): string {
		if ( $with_arg ) {
			$_GET['aiwm_agent_signed_in'] = '1';
		}
		ob_start();
		try {
			Link::signed_in_notice();
		} finally {
			unset( $_GET['aiwm_agent_signed_in'] );
		}
		return (string) ob_get_clean();
	}

	public function test_the_signed_in_notice_names_the_agent_and_the_site_to_agents_only(): void {
		global $wpdb;
		update_option( 'blogname', 'Test & Site' );
		// Written past wp_update_user's own sanitising, so the notice's escaping is what is tested.
		$wpdb->update( $wpdb->users, array( 'display_name' => 'Muse <b>' ), array( 'ID' => $this->user_id ) );
		clean_user_cache( $this->user_id );
		wp_set_current_user( $this->user_id );
		$this->assertSame( '<div class="notice notice-success is-dismissible"><p>You are signed in as Muse &lt;b&gt; on Test &amp; Site.</p></div>', $this->notice( true ) );
		$this->assertSame( '', $this->notice( false ), 'no arg, no notice' );
		wp_set_current_user( $this->admin );
		$this->assertSame( '', $this->notice( true ), 'an admin who adds the arg by hand sees nothing' );
		$this->assertNotFalse( has_action( 'admin_notices', array( Link::class, 'signed_in_notice' ) ), 'hooked' );
	}

	public function test_four_wrong_tries_then_the_right_code_signs_in(): void {
		$this->mint();
		for ( $i = 0; $i < 4; $i++ ) {
			$this->claim_code( 'muse@example.com', 'ZZZZ-ZZZZ' );
		}
		$this->assertNull( $this->claim_code( 'muse@example.com', $this->code ), 'the 5th try is still allowed' );
		$this->assertSame( $this->user_id, $this->signed_in_user() );
		$this->assertSame( 0, $this->events( 'refused_code_limited' ) );
	}

	public function test_one_mail_is_one_row_the_link_works_without_the_code_and_dies_with_it(): void {
		$token = $this->mint();
		$code  = $this->code;
		$this->assertCount( 1, $this->link_rows() );
		$this->assertNull( $this->post( $token ), 'the link signs in when the code was never used' );
		$this->assertStringContainsString( $this->code_refusal(), (string) $this->claim_code( 'muse@example.com', $code ), 'and then the code is spent' );

		$token = $this->mint();
		$this->assertNull( $this->claim_code( 'muse@example.com', $this->code ) );
		$this->assertStringNotContainsString( '<form', Link::view( $token ), 'once the code is used, the link is too' );
		$this->assertStringContainsString( 'already used', (string) $this->post( $token ) );
		$this->assertCount( 2, $this->cookies );
	}

	public function test_a_row_with_no_code_hash_never_matches(): void {
		global $wpdb;
		$token = $this->mint();
		$wpdb->update( Schema::links(), array( 'code_hash' => null ), array( 'token_hash' => Request::token_hash( $token ) ) );
		foreach ( array( $this->code, '', '0000-0000' ) as $code ) {
			$this->assertStringContainsString( $this->code_refusal(), (string) $this->claim_code( 'muse@example.com', $code ), $code );
		}
		$this->assertNull( $this->link_rows()[0]['used_at'] );
		$this->assertSame( array(), $this->cookies );
	}

	public function test_a_revoked_agents_code_is_refused(): void {
		global $wpdb;
		$this->mint();
		$wpdb->update( Schema::agents(), array( 'revoked_at' => gmdate( 'Y-m-d H:i:s' ) ), array( 'id' => $this->agent_id ) );
		$this->assertStringContainsString( $this->code_refusal(), (string) $this->claim_code( 'muse@example.com', $this->code ) );
		$this->assertNull( $this->link_rows()[0]['used_at'], 'the row is never claimed' );
		$this->assertSame( array(), $this->cookies );
	}

	public function test_a_plugin_refusal_after_a_code_claim_puts_that_row_back_as_expired(): void {
		$ban   = static fn( $user ) => new WP_Error( 'banned', 'no' );
		$token = $this->mint();
		add_filter( 'wp_authenticate_user', $ban );
		$page = $this->claim_code( 'muse@example.com', $this->code );
		remove_filter( 'wp_authenticate_user', $ban );
		$this->assertStringContainsString( 'cannot sign in', (string) $page );
		$this->assert_refused_and_expired( $token, 'refused_auth', (string) $page );
	}

	public function test_a_code_post_from_another_origin_is_refused_and_claims_nothing(): void {
		$this->mint();
		$_SERVER['HTTP_ORIGIN'] = 'https://evil.example';
		$page                   = $this->claim_code( 'muse@example.com', $this->code );
		unset( $_SERVER['HTTP_ORIGIN'] );
		$this->assertStringContainsString( $this->code_refusal(), (string) $page );
		$this->assertSame( 1, $this->events( 'refused_origin' ) );
		$this->assertNull( $this->link_rows()[0]['used_at'] );
	}

	public function test_a_core_that_stores_no_outside_mark_signs_nobody_in_by_link_or_code(): void {
		$routes = array(
			'link' => fn( string $token ) => $this->post( $token ),
			'code' => fn( string $token ) => $this->claim_code( 'muse@example.com', $this->code ),
		);
		// An older core: its grants table has no outside column.
		$old = static fn( $q ) => preg_match( '/^SHOW COLUMNS FROM .*aiwm_grants.* LIKE .outside./', $q ) ? 'SELECT 1 FROM DUAL WHERE 1 = 0' : $q;
		foreach ( $routes as $route => $claim ) {
			$this->tear_down_state();
			$token = $this->mint();
			add_filter( 'query', $old );
			$page = (string) $claim( $token );
			remove_filter( 'query', $old );
			$this->assertStringContainsString( esc_html( 'This account cannot sign in right now.' ), $page, $route );
			$this->assert_refused_and_expired( $token, 'refused_core', $page );
			$this->assertSame( 0, $this->signed_in_user(), $route );
		}
		// Control: with core storing the mark, the same link signs in.
		$this->tear_down_state();
		$this->assertNull( $this->post( $this->mint() ) );
		$this->assertSame( $this->user_id, $this->signed_in_user() );
	}
}
