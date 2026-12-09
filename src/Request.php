<?php
/**
 * Asking for a sign-in link: the wp-login.php form, the rate limits, and the cron send.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

use AIWithMe\OAuth\RateLimit;

defined( 'ABSPATH' ) || exit;

final class Request {

	/** The one answer, whatever happened to the request. */
	public const ANSWER = 'If that address belongs to an approved agent, a sign-in link is on its way. It works once, for 15 minutes.';

	/** The cron event that sends one agent's link. */
	public const SEND_EVENT = 'aiwm_agent_login_send';

	/** The wp-login.php action for the form and the link. */
	public const ACTION = 'aiwm_agent_link';

	/** Seconds a link stays valid. */
	public const LINK_TTL = 900;

	/** Most live links one agent may hold after a new one is added. */
	private const LIVE_LINKS = 3;

	/** Crockford base32: the code's 32 characters, with no I, L, O or U. */
	private const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

	public static function hook(): void {
		add_action( 'login_form', array( self::class, 'print_line' ) );
		add_action( 'login_form_' . self::ACTION, array( self::class, 'handle_form' ) );
		add_action( self::SEND_EVENT, array( self::class, 'send' ) );
		add_action( 'admin_notices', array( Link::class, 'signed_in_notice' ) );
	}

	/** On the login form: the line that leads to the request form. */
	public static function print_line(): void {
		printf(
			'<p class="aiwm-agent-login-link"><a href="%s">%s</a></p>',
			esc_url( add_query_arg( 'action', self::ACTION, wp_login_url() ) ),
			esc_html__( 'AI agent? Email me a sign-in link', 'ai-with-me-agent-login' )
		);
	}

	/** On wp-login.php?action=aiwm_agent_link: a token goes to Link, a posted address and code to Link's code claim, anything else to respond_form(). */
	public static function handle_form(): void {
		// phpcs:disable WordPress.Security.NonceVerification -- a public form for signed-out visitors; the answer never depends on the input.
		if ( isset( $_REQUEST['t'] ) ) {
			Link::handle( sanitize_text_field( wp_unslash( $_REQUEST['t'] ) ) );
			return;
		}
		if ( self::posted() && isset( $_POST['email'], $_POST['code'] ) ) {
			Link::handle_code( self::posted_email(), is_string( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '' );
			return;
		}
		// phpcs:enable WordPress.Security.NonceVerification
		self::respond_form();
		exit;
	}

	/** The form or answer page for a request with no token: handles a posted address, then prints. Ends nothing, so a test can drive it. */
	public static function respond_form(): void {
		// phpcs:disable WordPress.Security.NonceVerification -- a public form for signed-out visitors; the answer never depends on the input.
		$answered = self::posted() && isset( $_POST['email'] );
		$email    = $answered ? self::posted_email() : '';
		if ( $answered ) {
			self::handle( $email );
		}
		$coding = ! $answered && isset( $_GET['code'] );
		// phpcs:enable WordPress.Security.NonceVerification
		login_header( $coding ? __( 'Sign in', 'ai-with-me-agent-login' ) : __( 'Email me a sign-in link', 'ai-with-me-agent-login' ) );
		echo $coding ? self::code_form( '', true ) : self::page( $answered, $email ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped where built.
		login_footer();
	}

	/** Whether this request is a POST. */
	private static function posted(): bool {
		return 'POST' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) );
	}

	/** The posted address, sanitised; anything that is not a string reads as empty. */
	private static function posted_email(): string {
		return isset( $_POST['email'] ) && is_string( $_POST['email'] ) ? sanitize_email( wp_unslash( $_POST['email'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- a public form for signed-out visitors.
	}

	/**
	 * The page body (inside wp-login's header and footer): the answer and the code form when a request was posted, the form otherwise.
	 *
	 * @param bool   $answered Whether an address was posted.
	 * @param string $email    The address as typed, carried in the code form.
	 */
	public static function page( bool $answered, string $email = '' ): string {
		if ( $answered ) {
			return '<p class="message">' . esc_html( self::ANSWER ) . '</p>' . self::code_form( $email, false );
		}
		return sprintf(
			'<form method="post" action="%s"><p><label for="aiwm_agent_email">%s</label><input type="email" name="email" id="aiwm_agent_email" class="input" required></p><p class="submit"><input type="submit" class="button button-primary button-large" value="%s"></p></form><p class="aiwm-agent-code-line"><a href="%s">%s</a></p>',
			esc_url( add_query_arg( 'action', self::ACTION, wp_login_url() ) ),
			esc_html__( 'Email address', 'ai-with-me-agent-login' ),
			esc_attr__( 'Email me a link', 'ai-with-me-agent-login' ),
			esc_url(
				add_query_arg(
					array(
						'action' => self::ACTION,
						'code'   => '1',
					),
					wp_login_url()
				)
			),
			esc_html__( 'Have a code? Type it', 'ai-with-me-agent-login' )
		);
	}

	/**
	 * The form that signs in with a typed code: the address hidden after a request, or visible on its own page and after a refusal.
	 *
	 * @param string $email   The address as typed.
	 * @param bool   $visible Whether the address is a field the visitor fills in.
	 */
	public static function code_form( string $email, bool $visible ): string {
		$address = $visible
			? sprintf(
				'<p><label for="aiwm_agent_code_email">%s</label><input type="email" name="email" id="aiwm_agent_code_email" class="input" value="%s" required></p>',
				esc_html__( 'Email address', 'ai-with-me-agent-login' ),
				esc_attr( $email )
			)
			: sprintf( '<input type="hidden" name="email" value="%s">', esc_attr( $email ) );
		return sprintf(
			'<form method="post" action="%s">%s<p><label for="aiwm_agent_code">%s</label><input type="text" name="code" id="aiwm_agent_code" class="input" autocomplete="one-time-code" required></p><p class="submit"><input type="submit" class="button button-primary button-large" value="%s"></p></form>',
			esc_url( add_query_arg( 'action', self::ACTION, wp_login_url() ) ),
			$address,
			esc_html__( 'Code from the email', 'ai-with-me-agent-login' ),
			esc_attr__( 'Sign in', 'ai-with-me-agent-login' )
		);
	}

	/**
	 * Rate-limits the request and, for a live agent, schedules the send. Returns nothing the caller can tell apart.
	 *
	 * @param string $email The address as typed.
	 */
	public static function handle( string $email ): void {
		$hash = Agents::email_hash( $email );
		if ( RateLimit::record( 'agent_login_address', $hash, 900 ) > 3 ) {
			return;
		}
		if ( RateLimit::record( 'agent_login_ip', RateLimit::bucket( RateLimit::client_ip() ), 3600 ) > 10 ) {
			return;
		}
		$agent = Agents::live_for_email_hash( $hash );
		if ( null === $agent ) {
			Events::count_unapproved();
			return;
		}
		wp_schedule_single_event( time(), self::SEND_EVENT, array( (int) $agent['id'] ) );
	}

	/**
	 * The cron handler: re-checks the agent, mints one token, stores its hash and mails the link.
	 *
	 * @param int $agent_id The agent row.
	 */
	public static function send( int $agent_id ): void {
		$row = Agents::row( $agent_id );
		if ( null === $row || null !== $row['revoked_at'] || '0' !== (string) $row['deleted'] ) {
			return;
		}
		$live = Agents::live_for_email_hash( (string) $row['email_hash'] );
		if ( null === $live || (int) $live['id'] !== $agent_id ) {
			Events::log( 'email_mismatch', $agent_id );
			return;
		}
		$user = get_userdata( (int) $row['user_id'] );
		if ( ! $user ) {
			return;
		}

		global $wpdb;
		try {
			self::trim_live_links( $agent_id );
			$token    = rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' );
			$code     = self::mint_code();
			$inserted = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- own table.
				Schema::links(),
				array(
					'agent_id'   => $agent_id,
					'token_hash' => self::token_hash( $token ),
					'code_hash'  => self::code_hash( $agent_id, $code ),
					'created_at' => gmdate( 'Y-m-d H:i:s' ),
					'expires_at' => gmdate( 'Y-m-d H:i:s', time() + self::LINK_TTL ),
				)
			);
		} catch ( \Throwable $e ) {
			$inserted = false;
		}
		if ( ! $inserted ) {
			Events::log( 'send_failed', $agent_id );
			return;
		}
		$link_id = (int) $wpdb->insert_id;

		// Last check before the mail: a slot is spent only by a send that reaches wp_mail.
		if ( RateLimit::record( 'agent_login_site', 'site', 3600 ) > 50 ) {
			$wpdb->update( Schema::links(), array( 'expires_at' => gmdate( 'Y-m-d H:i:s' ) ), array( 'id' => $link_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name is $wpdb->prefix plus a constant, from Schema.
			return;
		}

		$url = add_query_arg(
			array(
				'action' => self::ACTION,
				't'      => $token,
			),
			site_url( 'wp-login.php', 'login' )
		);

		$set_from = ! has_filter( 'wp_mail_from' );
		if ( $set_from ) {
			add_filter( 'wp_mail_from', array( self::class, 'from_address' ) );
		}
		$site = Mail::site_name();
		$sent = Mail::send(
			$user->user_email,
			/* translators: %s: the site name. */
			sprintf( __( 'Your sign-in link for %s', 'ai-with-me-agent-login' ), $site ),
			array(
				/* translators: %s: the site name. */
				'heading' => sprintf( __( 'Sign in to %s', 'ai-with-me-agent-login' ), $site ),
				/* translators: %s: the site's login address, shown as plain text. */
				'line'    => sprintf( __( 'Use this link, or type this code at %s. Either works once, for 15 minutes. Nobody will ever ask you for this code.', 'ai-with-me-agent-login' ), site_url( 'wp-login.php', 'login' ) ),
				'code'    => $code,
				'action'  => __( 'Sign in', 'ai-with-me-agent-login' ),
				'url'     => $url,
				/* translators: %s: the site name. */
				'footer'  => sprintf( __( 'Sent by %s through AI With Me Agent sign-in. If you did not ask for this link, you can ignore this email.', 'ai-with-me-agent-login' ), $site ),
			)
		);
		if ( $set_from ) {
			remove_filter( 'wp_mail_from', array( self::class, 'from_address' ) );
		}
		Events::log( $sent ? 'link_sent' : 'send_failed', $agent_id );
	}

	/** The From address for these messages: wordpress@ plus the host of home_url(), never SERVER_NAME. */
	public static function from_address(): string {
		return 'wordpress@' . wp_parse_url( home_url(), PHP_URL_HOST );
	}

	/** The stored form of a token. */
	public static function token_hash( string $token ): string {
		return hash_hmac( 'sha256', $token, wp_salt( 'auth' ) );
	}

	/** A new code as the mail shows it, XXXX-XXXX: 8 characters of Crockford base32, 40 bits. */
	private static function mint_code(): string {
		$code = '';
		for ( $i = 0; $i < 8; $i++ ) {
			$code .= self::CODE_ALPHABET[ random_int( 0, 31 ) ];
		}
		return substr( $code, 0, 4 ) . '-' . substr( $code, 4 );
	}

	/**
	 * A typed code in its stored form: no spaces, dashes or invisible characters of any kind, upper case, O read as 0 and I or L as 1.
	 *
	 * @param string $code The code as typed.
	 */
	public static function normalise_code( string $code ): string {
		// Strip first (spaces of any kind, any dash, invisible format characters), then upper-case the ASCII that is left.
		return strtr( strtoupper( (string) preg_replace( '/[\s\p{Z}\p{Pd}\p{Cf}]+/u', '', $code ) ), 'OIL', '011' );
	}

	/**
	 * The stored form of a code, bound to its agent.
	 *
	 * @param int    $agent_id The agent row.
	 * @param string $code     The code, as shown or as typed.
	 */
	public static function code_hash( int $agent_id, string $code ): string {
		return hash_hmac( 'sha256', $agent_id . ':' . self::normalise_code( $code ), wp_salt( 'auth' ) );
	}

	/** Voids the oldest live links so that at most LIVE_LINKS - 1 remain. */
	private static function trim_live_links( int $agent_id ): void {
		global $wpdb;
		$table = Schema::links();
		$ids   = $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$table} WHERE agent_id = %d AND used_at IS NULL AND expires_at > %s ORDER BY id DESC", $agent_id, gmdate( 'Y-m-d H:i:s' ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		$stale = array_map( 'intval', array_slice( $ids, self::LIVE_LINKS - 1 ) );
		if ( array() === $stale ) {
			return;
		}
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET expires_at = %s WHERE id IN (" . implode( ',', $stale ) . ')', gmdate( 'Y-m-d H:i:s' ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
	}
}
