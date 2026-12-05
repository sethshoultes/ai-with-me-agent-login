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

	public static function hook(): void {
		add_action( 'login_form', array( self::class, 'print_line' ) );
		add_action( 'login_form_' . self::ACTION, array( self::class, 'handle_form' ) );
		add_action( self::SEND_EVENT, array( self::class, 'send' ) );
	}

	/** On the login form: the line that leads to the request form. */
	public static function print_line(): void {
		printf(
			'<p class="aiwm-agent-login-link"><a href="%s">%s</a></p>',
			esc_url( add_query_arg( 'action', self::ACTION, wp_login_url() ) ),
			esc_html__( 'AI agent? Email me a sign-in link', 'ai-with-me-agent-login' )
		);
	}

	/** On wp-login.php?action=aiwm_agent_link: a token goes to Link, a posted address to handle(), anything else shows the form. */
	public static function handle_form(): void {
		// phpcs:disable WordPress.Security.NonceVerification -- a public form for signed-out visitors; the answer never depends on the input.
		if ( isset( $_REQUEST['t'] ) ) {
			Link::handle( sanitize_text_field( wp_unslash( $_REQUEST['t'] ) ) );
			return;
		}
		// phpcs:enable WordPress.Security.NonceVerification
		self::respond_form();
		exit;
	}

	/** The form or answer page for a request with no token: handles a posted address, then prints. Ends nothing, so a test can drive it. */
	public static function respond_form(): void {
		// phpcs:disable WordPress.Security.NonceVerification -- a public form for signed-out visitors; the answer never depends on the input.
		$answered = 'POST' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) && isset( $_POST['email'] );
		if ( $answered ) {
			self::handle( is_string( $_POST['email'] ) ? sanitize_email( wp_unslash( $_POST['email'] ) ) : '' );
		}
		// phpcs:enable WordPress.Security.NonceVerification
		login_header( __( 'Email me a sign-in link', 'ai-with-me-agent-login' ) );
		echo self::page( $answered ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped where built.
		login_footer();
	}

	/**
	 * The page body (inside wp-login's header and footer): the answer when a request was posted, the form otherwise.
	 *
	 * @param bool $answered Whether an address was posted.
	 */
	public static function page( bool $answered ): string {
		if ( $answered ) {
			return '<p class="message">' . esc_html( self::ANSWER ) . '</p>';
		}
		return sprintf(
			'<form method="post" action="%s"><p><label for="aiwm_agent_email">%s</label><input type="email" name="email" id="aiwm_agent_email" class="input" required></p><p class="submit"><input type="submit" class="button button-primary button-large" value="%s"></p></form>',
			esc_url( add_query_arg( 'action', self::ACTION, wp_login_url() ) ),
			esc_html__( 'Email address', 'ai-with-me-agent-login' ),
			esc_attr__( 'Email me a link', 'ai-with-me-agent-login' )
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
			$inserted = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- own table.
				Schema::links(),
				array(
					'agent_id'   => $agent_id,
					'token_hash' => self::token_hash( $token ),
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
		$sent = wp_mail(
			$user->user_email,
			/* translators: %s: the site name. */
			sprintf( __( 'Your sign-in link for %s', 'ai-with-me-agent-login' ), wp_specialchars_decode( get_option( 'blogname' ), ENT_QUOTES ) ),
			sprintf( "Use this link to sign in. It works once, for 15 minutes.\n\n%s\n", $url )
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
