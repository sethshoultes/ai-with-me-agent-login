<?php
/**
 * The sign-in link: a GET shows a button, a POST claims the link and signs the agent in.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

use AIWithMe\OAuth\RateLimit;
use WP_Error;

defined( 'ABSPATH' ) || exit;

final class Link {

	/** Opens or clicks allowed per IP bucket in the window. */
	private const IP_LIMIT = 30;

	/** @var callable|null A test seam: receives each header line in place of header(). Set only through set_sender(). */
	private static $sender = null;

	/** The window, in seconds. */
	private const IP_WINDOW = 600;

	/**
	 * On the link: sends the headers, prints the page and ends the request, or signs in and redirects.
	 *
	 * @param string $token The token from the link.
	 */
	public static function handle( string $token ): void {
		self::respond( $token );
		exit;
	}

	/**
	 * Everything handle() does short of ending the request, so a test can drive it.
	 *
	 * @param string $token The token from the link.
	 */
	public static function respond( string $token ): void {
		self::send_headers();
		$posted = 'POST' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) );
		$body   = self::body( $token, $posted );
		if ( null !== $body ) {
			login_header( __( 'Sign in', 'ai-with-me-agent-login' ) );
			echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped where built.
			login_footer();
		}
	}

	/** Cache, indexing and referrer headers. same-origin keeps the token out of any cross-site Referer while our own POST still carries its Origin. */
	public static function send_headers(): void {
		nocache_headers();
		foreach ( self::headers() as $line ) {
			if ( null !== self::$sender ) {
				( self::$sender )( $line );
			} else {
				header( $line );
			}
		}
	}

	/** Tests only: route each header line to $sender instead of header(); null restores header(). */
	public static function set_sender( ?callable $sender ): void {
		self::$sender = $sender;
	}

	/** The fixed header lines the link page adds to the no-cache set. @return string[] */
	public static function headers(): array {
		return array( 'Referrer-Policy: same-origin', 'X-Robots-Tag: noindex' );
	}

	/**
	 * The body for a request: only a POST claims; a GET only views. Null after a sign-in redirect is sent.
	 *
	 * @param string $token  The token from the link.
	 * @param bool   $posted Whether the request is a POST.
	 */
	public static function body( string $token, bool $posted ): ?string {
		return $posted ? self::claim( $token ) : self::view( $token );
	}

	/**
	 * The GET page: the button for a live link, the reason otherwise. Nothing is written.
	 *
	 * @param string $token The token from the link.
	 */
	public static function view( string $token ): string {
		if ( self::limited() ) {
			return self::refusal( __( 'Too many tries. Wait a few minutes and open the link again.', 'ai-with-me-agent-login' ) );
		}
		$row = self::find( $token );
		if ( 'live' !== $row['state'] ) {
			return self::refusal( self::reason( $row['state'] ) );
		}
		$user = get_userdata( (int) ( Agents::row( (int) $row['agent_id'] )['user_id'] ?? 0 ) );
		if ( ! $user ) {
			return self::refusal( self::reason( 'invalid' ) );
		}
		return sprintf(
			'<form method="post" action="%s"><input type="hidden" name="t" value="%s"><p>%s</p><p class="submit"><input type="submit" class="button button-primary button-large" value="%s"></p></form>',
			esc_url( add_query_arg( 'action', Request::ACTION, wp_login_url() ) ),
			esc_attr( $token ),
			/* translators: %s: the agent's display name. */
			esc_html( sprintf( __( 'Sign in as %s', 'ai-with-me-agent-login' ), $user->display_name ) ),
			esc_attr__( 'Sign in', 'ai-with-me-agent-login' )
		);
	}

	/**
	 * The POST: claims the link and signs in. Returns the refusal page, or null after the redirect is sent.
	 *
	 * @param string $token The token from the link.
	 */
	public static function claim( string $token ): ?string {
		if ( self::limited() ) {
			return self::refusal( __( 'Too many tries. Wait a few minutes and open the link again.', 'ai-with-me-agent-login' ) );
		}
		if ( ! self::own_origin() ) {
			Events::log( 'refused_origin', null, array( 'ip_bucket' => self::bucket() ) );
			return self::refusal( self::reason( 'invalid' ) );
		}
		global $wpdb;
		$table   = Schema::links();
		$now     = gmdate( 'Y-m-d H:i:s' );
		$claimed = $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET used_at = %s WHERE token_hash = %s AND used_at IS NULL AND expires_at > %s", $now, Request::token_hash( $token ), $now ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		$row     = self::find( $token, true );
		if ( 1 !== $claimed ) {
			$state = 'live' === $row['state'] ? 'invalid' : $row['state'];
			Events::log( 'refused_' . $state, $row['agent_id'], array( 'ip_bucket' => self::bucket() ) );
			return self::refusal( self::reason( $state ) );
		}

		$agent_id = (int) $row['agent_id'];
		$agent    = Agents::row( $agent_id );
		$user     = $agent ? get_userdata( (int) $agent['user_id'] ) : false;
		if ( ! $agent || null !== $agent['revoked_at'] || '0' !== (string) $agent['deleted'] || ! $user
			|| (string) get_user_meta( $user->ID, Agents::META, true ) !== (string) $agent_id || array() === $user->roles ) {
			return self::refuse_claimed( $token, $agent_id, 'refused_invalid', self::reason( 'invalid' ) );
		}
		if ( ! hash_equals( (string) $agent['email_hash'], Agents::email_hash( $user->user_email ) ) ) {
			return self::refuse_claimed( $token, $agent_id, 'email_mismatch', self::reason( 'invalid' ) );
		}
		$checked = apply_filters( 'wp_authenticate_user', $user, '' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook, fired as wp-login.php does.
		if ( $checked instanceof WP_Error ) {
			return self::refuse_claimed( $token, $agent_id, 'refused_auth', __( 'This account cannot sign in right now.', 'ai-with-me-agent-login' ) );
		}

		// Void and log first: a plugin that exits on wp_login (two-factor) must not leave links live.
		Agents::void_links( $agent_id );
		Events::log(
			'signed_in',
			$agent_id,
			array(
				'roles'     => implode( ',', $user->roles ),
				'ip_bucket' => self::bucket(),
			)
		);
		wp_clear_auth_cookie();
		wp_set_auth_cookie( $user->ID, false );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook, fired as wp-login.php does.
		wp_safe_redirect( admin_url() );
		return null;
	}

	/** Whether the Origin header is absent or is the origin the login page is served from (scheme and host of site_url, which wp_login_url uses). */
	private static function own_origin(): bool {
		$origin = isset( $_SERVER['HTTP_ORIGIN'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) : null;
		if ( null === $origin ) {
			return true;
		}
		$site = wp_parse_url( site_url() );
		$ours = ( $site['scheme'] ?? '' ) . '://' . ( $site['host'] ?? '' ) . ( isset( $site['port'] ) ? ':' . $site['port'] : '' );
		return is_string( $origin ) && hash_equals( strtolower( $ours ), strtolower( rtrim( $origin, '/' ) ) );
	}

	/** A claimed link that signed nobody in goes back to unused and expired, so it reads "expired", not "already used". */
	private static function refuse_claimed( string $token, int $agent_id, string $event, string $message ): string {
		global $wpdb;
		$table = Schema::links();
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET used_at = NULL, expires_at = %s WHERE token_hash = %s", gmdate( 'Y-m-d H:i:s' ), Request::token_hash( $token ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		Events::log( $event, $agent_id, array( 'ip_bucket' => self::bucket() ) );
		return self::refusal( $message );
	}

	/**
	 * The link's row and state: live, used, expired or invalid. A voided link has an expiry in the past and no used_at, so it reads expired.
	 *
	 * @param string $token  The token.
	 * @param bool   $strict True after a failed claim, when a row that still looks live is read as invalid.
	 * @return array{state:string,agent_id:int|null}
	 */
	private static function find( string $token, bool $strict = false ): array {
		global $wpdb;
		$table = Schema::links();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT agent_id, used_at, expires_at FROM {$table} WHERE token_hash = %s", Request::token_hash( $token ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		if ( ! is_array( $row ) ) {
			return array(
				'state'    => 'invalid',
				'agent_id' => null,
			);
		}
		$state = 'live';
		if ( null !== $row['used_at'] ) {
			$state = 'used';
		} elseif ( strtotime( $row['expires_at'] . ' UTC' ) <= time() ) {
			$state = 'expired';
		}
		return array(
			'state'    => $strict && 'live' === $state ? 'invalid' : $state,
			'agent_id' => (int) $row['agent_id'],
		);
	}

	/** The words for a refusal state. */
	private static function reason( string $state ): string {
		switch ( $state ) {
			case 'used':
				return __( 'This link was already used. Ask for a new one.', 'ai-with-me-agent-login' );
			case 'expired':
				return __( 'This link has expired. Ask for a new one.', 'ai-with-me-agent-login' );
			default:
				return __( 'This link is not valid.', 'ai-with-me-agent-login' );
		}
	}

	private static function refusal( string $message ): string {
		return '<div id="login_error" class="notice notice-error"><p>' . esc_html( $message ) . '</p></div>';
	}

	/** Counts this request against the IP bucket; true once it is over the limit. */
	private static function limited(): bool {
		$count = RateLimit::record( 'agent_link_ip', self::bucket(), self::IP_WINDOW );
		if ( self::IP_LIMIT + 1 === $count ) {
			Events::log( 'refused_limited', null, array( 'ip_bucket' => self::bucket() ) ); // once per bucket per window: the first request over the limit.
		}
		return $count > self::IP_LIMIT;
	}

	private static function bucket(): string {
		return RateLimit::bucket( RateLimit::client_ip() );
	}
}
