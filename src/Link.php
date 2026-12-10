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

	/** The query arg a code sign-in adds to its redirect, so the first admin screen names the account. */
	public const SIGNED_IN_ARG = 'aiwm_agent_signed_in';

	/** Code tries per agent per CODE_WINDOW, right or wrong; past them the code route is closed for it. The emailed link stays open. */
	private const CODE_TRIES = 5;

	/** The window for wrong codes, in seconds. */
	private const CODE_WINDOW = 900;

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

		return self::finish( (int) $row['id'], (int) $row['agent_id'], self::reason( 'invalid' ), admin_url() );
	}

	/**
	 * On a posted address and code: sends the headers, prints the refusal and the code form again, or signs in; then ends the request.
	 *
	 * @param string $email The address as typed.
	 * @param string $code  The code as typed.
	 */
	public static function handle_code( string $email, string $code ): void {
		self::send_headers();
		$refusal = self::claim_code( $email, $code );
		if ( null !== $refusal ) {
			login_header( __( 'Sign in', 'ai-with-me-agent-login' ) );
			echo $refusal . Request::code_form( $email, true ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped where built.
			login_footer();
		}
		exit;
	}

	/**
	 * The code POST: claims the agent's link row by its code and signs in. Returns the refusal, or null after the redirect is sent.
	 * Every miss reads the same, so the page tells no approved address from any other.
	 *
	 * @param string $email The address as typed.
	 * @param string $code  The code as typed.
	 */
	public static function claim_code( string $email, string $code ): ?string {
		if ( self::limited() ) {
			return self::refusal( __( 'Too many tries. Wait a few minutes and try again.', 'ai-with-me-agent-login' ) );
		}
		if ( ! self::own_origin() ) {
			Events::log( 'refused_origin', null, array( 'ip_bucket' => self::bucket() ) );
			return self::refusal( self::code_refusal() );
		}
		$agent = Agents::live_for_email_hash( Agents::email_hash( $email ) );
		if ( null === $agent ) {
			return self::refusal( self::code_refusal() );
		}
		$agent_id = (int) $agent['id'];
		// Counted atomically before the claim, so parallel tries can never get more than CODE_TRIES of them past this line.
		$tries = RateLimit::record( 'agent_code_try', (string) $agent_id, self::CODE_WINDOW );
		if ( $tries > self::CODE_TRIES ) {
			if ( self::CODE_TRIES + 1 === $tries ) {
				Events::log( 'refused_code_limited', $agent_id, array( 'ip_bucket' => self::bucket() ) );
			}
			return self::refusal( self::code_refusal() );
		}
		global $wpdb;
		$hash    = Request::code_hash( $agent_id, $code );
		$table   = Schema::links();
		$now     = gmdate( 'Y-m-d H:i:s' );
		$claimed = $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET used_at = %s WHERE agent_id = %d AND code_hash = %s AND used_at IS NULL AND expires_at > %s", $now, $agent_id, $hash, $now ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		if ( 1 !== $claimed ) {
			Events::log( 'refused_code', $agent_id, array( 'ip_bucket' => self::bucket() ) );
			return self::refusal( self::code_refusal() );
		}
		$link_id = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE agent_id = %d AND code_hash = %s AND used_at = %s ORDER BY id DESC LIMIT 1", $agent_id, $hash, $now ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		// A typed code shows no "Sign in as" page first, so the first screen names the account (signed_in_notice()).
		return self::finish( $link_id, $agent_id, self::code_refusal(), add_query_arg( self::SIGNED_IN_ARG, '1', admin_url() ) );
	}

	/** The one refusal for a code: no such agent, a wrong code, a used one or an expired one. */
	private static function code_refusal(): string {
		return __( 'That code is not valid or has expired. Ask for a new one.', 'ai-with-me-agent-login' );
	}

	/**
	 * After a claim of one row, by link or by code: re-checks the agent now, runs wp_authenticate_user, checks core stores the outside mark, then signs in.
	 *
	 * @param int    $link_id  The claimed row.
	 * @param int    $agent_id Its agent.
	 * @param string $invalid  The words for a failed re-check on this route.
	 * @param string $to       Where a sign-in goes.
	 */
	private static function finish( int $link_id, int $agent_id, string $invalid, string $to ): ?string {
		$agent = Agents::row( $agent_id );
		$user  = $agent ? get_userdata( (int) $agent['user_id'] ) : false;
		if ( ! $agent || null !== $agent['revoked_at'] || '0' !== (string) $agent['deleted'] || ! $user
			|| (string) get_user_meta( $user->ID, Agents::META, true ) !== (string) $agent_id || array() === $user->roles ) {
			return self::refuse_claimed( $link_id, $agent_id, 'refused_invalid', $invalid );
		}
		if ( ! hash_equals( (string) $agent['email_hash'], Agents::email_hash( $user->user_email ) ) ) {
			return self::refuse_claimed( $link_id, $agent_id, 'email_mismatch', $invalid );
		}
		$checked = apply_filters( 'wp_authenticate_user', $user, '' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook, fired as wp-login.php does.
		if ( $checked instanceof WP_Error ) {
			return self::refuse_claimed( $link_id, $agent_id, 'refused_auth', __( 'This account cannot sign in right now.', 'ai-with-me-agent-login' ) );
		}
		// A core that does not store the outside mark could give an app this agent connects settings control.
		if ( ! Agents::core_marks() ) {
			return self::refuse_claimed( $link_id, $agent_id, 'refused_core', __( 'This account cannot sign in right now.', 'ai-with-me-agent-login' ) );
		}
		return self::sign_in( $agent_id, $user, $to );
	}

	/**
	 * The one sign-in both routes end in: void the agent's links, log, set the session cookie, fire wp_login, redirect.
	 *
	 * @param int      $agent_id The agent row.
	 * @param \WP_User $user     Its user.
	 * @param string   $to       Where to redirect.
	 */
	private static function sign_in( int $agent_id, \WP_User $user, string $to ): ?string {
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
		wp_safe_redirect( $to );
		return null;
	}

	/** On admin_notices: after a code sign-in, which account this is and on which site. Only an agent user sees it. */
	public static function signed_in_notice(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- a display flag; it changes nothing.
		if ( ! isset( $_GET[ self::SIGNED_IN_ARG ] ) || ! Agents::is_agent( get_current_user_id() ) ) {
			return;
		}
		printf(
			'<div class="notice notice-success is-dismissible"><p>%s</p></div>',
			esc_html(
				sprintf(
					/* translators: 1: the agent's display name, 2: the site name. */
					__( 'You are signed in as %1$s on %2$s.', 'ai-with-me-agent-login' ),
					wp_get_current_user()->display_name,
					Mail::site_name()
				)
			)
		);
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
	private static function refuse_claimed( int $link_id, int $agent_id, string $event, string $message ): string {
		global $wpdb;
		$table = Schema::links();
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET used_at = NULL, expires_at = %s WHERE id = %d", gmdate( 'Y-m-d H:i:s' ), $link_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		Events::log( $event, $agent_id, array( 'ip_bucket' => self::bucket() ) );
		return self::refusal( $message );
	}

	/**
	 * The link's row and state: live, used, expired or invalid. A voided link has an expiry in the past and no used_at, so it reads expired.
	 *
	 * @param string $token  The token.
	 * @param bool   $strict True after a failed claim, when a row that still looks live is read as invalid.
	 * @return array{state:string,agent_id:int|null,id:int|null}
	 */
	private static function find( string $token, bool $strict = false ): array {
		global $wpdb;
		$table = Schema::links();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT id, agent_id, used_at, expires_at FROM {$table} WHERE token_hash = %s", Request::token_hash( $token ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		if ( ! is_array( $row ) ) {
			return array(
				'state'    => 'invalid',
				'agent_id' => null,
				'id'       => null,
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
			'id'       => (int) $row['id'],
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
