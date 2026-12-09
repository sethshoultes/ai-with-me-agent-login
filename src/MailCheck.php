<?php
/**
 * The mail card: who sends, whether a test reached the owner's inbox, whether cron runs, and failed sends.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

use AIWithMe\OAuth\RateLimit;

defined( 'ABSPATH' ) || exit;

final class MailCheck {

	/** The send-a-test form's action and nonce name. */
	public const TEST = 'aiwm_agent_mail_test';

	/** The confirm link's admin-post action. */
	public const CONFIRM = 'aiwm_agent_mail_confirm';

	/** Option holding the pending test: token hash, the user who sent it, expiry. */
	public const PENDING_OPTION = 'aiwm_agent_login_mail_test';

	/** Option holding the UTC time the owner confirmed a test. */
	public const CONFIRMED_OPTION = 'aiwm_agent_login_mail_confirmed';

	/** Seconds a confirm link stays valid. */
	private const TTL = DAY_IN_SECONDS;

	public static function hook(): void {
		add_action( 'admin_post_' . self::TEST, array( self::class, 'post_test' ) );
		add_action( 'admin_post_' . self::CONFIRM, array( self::class, 'post_confirm' ) );
		add_action( 'admin_post_nopriv_' . self::CONFIRM, array( self::class, 'sign_in_first' ) );
	}

	/** On admin-post: sends the test, then back to the page. */
	public static function post_test(): void {
		Admin::flash( self::send_test() );
		Admin::back();
	}

	/** On the confirm link, signed out: asks for a login, then returns here. */
	public static function sign_in_first(): void {
		auth_redirect();
	}

	/** On the confirm link, signed in: confirms or says why not. */
	public static function post_confirm(): void {
		// phpcs:ignore WordPress.Security.NonceVerification -- a link from an email; confirm() ties it to the user who sent it.
		if ( ! self::confirm( sanitize_text_field( wp_unslash( $_GET['t'] ?? '' ) ) ) ) {
			wp_die( esc_html__( 'This confirm link is not valid for your account, has expired, or was already used.', 'ai-with-me-agent-login' ), '', array( 'response' => 403 ) );
		}
		Admin::flash( __( 'Confirmed: this site can reach your inbox.', 'ai-with-me-agent-login' ) );
		Admin::back();
	}

	/**
	 * Mails the current admin a single-use confirm link, at most 3 an hour for the site.
	 *
	 * @return string The notice to show.
	 */
	public static function send_test(): string {
		Admin::guard( self::TEST );
		if ( RateLimit::record( 'agent_login_mail_test', 'site', 3600 ) > 3 ) {
			return __( 'Too many tests. Try again in an hour.', 'ai-with-me-agent-login' );
		}
		$user  = wp_get_current_user();
		$token = rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' );
		update_option(
			self::PENDING_OPTION,
			array(
				'hash'    => Request::token_hash( $token ),
				'user_id' => $user->ID,
				'expires' => time() + self::TTL,
			),
			false
		);
		$url  = add_query_arg(
			array(
				'action' => self::CONFIRM,
				't'      => $token,
			),
			admin_url( 'admin-post.php' )
		);
		$site = Mail::site_name();
		$sent = Mail::send(
			$user->user_email,
			/* translators: %s: the site name. */
			sprintf( __( 'Mail test for %s', 'ai-with-me-agent-login' ), $site ),
			array(
				'heading' => __( 'This site can email you', 'ai-with-me-agent-login' ),
				'line'    => __( 'Open this link while signed in to confirm. It works once, for 24 hours.', 'ai-with-me-agent-login' ),
				'action'  => __( 'Confirm', 'ai-with-me-agent-login' ),
				'url'     => $url,
				/* translators: %s: the site name. */
				'footer'  => sprintf( __( 'Sent by %s through AI With Me Agent sign-in, because you pressed Send a test.', 'ai-with-me-agent-login' ), $site ),
			)
		);
		return $sent ? __( 'Test sent. Open the link in your inbox to confirm.', 'ai-with-me-agent-login' ) : __( 'The test could not be sent.', 'ai-with-me-agent-login' );
	}

	/**
	 * Confirms a test link: the signed-in user must be the admin who sent it. The hash is deleted on success.
	 *
	 * @param string $token The token from the link.
	 */
	public static function confirm( string $token ): bool {
		$pending = get_option( self::PENDING_OPTION );
		if ( ! current_user_can( 'manage_options' ) || ! is_array( $pending ) || '' === $token ) {
			return false;
		}
		$valid = (int) ( $pending['expires'] ?? 0 ) > time()
			&& (int) ( $pending['user_id'] ?? 0 ) === get_current_user_id()
			&& hash_equals( (string) ( $pending['hash'] ?? '' ), Request::token_hash( $token ) );
		if ( ! $valid ) {
			return false;
		}
		delete_option( self::PENDING_OPTION );
		update_option( self::CONFIRMED_OPTION, gmdate( 'Y-m-d H:i:s' ), false );
		return true;
	}

	/** The card: mailer, delivery, cron and failed sends, with the test button. */
	public static function card(): string {
		$confirmed = get_option( self::CONFIRMED_OPTION );
		$delivery  = is_string( $confirmed ) && '' !== $confirmed
			/* translators: %s: the date. */
			? sprintf( __( 'Your inbox received a test on %s. This proves this site can reach your inbox, not the agent\'s: the agent\'s own sign-in is the real test.', 'ai-with-me-agent-login' ), Admin::when( $confirmed ) )
			: __( 'Not confirmed', 'ai-with-me-agent-login' );
		$cron = '';
		if ( self::cron_overdue() ) {
			$cron = '<p><strong>' . esc_html__( 'Sign-in links are not being sent: this site\'s scheduled tasks are not running.', 'ai-with-me-agent-login' ) . '</strong></p>';
		} elseif ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			$cron = '<p>' . esc_html__( 'This site\'s built-in scheduler is off. Sign-in links are sent only if your host runs a server cron.', 'ai-with-me-agent-login' ) . '</p>';
		}
		$failed = count( array_filter( Events::recent( 30 ), static fn( $e ) => 'send_failed' === $e['event'] ) );
		return sprintf(
			'<section class="aiwm-al-card"><h2>%s</h2><p>%s</p><p class="aiwm-al-muted">%s</p>%s<p class="aiwm-al-muted">%s</p><form method="post" action="%s">%s<input type="hidden" name="action" value="%s"><button type="submit" class="aiwm-al-soft-button">%s</button></form></section>',
			esc_html__( 'Can this site send mail?', 'ai-with-me-agent-login' ),
			esc_html( self::mailer() ),
			esc_html( $delivery ),
			$cron, // Built above from escaped parts.
			/* translators: %d: how many sends failed. */
			esc_html( sprintf( __( 'Failed sends in the last 30 days: %d', 'ai-with-me-agent-login' ), $failed ) ),
			esc_url( admin_url( 'admin-post.php' ) ),
			Admin::nonce_field( self::TEST ),
			esc_attr( self::TEST ),
			esc_html__( 'Send a test', 'ai-with-me-agent-login' )
		);
	}

	/** Whether a send event is overdue by more than 10 minutes. */
	public static function cron_overdue(): bool {
		foreach ( (array) _get_cron_array() as $time => $hooks ) {
			if ( $time < time() - 600 && isset( $hooks[ Request::SEND_EVENT ] ) ) {
				return true;
			}
		}
		return false;
	}

	/** The mailer line: the plugin hooking phpmailer_init or pre_wp_mail, or PHP's own mail. */
	private static function mailer(): string {
		global $wp_filter;
		foreach ( array( 'phpmailer_init', 'pre_wp_mail' ) as $tag ) {
			foreach ( isset( $wp_filter[ $tag ] ) ? $wp_filter[ $tag ]->callbacks : array() as $callbacks ) {
				foreach ( $callbacks as $callback ) {
					return sprintf(
						/* translators: %s: a plugin folder, or "custom code". */
						__( 'Sending through %s', 'ai-with-me-agent-login' ),
						self::owner( $callback['function'] )
					);
				}
			}
		}
		return __( 'PHP mail on this server (often unreliable)', 'ai-with-me-agent-login' );
	}

	/**
	 * The plugin folder a callback lives in, else "custom code".
	 *
	 * @param callable $callback A hook callback.
	 */
	private static function owner( $callback ): string {
		try {
			$ref  = is_array( $callback ) ? new \ReflectionMethod( $callback[0], $callback[1] ) : new \ReflectionFunction( \Closure::fromCallable( $callback ) );
			$file = wp_normalize_path( (string) $ref->getFileName() );
		} catch ( \Throwable $e ) {
			return __( 'custom code', 'ai-with-me-agent-login' );
		}
		foreach ( array( WP_PLUGIN_DIR, WPMU_PLUGIN_DIR ) as $dir ) {
			$dir = trailingslashit( wp_normalize_path( $dir ) );
			if ( str_starts_with( $file, $dir ) ) {
				return explode( '/', substr( $file, strlen( $dir ) ) )[0];
			}
		}
		return __( 'custom code', 'ai-with-me-agent-login' );
	}
}
