<?php
/**
 * The owner's settings page: approve and revoke agents, warnings, the mail card and the event list.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

defined( 'ABSPATH' ) || exit;

final class Admin {

	/** The settings page slug. */
	public const SLUG = 'ai-with-me-agent-login';

	/** The approve form's action and nonce name. */
	public const APPROVE = 'aiwm_agent_approve';

	/** The revoke form's action and nonce name. */
	public const REVOKE = 'aiwm_agent_revoke';

	/** The notice shown once after a form is handled, kept per user. */
	private const NOTICE = 'aiwm_agent_login_notice_';

	public static function hook(): void {
		add_action( 'admin_menu', array( self::class, 'add_page' ) );
		add_action( 'admin_post_' . self::APPROVE, array( self::class, 'post_approve' ) );
		add_action( 'admin_post_' . self::REVOKE, array( self::class, 'post_revoke' ) );
	}

	public static function add_page(): void {
		add_options_page(
			__( 'AI With Me: Agent sign-in', 'ai-with-me-agent-login' ),
			__( 'AI With Me: Agent sign-in', 'ai-with-me-agent-login' ),
			'manage_options',
			self::SLUG,
			array( self::class, 'print_page' )
		);
	}

	public static function print_page(): void {
		echo self::page(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped where built.
	}

	/** The page's URL. */
	public static function url(): string {
		return admin_url( 'options-general.php?page=' . self::SLUG );
	}

	/** Keeps a message for the current user's next page view. */
	public static function flash( string $message ): void {
		set_transient( self::NOTICE . get_current_user_id(), $message, 120 );
	}

	/** Sends the browser back to the page and ends the request. */
	public static function back(): void {
		wp_safe_redirect( self::url() );
		exit;
	}

	/**
	 * The page body, or nothing for a user without manage_options.
	 */
	public static function page(): string {
		if ( ! current_user_can( 'manage_options' ) ) {
			return '';
		}
		return '<div class="wrap"><h1>' . esc_html__( 'AI With Me: Agent sign-in', 'ai-with-me-agent-login' ) . '</h1>'
			. self::notice() . self::warnings() . self::approve_form() . self::agents_table()
			. MailCheck::card() . self::events_list() . '</div>';
	}

	/** On admin-post: approves an agent, then back to the page. */
	public static function post_approve(): void {
		self::approve();
		self::back();
	}

	/** On admin-post: revokes an agent, then back to the page. */
	public static function post_revoke(): void {
		self::revoke();
		self::back();
	}

	/** Whether the current user may approve and revoke agents: the three capabilities approval needs. */
	public static function can_manage_agents(): bool {
		return current_user_can( 'manage_options' ) && current_user_can( 'create_users' ) && current_user_can( 'promote_users' );
	}

	/** A hidden nonce field with no id, so a page with several forms has no duplicate ids. */
	public static function nonce_field( string $action ): string {
		return '<input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( $action ) ) . '">';
	}

	/**
	 * Checks the nonce, then the capability, before anything else; either failure ends the request.
	 *
	 * @param string $action The form's nonce name.
	 * @param bool   $agents True for approve and revoke, which need all three capabilities, not manage_options alone.
	 */
	public static function guard( string $action, bool $agents = false ): void {
		check_admin_referer( $action );
		if ( $agents ? ! self::can_manage_agents() : ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'ai-with-me-agent-login' ), '', array( 'response' => 403 ) );
		}
	}

	/** Handles the approve form's post and keeps the outcome as a notice. */
	public static function approve(): void {
		self::guard( self::APPROVE, true );
		// phpcs:disable WordPress.Security.NonceVerification -- checked by guard().
		$email = sanitize_email( wp_unslash( $_POST['email'] ?? '' ) );
		$role  = sanitize_key( wp_unslash( $_POST['role'] ?? '' ) );
		// phpcs:enable WordPress.Security.NonceVerification
		$result = Agents::approve( $email, $role, get_current_user_id() );
		self::flash( is_wp_error( $result ) ? $result->get_error_message() : __( 'Agent approved. They can ask for a sign-in link on the login page.', 'ai-with-me-agent-login' ) );
	}

	/** Handles a revoke button's post and keeps the outcome as a notice. */
	public static function revoke(): void {
		self::guard( self::REVOKE, true );
		// phpcs:ignore WordPress.Security.NonceVerification -- checked by guard().
		$result = Agents::revoke( absint( wp_unslash( $_POST['agent_id'] ?? 0 ) ), get_current_user_id() );
		self::flash( is_wp_error( $result ) ? $result->get_error_message() : __( 'Agent revoked.', 'ai-with-me-agent-login' ) );
	}

	/** The one-time notice, if any. */
	private static function notice(): string {
		$key     = self::NOTICE . get_current_user_id();
		$message = get_transient( $key );
		if ( ! is_string( $message ) || '' === $message ) {
			return '';
		}
		delete_transient( $key );
		return '<div class="notice notice-info"><p>' . esc_html( $message ) . '</p></div>';
	}

	/** The proxy and two-factor warnings that apply. */
	private static function warnings(): string {
		$out = '';
		$ip  = (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only tested with filter_var.
		if ( '' !== $ip && ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) && ! has_filter( 'aiwm_client_ip' ) ) {
			$out .= '<div class="notice notice-warning"><p>' . esc_html__( 'This site sees visitors at a private or loopback address, so it may be behind a proxy. Sign-in limits would then treat every visitor as one. Add an aiwm_client_ip filter that returns the real address.', 'ai-with-me-agent-login' ) . '</p></div>';
		}
		if ( class_exists( 'Two_Factor_Core' ) ) {
			$out .= '<div class="notice notice-warning"><p>' . esc_html__( 'The Two Factor plugin is active. It stops an agent at its prompt after the emailed link, so exempt agent users there, or the agent cannot sign in.', 'ai-with-me-agent-login' ) . '</p></div>';
		}
		return $out;
	}

	private static function approve_form(): string {
		if ( ! self::can_manage_agents() ) {
			return '<p>' . esc_html__( 'Approving and revoking agents needs a user who can manage options, create users and promote users.', 'ai-with-me-agent-login' ) . '</p>';
		}
		$options = '';
		$means   = '';
		foreach ( get_editable_roles() as $slug => $role ) {
			$options .= sprintf( '<option value="%s"%s>%s</option>', esc_attr( $slug ), selected( 'author', $slug, false ), esc_html( translate_user_role( $role['name'] ) ) );
			$means   .= sprintf( '<li><strong>%s</strong>: %s</li>', esc_html( translate_user_role( $role['name'] ) ), esc_html( self::meaning( $slug ) ) );
		}
		return sprintf(
			'<h2>%s</h2><form method="post" action="%s">%s<input type="hidden" name="action" value="%s"><p><label for="aiwm_agent_email">%s</label> <input type="email" name="email" id="aiwm_agent_email" class="regular-text" required></p><p><label for="aiwm_agent_role">%s</label> <select name="role" id="aiwm_agent_role">%s</select></p><ul>%s</ul><p><strong>%s</strong></p><p><button type="submit" class="button button-primary">%s</button></p></form>',
			esc_html__( 'Approve an agent', 'ai-with-me-agent-login' ),
			esc_url( admin_url( 'admin-post.php' ) ),
			self::nonce_field( self::APPROVE ),
			esc_attr( self::APPROVE ),
			esc_html__( 'Email address', 'ai-with-me-agent-login' ),
			esc_html__( 'Role', 'ai-with-me-agent-login' ),
			$options, // Built above from escaped parts.
			$means, // Built above from escaped parts.
			esc_html__( 'Anyone who can read this inbox can sign in with this role.', 'ai-with-me-agent-login' ),
			esc_html__( 'Approve', 'ai-with-me-agent-login' )
		);
	}

	/** One line on what a role can do. */
	private static function meaning( string $slug ): string {
		$meanings = array(
			'administrator' => __( 'This agent can do anything you can, including changing users and plugins.', 'ai-with-me-agent-login' ),
			'editor'        => __( 'This agent can publish and manage all posts and pages, including other people\'s.', 'ai-with-me-agent-login' ),
			'author'        => __( 'This agent can write, publish and manage its own posts.', 'ai-with-me-agent-login' ),
			'contributor'   => __( 'This agent can write its own posts but not publish them.', 'ai-with-me-agent-login' ),
			'subscriber'    => __( 'This agent can only read and manage its own profile.', 'ai-with-me-agent-login' ),
		);
		return $meanings[ $slug ] ?? __( 'A custom role: check what it allows before approving.', 'ai-with-me-agent-login' );
	}

	private static function agents_table(): string {
		$rows = '';
		foreach ( Agents::all() as $agent ) {
			$user     = get_userdata( (int) $agent['user_id'] );
			$approver = get_userdata( (int) $agent['approved_by'] );
			$state    = null === $agent['revoked_at']
				? ( ! self::can_manage_agents() ? '' : sprintf(
					'<form method="post" action="%s">%s<input type="hidden" name="action" value="%s"><input type="hidden" name="agent_id" value="%d"><button type="submit" class="button">%s</button></form>',
					esc_url( admin_url( 'admin-post.php' ) ),
					self::nonce_field( self::REVOKE ),
					esc_attr( self::REVOKE ),
					(int) $agent['id'],
					esc_html__( 'Revoke', 'ai-with-me-agent-login' )
				) )
				/* translators: %s: the date. */
				: esc_html( sprintf( __( 'Revoked %s', 'ai-with-me-agent-login' ), self::when( (string) $agent['revoked_at'] ) ) );
			$rows .= sprintf(
				'<tr><td>%s</td><td>%s</td><td>%s, %s</td><td>%s</td></tr>',
				esc_html( $user ? $user->user_email : '' ),
				esc_html( translate_user_role( (string) ( wp_roles()->roles[ $agent['role'] ]['name'] ?? $agent['role'] ) ) ),
				esc_html( $approver ? $approver->user_login : '' ),
				esc_html( self::when( (string) $agent['approved_at'] ) ),
				$state
			);
		}
		if ( '' === $rows ) {
			return '<h2>' . esc_html__( 'Agents', 'ai-with-me-agent-login' ) . '</h2><p>' . esc_html__( 'No agents yet.', 'ai-with-me-agent-login' ) . '</p>';
		}
		return sprintf(
			'<h2>%s</h2><table class="widefat striped"><thead><tr><th>%s</th><th>%s</th><th>%s</th><th></th></tr></thead><tbody>%s</tbody></table>',
			esc_html__( 'Agents', 'ai-with-me-agent-login' ),
			esc_html__( 'Email', 'ai-with-me-agent-login' ),
			esc_html__( 'Role', 'ai-with-me-agent-login' ),
			esc_html__( 'Approved by', 'ai-with-me-agent-login' ),
			$rows
		);
	}

	private static function events_list(): string {
		$rows = '';
		foreach ( Events::recent( 30 ) as $event ) {
			$rows .= sprintf(
				'<tr><td>%s</td><td>%s</td><td>%s</td></tr>',
				esc_html( self::when( (string) $event['created_at'] ) ),
				esc_html( (string) $event['event'] ),
				esc_html( null === $event['agent_id'] ? '' : '#' . $event['agent_id'] )
			);
		}
		$body = '' === $rows ? '<p>' . esc_html__( 'Nothing in the last 30 days.', 'ai-with-me-agent-login' ) . '</p>'
			: '<table class="widefat striped"><tbody>' . $rows . '</tbody></table>';
		return '<h2>' . esc_html__( 'Last 30 days', 'ai-with-me-agent-login' ) . '</h2>' . $body;
	}

	/** A stored UTC time, in the site's own format and zone. */
	public static function when( string $gmt ): string {
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) strtotime( $gmt . ' UTC' ) );
	}
}
