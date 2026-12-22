<?php
/**
 * The owner's settings page: approve and revoke agents, warnings, the mail card and the event list, in AI With Me's look:
 * a grey ground, white cards, one blue button; the style is assets/admin.css.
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
		add_action( 'admin_enqueue_scripts', array( self::class, 'enqueue' ) );
		add_action( 'admin_page_access_denied', array( self::class, 'redirect_old' ) );
		add_action( 'admin_post_' . self::APPROVE, array( self::class, 'post_approve' ) );
		add_action( 'admin_post_' . self::REVOKE, array( self::class, 'post_revoke' ) );
		add_action( 'admin_notices', array( self::class, 'core_notice' ) );
	}

	/**
	 * On admin_notices, on every screen but this add-on's own page (which already says it): when the installed core
	 * can't store the outside mark and agents are approved, an administrator learns they can't sign in.
	 */
	public static function core_notice(): void {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! current_user_can( 'manage_options' ) || ( $screen && '' !== self::$hook && self::$hook === $screen->id ) || Agents::core_marks() || ! Agents::has_live() ) {
			return;
		}
		printf(
			'<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>',
			esc_html( Agents::core_too_old_for_live() ),
			esc_url( self::url() ),
			esc_html__( 'Agent sign-in', 'ai-with-me-agent-login' )
		);
	}

	/** AI With Me's own admin menu, when the installed core has one. */
	private const CORE_MENU = 'ai-with-me';

	/** Whether core has its own admin menu to put this page under. */
	public static function core_menu(): bool {
		return class_exists( '\\AIWithMe\\Admin\\Menu' );
	}

	/** The parent the page goes under: core's AI With Me menu, else Settings, as before core had one. */
	public static function parent_for( bool $core_menu ): string {
		return $core_menu ? self::CORE_MENU : 'options-general.php';
	}

	/** The page's address under that parent. */
	public static function url_for( bool $core_menu ): string {
		return admin_url( ( $core_menu ? 'admin.php' : 'options-general.php' ) . '?page=' . self::SLUG );
	}

	/** The page's hook suffix, once registered: the stylesheet loads on this page only. */
	private static string $hook = '';

	public static function add_page(): void {
		$core_menu  = self::core_menu();
		self::$hook = (string) add_submenu_page(
			self::parent_for( $core_menu ),
			__( 'AI With Me: Agent sign-in', 'ai-with-me-agent-login' ),
			$core_menu ? __( 'Agent sign-in', 'ai-with-me-agent-login' ) : __( 'AI With Me: Agent sign-in', 'ai-with-me-agent-login' ),
			'manage_options',
			self::SLUG,
			array( self::class, 'print_page' )
		);
	}

	/**
	 * On admin_enqueue_scripts: the page's own stylesheet, on this page only.
	 *
	 * @param string $hook The current admin page's hook suffix.
	 */
	public static function enqueue( string $hook ): void {
		if ( '' === self::$hook || self::$hook !== $hook ) {
			return;
		}
		$file = dirname( AIWM_AGENT_LOGIN_FILE ) . '/assets/admin.css';
		wp_enqueue_style( 'aiwm-agent-login', plugins_url( 'assets/admin.css', AIWM_AGENT_LOGIN_FILE ), array(), (string) ( file_exists( $file ) ? filemtime( $file ) : '1' ) );
	}

	/** On admin_page_access_denied: a saved Settings link to this page goes to its place under AI With Me. */
	public static function redirect_old(): void {
		$target = self::redirect_target();
		if ( null !== $target ) {
			wp_safe_redirect( $target );
			exit;
		}
	}

	/** Where this request goes when it is this page's old Settings address with core's menu now its home, else null. */
	public static function redirect_target(): ?string {
		global $pagenow;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- compared with a fixed slug, nothing is done with it.
		return self::should_redirect( self::core_menu(), (string) $pagenow, $_GET['page'] ?? null ) ? self::url() : null;
	}

	/** Whether a request for $page on $pagenow is this page's old Settings address, with core's menu now its home. */
	public static function should_redirect( bool $core_menu, string $pagenow, mixed $page ): bool {
		return $core_menu && 'options-general.php' === $pagenow && self::SLUG === $page;
	}

	public static function print_page(): void {
		echo self::page(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped where built.
	}

	/** The page's URL. */
	public static function url(): string {
		return self::url_for( self::core_menu() );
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
		$back = self::core_menu()
			? '<a class="aiwm-al-back" href="' . esc_url( admin_url( 'admin.php?page=' . self::CORE_MENU . '#more' ) ) . '">' . esc_html__( 'AI With Me', 'ai-with-me-agent-login' ) . '</a>'
			: '';
		return '<div class="wrap aiwm-al"><header class="aiwm-al-head">' . $back . '<h1>' . esc_html__( 'Agent sign-in', 'ai-with-me-agent-login' ) . '</h1>'
			. '<p>' . esc_html__( 'Let an AI agent you approve sign in to this site with a one-time link sent to its own inbox.', 'ai-with-me-agent-login' ) . '</p></header>'
			. '<hr class="wp-header-end">'
			. self::core_warning() . self::notice() . self::warnings() . self::approve_form() . self::agents_table()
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
		return '<div class="aiwm-al-note" role="status"><p>' . esc_html( $message ) . '</p></div>';
	}

	/** On a core that does not store the outside mark, why no agent can be approved. */
	private static function core_warning(): string {
		return Agents::core_marks() ? '' : '<div class="aiwm-al-note aiwm-al-warn"><p>' . esc_html( Agents::core_too_old() ) . '</p></div>';
	}

	/** The proxy and two-factor warnings that apply. */
	private static function warnings(): string {
		$out = '';
		$ip  = (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only tested with filter_var.
		if ( '' !== $ip && ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) && ! has_filter( 'aiwm_client_ip' ) ) {
			$out .= '<div class="aiwm-al-note aiwm-al-warn"><p>' . esc_html__( 'This site sees visitors at a private or loopback address, so it may be behind a proxy. Sign-in limits would then treat every visitor as one. Add an aiwm_client_ip filter that returns the real address.', 'ai-with-me-agent-login' ) . '</p></div>';
		}
		if ( class_exists( 'Two_Factor_Core' ) ) {
			$out .= '<div class="aiwm-al-note aiwm-al-warn"><p>' . esc_html__( 'The Two Factor plugin is active. It stops an agent at its prompt after the emailed link, so exempt agent users there, or the agent cannot sign in.', 'ai-with-me-agent-login' ) . '</p></div>';
		}
		return $out;
	}

	private static function approve_form(): string {
		if ( ! self::can_manage_agents() ) {
			return '<section class="aiwm-al-card"><p class="aiwm-al-muted">' . esc_html__( 'Approving and revoking agents needs a user who can manage options, create users and promote users.', 'ai-with-me-agent-login' ) . '</p></section>';
		}
		$options = '';
		$means   = '';
		foreach ( get_editable_roles() as $slug => $role ) {
			$options .= sprintf( '<option value="%s"%s>%s</option>', esc_attr( $slug ), selected( 'author', $slug, false ), esc_html( translate_user_role( $role['name'] ) ) );
			$means   .= sprintf( '<li><strong>%s</strong>: %s</li>', esc_html( translate_user_role( $role['name'] ) ), esc_html( self::meaning( $slug ) ) );
		}
		// Seth asked where this address comes from (2026-12-06): most AI apps connect without it, so say so first.
		$connect = esc_html__( 'Connect an AI app', 'ai-with-me-agent-login' );
		if ( self::core_menu() ) {
			$connect = '<a href="' . esc_url( admin_url( 'admin.php?page=' . self::CORE_MENU . '#connect' ) ) . '">' . $connect . '</a>';
		}
		$intro = sprintf(
			/* translators: %s: "Connect an AI app", linked to that part of the AI With Me page. */
			esc_html__( "Most AI apps don't need this: connect them under %s. This is only for an AI that opens your site in its own browser.", 'ai-with-me-agent-login' ),
			$connect
		);
		return sprintf(
			'<section class="aiwm-al-card"><p class="aiwm-al-intro">%s</p><h2>%s</h2><p class="aiwm-al-muted">%s</p><form method="post" action="%s" class="aiwm-al-form">%s<input type="hidden" name="action" value="%s"><div class="aiwm-al-fields"><p><label for="aiwm_agent_email">%s</label><input type="email" name="email" id="aiwm_agent_email" aria-describedby="aiwm_agent_email_help" required><span class="aiwm-al-help" id="aiwm_agent_email_help">%s</span></p><p><label for="aiwm_agent_role">%s</label><select name="role" id="aiwm_agent_role">%s</select></p></div><details class="aiwm-al-more"><summary>%s</summary><ul>%s</ul></details><p class="aiwm-al-warning">%s</p><p><button type="submit" class="aiwm-al-primary"%s>%s</button></p></form></section>',
			$intro, // Escaped above; the link is built from escaped parts.
			esc_html__( 'Approve an agent', 'ai-with-me-agent-login' ),
			esc_html__( 'The agent gets its own user, with the role you pick, and asks for a link on the login page.', 'ai-with-me-agent-login' ),
			esc_url( admin_url( 'admin-post.php' ) ),
			self::nonce_field( self::APPROVE ),
			esc_attr( self::APPROVE ),
			esc_html__( "The agent's own email address", 'ai-with-me-agent-login' ),
			esc_html__( 'An inbox the AI itself reads, not yours. The sign-in link goes there.', 'ai-with-me-agent-login' ),
			esc_html__( 'Role', 'ai-with-me-agent-login' ),
			$options, // Built above from escaped parts.
			esc_html__( 'What each role can do', 'ai-with-me-agent-login' ),
			$means, // Built above from escaped parts.
			esc_html__( 'Anyone who can read this inbox can sign in with this role.', 'ai-with-me-agent-login' ),
			Agents::core_marks() ? '' : ' disabled', // An older core: approve() refuses, so the button says so first.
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
					'<form method="post" action="%s">%s<input type="hidden" name="action" value="%s"><input type="hidden" name="agent_id" value="%d"><button type="submit" class="aiwm-al-text-button">%s</button></form>',
					esc_url( admin_url( 'admin-post.php' ) ),
					self::nonce_field( self::REVOKE ),
					esc_attr( self::REVOKE ),
					(int) $agent['id'],
					esc_html__( 'Revoke', 'ai-with-me-agent-login' )
				) )
				: '<span class="aiwm-al-revoked">' . esc_html__( 'Revoked', 'ai-with-me-agent-login' ) . '</span> <span class="aiwm-al-when">' . esc_html( self::when( (string) $agent['revoked_at'] ) ) . '</span>';
			$rows    .= sprintf(
				'<tr><td>%s</td><td>%s</td><td><span class="aiwm-al-phone-only">%s </span>%s, %s</td><td>%s</td></tr>',
				esc_html( $user ? $user->user_email : '' ),
				esc_html( translate_user_role( (string) ( wp_roles()->roles[ $agent['role'] ]['name'] ?? $agent['role'] ) ) ),
				esc_html__( 'Approved by', 'ai-with-me-agent-login' ),
				esc_html( $approver ? $approver->user_login : '' ),
				esc_html( self::when( (string) $agent['approved_at'] ) ),
				$state
			);
		}
		if ( '' === $rows ) {
			return '<section class="aiwm-al-card"><h2>' . esc_html__( 'Agents', 'ai-with-me-agent-login' ) . '</h2><p class="aiwm-al-muted">' . esc_html__( 'No agents yet.', 'ai-with-me-agent-login' ) . '</p></section>';
		}
		return sprintf(
			'<section class="aiwm-al-card"><h2>%s</h2><div class="aiwm-al-scroll"><table class="aiwm-al-table"><thead><tr><th>%s</th><th>%s</th><th>%s</th><th><span class="screen-reader-text">%s</span></th></tr></thead><tbody>%s</tbody></table></div></section>',
			esc_html__( 'Agents', 'ai-with-me-agent-login' ),
			esc_html__( 'Email', 'ai-with-me-agent-login' ),
			esc_html__( 'Role', 'ai-with-me-agent-login' ),
			esc_html__( 'Approved by', 'ai-with-me-agent-login' ),
			esc_html__( 'Revoke', 'ai-with-me-agent-login' ),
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
		$body = '' === $rows ? '<p class="aiwm-al-muted">' . esc_html__( 'Nothing in the last 30 days.', 'ai-with-me-agent-login' ) . '</p>'
			: '<div class="aiwm-al-scroll"><table class="aiwm-al-table"><tbody>' . $rows . '</tbody></table></div>';
		return '<details class="aiwm-al-card aiwm-al-log"><summary><h2>' . esc_html__( 'Last 30 days', 'ai-with-me-agent-login' ) . '</h2></summary>' . $body . '</details>';
	}

	/** A stored UTC time, in the site's own format and zone. */
	public static function when( string $gmt ): string {
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) strtotime( $gmt . ' UTC' ) );
	}
}
