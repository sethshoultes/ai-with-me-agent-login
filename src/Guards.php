<?php
/**
 * Closes every way into an agent user except the one-time email link.
 *
 * Registered even when AI With Me core is not loaded: an agent user must never fall back to a password or a reset.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

use WP_Error;
use WP_User;

defined( 'ABSPATH' ) || exit;

final class Guards {

	/** Registers the guards. */
	public static function hook(): void {
		add_filter( 'authenticate', array( self::class, 'refuse_password' ), 30, 3 );
		add_action( 'application_password_failed_authentication', array( self::class, 'hide_app_password_refusal' ), 5 );
		add_filter( 'send_retrieve_password_email', array( self::class, 'no_reset_mail' ), 10, 3 );
		add_action( 'validate_password_reset', array( self::class, 'refuse_reset' ), 10, 2 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( self::class, 'no_app_passwords' ), 10, 2 );
		add_action( 'user_profile_update_errors', array( self::class, 'refuse_profile_email' ), 10, 3 );
		add_filter( 'wp_pre_insert_user_data', array( self::class, 'keep_email' ), 10, 3 );
		add_filter( 'show_password_fields', array( self::class, 'hide_password_fields' ), 10, 2 );
		add_action( 'user_profile_update_errors', array( self::class, 'refuse_profile_password' ), 10, 3 );
		add_filter( 'wp_pre_insert_user_data', array( self::class, 'keep_password' ), 10, 3 );
		add_filter( 'send_password_change_email', array( self::class, 'no_password_mail' ), 10, 2 );
	}

	/**
	 * Gives an agent user the error a wrong password gets, worded as core words it for the form typed.
	 * Core's application-password refusal, which an API request's authenticate run returns last, gets the same treatment.
	 *
	 * @param mixed  $user     A WP_User, a WP_Error or null.
	 * @param string $username The login or email being authenticated.
	 * @return mixed
	 */
	public static function refuse_password( $user, $username = '', $password = '' ) {
		$username = is_string( $username ) ? $username : '';
		if ( $user instanceof WP_Error && 'application_passwords_disabled_for_user' === $user->get_error_code() ) {
			$named = get_user_by( 'login', $username );
			if ( ! $named && is_email( $username ) ) {
				$named = get_user_by( 'email', $username );
			}
			return ( $named instanceof WP_User && Agents::is_agent( $named->ID ) ) ? new WP_Error( 'incorrect_password', self::invalid_app_password_text() ) : $user;
		}
		if ( ( ! is_string( $password ) || '' === $password ) && $user instanceof WP_User && (int) wp_validate_auth_cookie( '', 'logged_in' ) === $user->ID ) {
			return $user; // No password and this user is already signed in: an agent opening wp-login.php, not a sign-in.
		}
		if ( ! $user instanceof WP_User || ! Agents::is_agent( $user->ID ) ) {
			return $user;
		}
		$agent = $user;
		$typed = '' !== $username ? $username : $agent->user_login;
		// The two messages are core's own, word for word, so the error is the one a human gets; hence core's text domain.
		if ( is_email( $typed ) ) {
			/* translators: %s: Email address. */
			$text = __( '<strong>Error:</strong> The password you entered for the email address %s is incorrect.' ); // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch, WordPress.WP.I18n.MissingArgDomain
		} else {
			/* translators: %s: User name. */
			$text = __( '<strong>Error:</strong> The password you entered for the username %s is incorrect.' ); // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch, WordPress.WP.I18n.MissingArgDomain
		}
		return new WP_Error(
			'incorrect_password',
			sprintf( $text, '<strong>' . esc_html( $typed ) . '</strong>' ) .
			' <a href="' . wp_lostpassword_url() . '">' .
			__( 'Lost your password?' ) . // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch, WordPress.WP.I18n.MissingArgDomain
			'</a>'
		);
	}

	/** Core's own text for a wrong application password, shared by both places that must match it. */
	private static function invalid_app_password_text(): string {
		return __( 'The provided password is an invalid application password.' ); // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch, WordPress.WP.I18n.MissingArgDomain -- core's own string.
	}

	/**
	 * Rewrites core's "not available for your account" refusal to the error a wrong application password gets.
	 *
	 * REST reaches application passwords through wp_validate_application_password(), not the authenticate filter,
	 * and core would otherwise tell an agent's login from a human's. The error is changed in place, so core's own
	 * listener (which holds the same object) reports it.
	 *
	 * @param WP_Error $error The authentication error.
	 */
	public static function hide_app_password_refusal( $error ): void {
		if ( ! $error instanceof WP_Error || 'application_passwords_disabled_for_user' !== $error->get_error_code() ) {
			return;
		}
		$typed = isset( $_SERVER['PHP_AUTH_USER'] ) && is_string( $_SERVER['PHP_AUTH_USER'] ) ? wp_unslash( $_SERVER['PHP_AUTH_USER'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a login name looked up with get_user_by, never stored or echoed.
		$agent = get_user_by( 'login', $typed );
		if ( ! $agent && is_email( $typed ) ) {
			$agent = get_user_by( 'email', $typed );
		}
		if ( ! $agent instanceof WP_User || ! Agents::is_agent( $agent->ID ) ) {
			return;
		}
		$error->remove( 'application_passwords_disabled_for_user' );
		$error->add( 'incorrect_password', self::invalid_app_password_text() );
	}

	/**
	 * Sends no reset mail to an agent user; core still shows its normal screen.
	 *
	 * @param bool         $send       Whether to send.
	 * @param string       $user_login The login asked for.
	 * @param WP_User|null $user_data  The user found.
	 */
	public static function no_reset_mail( $send, $user_login = '', $user_data = null ) {
		return ( $user_data instanceof WP_User && Agents::is_agent( $user_data->ID ) ) ? false : $send;
	}

	/**
	 * Refuses a reset key for an agent user.
	 *
	 * @param WP_Error         $errors Errors to add to.
	 * @param WP_User|WP_Error $user   The user the key belongs to.
	 */
	public static function refuse_reset( $errors, $user ): void {
		if ( $user instanceof WP_User && Agents::is_agent( $user->ID ) ) {
			$errors->add( 'aiwm_agent_login', __( 'This account cannot reset a password.', 'ai-with-me-agent-login' ) );
		}
	}

	/**
	 * Turns application passwords off for an agent user.
	 *
	 * @param bool    $available Whether they are available.
	 * @param WP_User $user      The user.
	 */
	public static function no_app_passwords( $available, $user ) {
		return ( $user instanceof WP_User && Agents::is_agent( $user->ID ) ) ? false : $available;
	}

	/**
	 * Refuses a changed email on the profile screen.
	 *
	 * @param WP_Error $errors Errors to add to.
	 * @param bool     $update True on an update.
	 * @param object   $user   The user being saved.
	 */
	public static function refuse_profile_email( $errors, $update, $user ): void {
		if ( ! $update || empty( $user->ID ) || ! Agents::is_agent( (int) $user->ID ) ) {
			return;
		}
		$old = get_userdata( (int) $user->ID );
		if ( $old && isset( $user->user_email ) && $old->user_email !== $user->user_email ) {
			$errors->add( 'aiwm_agent_email', __( 'An agent\'s email cannot be changed. Revoke the agent and approve a new one.', 'ai-with-me-agent-login' ) );
		}
	}

	/**
	 * Hides the password fields on an agent's profile.
	 *
	 * @param bool          $show Whether to show them.
	 * @param WP_User|mixed $user The profile's user.
	 */
	public static function hide_password_fields( $show, $user = null ) {
		return ( $user instanceof WP_User && Agents::is_agent( $user->ID ) ) ? false : $show;
	}

	/**
	 * Refuses a new password on an agent's profile: it would outlive the add-on.
	 *
	 * @param WP_Error $errors Errors for the save.
	 * @param bool     $update True on an update.
	 * @param object   $user   The user being saved.
	 */
	public static function refuse_profile_password( $errors, $update, $user ): void {
		if ( ! $update || empty( $user->ID ) || ! Agents::is_agent( (int) $user->ID ) ) {
			return;
		}
		if ( ! empty( $_POST['pass1'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification -- core verifies the profile nonce before this runs.
			$errors->add( 'aiwm_agent_password', __( 'An agent signs in by emailed link and cannot have a password.', 'ai-with-me-agent-login' ) );
		}
	}

	/**
	 * No "password changed" mail for an agent: keep_password kept the old hash, so nothing changed.
	 *
	 * @param bool  $send Whether core would send it.
	 * @param array $user The user's data before the update.
	 */
	public static function no_password_mail( $send, $user = array() ) {
		return ( is_array( $user ) && ! empty( $user['ID'] ) && Agents::is_agent( (int) $user['ID'] ) ) ? false : $send;
	}

	/**
	 * Keeps an agent user's old password hash when any writer changes it.
	 *
	 * @param array<string,mixed> $data    The row about to be written.
	 * @param bool                $update  True on an update.
	 * @param int|null            $user_id The user id on an update.
	 * @return array<string,mixed>
	 */
	public static function keep_password( $data, $update, $user_id = null ) {
		if ( ! $update || ! $user_id || ! Agents::is_agent( (int) $user_id ) ) {
			return $data;
		}
		$old = get_userdata( (int) $user_id );
		if ( $old && isset( $data['user_pass'] ) ) {
			$data['user_pass'] = $old->user_pass;
		}
		return $data;
	}

	/**
	 * Keeps an agent user's old email when any writer changes it, and records the attempt.
	 *
	 * @param array<string,mixed> $data   The row about to be written.
	 * @param bool                $update True on an update.
	 * @param int|null            $user_id The user id on an update.
	 * @return array<string,mixed>
	 */
	public static function keep_email( $data, $update, $user_id = null ) {
		if ( ! $update || ! $user_id || ! Agents::is_agent( (int) $user_id ) ) {
			return $data;
		}
		$old = get_userdata( (int) $user_id );
		if ( $old && isset( $data['user_email'] ) && $old->user_email !== $data['user_email'] ) {
			$data['user_email'] = $old->user_email;
			Events::log( 'email_mismatch', (int) get_user_meta( (int) $user_id, Agents::META, true ) );
		}
		return $data;
	}
}
