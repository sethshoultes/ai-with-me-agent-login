<?php
/**
 * Boot rules, the updater, the daily purge, activation and deactivation.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

defined( 'ABSPATH' ) || exit;

final class Plugin {

	/** The daily cron event that purges old events. */
	public const DAILY_EVENT = 'aiwm_agent_login_daily';

	/**
	 * Registers nothing on multisite. Elsewhere the guards and the daily purge hook at once, since neither needs core, and a schema
	 * change shipped by an update applies; the rest waits for plugins_loaded.
	 *
	 * @param bool|null $multisite Null reads is_multisite(); a value lets a test choose.
	 */
	public static function boot( ?bool $multisite = null ): void {
		if ( $multisite ?? is_multisite() ) {
			return;
		}
		Guards::hook();
		Agents::hook();
		add_action( self::DAILY_EVENT, array( Events::class, 'purge' ) );
		if ( ! wp_next_scheduled( self::DAILY_EVENT ) ) {
			wp_schedule_event( time(), 'daily', self::DAILY_EVENT );
		}
		if ( Schema::VERSION !== get_option( Schema::VERSION_OPTION ) ) {
			Schema::install();
		}
		add_action( 'plugins_loaded', array( self::class, 'start' ), 10, 0 );
	}

	/**
	 * On plugins_loaded: the rest of the add-on, only when AI With Me is loaded.
	 *
	 * @param bool|null $core_loaded Null looks for core's RateLimit; a value lets a test choose.
	 */
	public static function start( ?bool $core_loaded = null ): void {
		if ( ! ( $core_loaded ?? class_exists( '\AIWithMe\OAuth\RateLimit' ) ) ) {
			return;
		}
		self::register_updates();
		Admin::hook();
		Request::hook();
		MailCheck::hook();
	}

	/**
	 * On activation: the tables, each live approval's role, and the daily purge. Nothing on multisite.
	 *
	 * @param bool      $network_wide Passed by WordPress; unused.
	 * @param bool|null $multisite    Null reads is_multisite(); a value lets a test choose.
	 */
	public static function activate( bool $network_wide = false, ?bool $multisite = null ): void {
		if ( $multisite ?? is_multisite() ) {
			return;
		}
		Schema::install();
		Agents::restore_all();
		if ( ! wp_next_scheduled( self::DAILY_EVENT ) ) {
			wp_schedule_event( time(), 'daily', self::DAILY_EVENT );
		}
	}

	/**
	 * On deactivation: every agent holds nothing while the guards are off. Nothing on multisite.
	 *
	 * @param bool      $network_wide Passed by WordPress; unused.
	 * @param bool|null $multisite    Null reads is_multisite(); a value lets a test choose.
	 */
	public static function deactivate( bool $network_wide = false, ?bool $multisite = null ): void {
		if ( $multisite ?? is_multisite() ) {
			return;
		}
		Agents::strip_all();
		Agents::scramble_passwords();
		wp_clear_scheduled_hook( self::DAILY_EVENT );
		wp_unschedule_hook( Request::SEND_EVENT );
	}

	/** Joins core's signed update check, when this core has one; the wordpress.org build and core 0.1.x have none, and a refusal needs no message. */
	private static function register_updates(): void {
		if ( class_exists( '\AIWithMe\Updates\Checker' ) && method_exists( '\AIWithMe\Updates\Checker', 'register_for' ) ) {
			\AIWithMe\Updates\Checker::register_for( AIWM_AGENT_LOGIN_FILE, 'ai-with-me-agent-login', 'https://ai-with-me.com/updates/ai-with-me-agent-login.json' );
		}
	}
}
