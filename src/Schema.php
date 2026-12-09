<?php
/**
 * The add-on's three tables.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

defined( 'ABSPATH' ) || exit;

final class Schema {

	public const VERSION        = '2';
	public const VERSION_OPTION = 'aiwm_agent_login_schema_version';

	public static function agents(): string {
		global $wpdb;
		return $wpdb->prefix . 'aiwm_agents';
	}

	public static function links(): string {
		global $wpdb;
		return $wpdb->prefix . 'aiwm_agent_links';
	}

	public static function events(): string {
		global $wpdb;
		return $wpdb->prefix . 'aiwm_agent_events';
	}

	/** Creates or updates the tables. Times are UTC. */
	public static function install(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$agents  = self::agents();
		$links   = self::links();
		$events  = self::events();

		dbDelta(
			"CREATE TABLE {$agents} (
				id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
				user_id BIGINT UNSIGNED NOT NULL,
				email_hash CHAR(64) NOT NULL,
				role VARCHAR(64) NOT NULL,
				approved_by BIGINT UNSIGNED NOT NULL,
				approved_at DATETIME NOT NULL,
				revoked_by BIGINT UNSIGNED NULL,
				revoked_at DATETIME NULL,
				deleted TINYINT(1) NOT NULL DEFAULT 0,
				PRIMARY KEY  (id),
				UNIQUE KEY user_id (user_id),
				KEY email_hash (email_hash)
			) {$charset};"
		);
		dbDelta(
			"CREATE TABLE {$links} (
				id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
				agent_id BIGINT UNSIGNED NOT NULL,
				token_hash CHAR(64) NOT NULL,
				created_at DATETIME NOT NULL,
				expires_at DATETIME NOT NULL,
				used_at DATETIME NULL,
				code_hash CHAR(64) NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY token_hash (token_hash),
				KEY agent_id (agent_id),
				KEY agent_code (agent_id, code_hash)
			) {$charset};"
		);
		dbDelta(
			"CREATE TABLE {$events} (
				id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
				agent_id BIGINT UNSIGNED NULL,
				event VARCHAR(32) NOT NULL,
				actor_id BIGINT UNSIGNED NULL,
				roles VARCHAR(191) NULL,
				ip_bucket VARCHAR(64) NULL,
				created_at DATETIME NOT NULL,
				PRIMARY KEY  (id),
				KEY created_at (created_at)
			) {$charset};"
		);
		update_option( self::VERSION_OPTION, self::VERSION, false );
	}

	/** True when all three tables can be read. */
	public static function exists(): bool {
		global $wpdb;
		$suppress = $wpdb->suppress_errors( true );
		$found    = true;
		foreach ( array( self::agents(), self::links(), self::events() ) as $table ) {
			if ( false === $wpdb->query( "SELECT 1 FROM {$table} LIMIT 1" ) ) { // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name is $wpdb->prefix plus a constant, from Schema.
				$found = false;
			}
		}
		$wpdb->suppress_errors( $suppress );
		return $found;
	}

	/** Drops the tables and the version option, on uninstall. */
	public static function drop(): void {
		global $wpdb;
		foreach ( array( self::agents(), self::links(), self::events() ) as $table ) {
			$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name is $wpdb->prefix plus a constant, from Schema.
		}
		delete_option( self::VERSION_OPTION );
	}
}
