<?php
/**
 * The event record: write, list and purge. It never holds a token, a token's hash, or an unapproved address or its hash.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

defined( 'ABSPATH' ) || exit;

final class Events {

	/** Counts requests for addresses that are not approved agents; the count holds no address. */
	public const UNAPPROVED_OPTION = 'aiwm_agent_login_unapproved_count';

	/** Rows older than this many days go in the daily purge. */
	public const RETENTION_DAYS = 90;

	/**
	 * Records one event.
	 *
	 * @param string              $event    One of the design's event names.
	 * @param int|null            $agent_id The agent row, when there is one.
	 * @param array<string,mixed> $extra    The insert stores only actor_id, roles and ip_bucket from it and drops anything else.
	 */
	public static function log( string $event, ?int $agent_id = null, array $extra = array() ): void {
		global $wpdb;
		$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- own table.
			Schema::events(),
			array(
				'agent_id'   => $agent_id,
				'event'      => substr( $event, 0, 32 ),
				'actor_id'   => isset( $extra['actor_id'] ) ? (int) $extra['actor_id'] : null,
				'roles'      => isset( $extra['roles'] ) ? substr( (string) $extra['roles'], 0, 191 ) : null,
				'ip_bucket'  => isset( $extra['ip_bucket'] ) ? substr( (string) $extra['ip_bucket'], 0, 64 ) : null,
				'created_at' => gmdate( 'Y-m-d H:i:s' ),
			)
		);
	}

	/**
	 * The events of the last $days days, newest first.
	 *
	 * @return array<int,array<string,string|null>>
	 */
	public static function recent( int $days = 30 ): array {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
		$table = Schema::events();
		return (array) $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
			$wpdb->prepare( "SELECT * FROM {$table} WHERE created_at >= %s ORDER BY created_at DESC, id DESC", $since ), // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from Schema.
			ARRAY_A
		);
	}

	/** On the daily event: deletes rows over the retention. */
	public static function purge(): void {
		global $wpdb;
		$before = gmdate( 'Y-m-d H:i:s', time() - self::RETENTION_DAYS * DAY_IN_SECONDS );
		$table  = Schema::events();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", $before ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
	}

	/** Counts a request for an address that is not an approved agent. Nothing about the address is kept. */
	public static function count_unapproved(): void {
		update_option( self::UNAPPROVED_OPTION, self::unapproved_total() + 1, false );
	}

	public static function unapproved_total(): int {
		return (int) get_option( self::UNAPPROVED_OPTION, 0 );
	}
}
