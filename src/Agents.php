<?php
/**
 * Approved agents: approve, re-approve, revoke, deleted users, role sync, strip and restore.
 *
 * Nothing here logs or stores an address or a token; a row keeps only the keyed hash of the address.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

use WP_Error;
use WP_Session_Tokens;
use WP_User;

defined( 'ABSPATH' ) || exit;

final class Agents {

	/** The user meta that marks an agent user and holds its row id. */
	public const META = 'aiwm_agent_login';

	/** Set once every agent user's connections were reset under the outside mark, so the upgrade reset runs once. */
	public const RESET_OPTION = 'aiwm_agent_login_connections_reset';

	/** Set while activation's connection reset failed, so roles stay off and the next load with core tries the restore again. */
	public const RESTORE_PENDING_OPTION = 'aiwm_agent_login_restore_pending';

	/** True only while this add-on removes roles itself, so the role-sync hooks leave the row alone. */
	public static bool $syncing_off = false;

	/** Registers the deleted-user, role-sync and outside-mark hooks; they need no core. */
	public static function hook(): void {
		add_action( 'deleted_user', array( self::class, 'on_deleted_user' ) );
		add_filter( 'aiwm_grant_outside', array( self::class, 'mark_outside' ), 10, 2 );
		add_action( 'set_user_role', array( self::class, 'sync_role' ) );
		add_action( 'add_user_role', array( self::class, 'sync_role' ) );
		add_action( 'remove_user_role', array( self::class, 'sync_role' ) );
	}

	/** Whether a user is an agent user, which carries the row id in its meta. */
	public static function is_agent( int $user_id ): bool {
		return $user_id > 0 && '' !== (string) get_user_meta( $user_id, self::META, true );
	}

	/**
	 * On core's aiwm_grant_outside: a grant made by any user carrying the agent meta, revoked or not, is outside, so it can
	 * never get settings_on. It fails closed: an agent user is never inside, whatever its row says.
	 *
	 * @param mixed $outside What the filter holds so far.
	 * @param mixed $user_id The user making the grant.
	 */
	public static function mark_outside( $outside, $user_id ): bool {
		return (bool) $outside || self::is_agent( (int) $user_id );
	}

	/**
	 * Revokes the AI connections of every user carrying the agent meta, revoked agents' users included, logging
	 * connections_reset for each. Run on the upgrade that adds the mark, on activation and on uninstall, so no agent user
	 * keeps a grant made without the mark. It is recorded as done only when core stores the mark, so a reset against an
	 * older core runs again once core upgrades. False when core is not loaded or a revoke failed; the upgrade reset then
	 * tries again on the next load.
	 */
	public static function reset_connections(): bool {
		if ( ! class_exists( '\AIWithMe\OAuth\Tokens' ) ) {
			return false;
		}
		$ok = true;
		foreach ( self::agent_user_ids() as $id ) {
			if ( is_wp_error( \AIWithMe\OAuth\Tokens::revoke_user( $id ) ) ) {
				$ok = false;
				continue;
			}
			Events::log( 'connections_reset', (int) get_user_meta( $id, self::META, true ) );
		}
		if ( $ok && self::core_marks() ) {
			update_option( self::RESET_OPTION, '1', false );
		}
		return $ok;
	}

	/**
	 * Whether core stores the outside mark: its grants table has the outside column. The table, not core's
	 * Schema::VERSION, since core's code can run a load ahead of its own upgrade.
	 */
	public static function core_marks(): bool {
		global $wpdb;
		$was = $wpdb->suppress_errors( true );
		$col = $wpdb->get_var( $wpdb->prepare( 'SHOW COLUMNS FROM %i LIKE %s', $wpdb->prefix . 'aiwm_grants', 'outside' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a schema check.
		$wpdb->suppress_errors( $was );
		return null !== $col;
	}

	/** Whether any agent is approved and not revoked. */
	public static function has_live(): bool {
		return array() !== self::rows( 'revoked_at IS NULL AND deleted = 0' );
	}

	/** Why approved agents can't sign in on a core that does not store the outside mark, for other admin screens. */
	public static function core_too_old_for_live(): string {
		return __( "Your approved agents can't sign in until AI With Me is updated to 0.4.17 or later.", 'ai-with-me-agent-login' );
	}

	/** Why no agent is approved on a core that does not store the outside mark; the page shows it too. */
	public static function core_too_old(): string {
		return __( "Update AI With Me to 0.4.17 or later before approving an agent. Older versions can't keep an agent's AI apps away from your settings.", 'ai-with-me-agent-login' );
	}

	/** The keyed hash of an address, as the rows store it. */
	public static function email_hash( string $email ): string {
		return hash_hmac( 'sha256', strtolower( trim( $email ) ), wp_salt( 'auth' ) );
	}

	/**
	 * Approves an agent: creates its user, or re-approves a revoked row that passes all six conditions.
	 * Neither happens on a core that does not store the outside mark.
	 *
	 * @param string $email    The agent's address.
	 * @param string $role     A role the approver may grant.
	 * @param int    $approver The approving user's id.
	 * @return int|WP_Error The agent row id.
	 */
	public static function approve( string $email, string $role, int $approver ) {
		$email = trim( $email );
		if ( ! is_email( $email ) ) {
			return new WP_Error( 'aiwm_agent_email', __( 'Enter a valid email address.', 'ai-with-me-agent-login' ) );
		}
		$allowed = self::approver_may_grant( $approver, $role );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! self::core_marks() ) {
			return new WP_Error( 'aiwm_agent_core_too_old', self::core_too_old() );
		}
		$row  = self::revoked_row_for( self::email_hash( $email ) );
		$user = null !== $row ? self::reapprovable_user( $row ) : null;
		if ( null !== $row && null !== $user ) {
			return self::reapprove( $row, $user, $role, $approver );
		}
		if ( email_exists( $email ) ) {
			return new WP_Error( 'aiwm_agent_exists', __( 'A user with this email already exists. Use another address.', 'ai-with-me-agent-login' ) );
		}
		return self::create( $email, $role, $approver );
	}

	/**
	 * Revokes an agent: ends its links, sessions, connections and role.
	 *
	 * @return true|WP_Error
	 */
	public static function revoke( int $agent_id, int $actor ) {
		$row = self::row( $agent_id );
		if ( null === $row || null !== $row['revoked_at'] ) {
			return new WP_Error( 'aiwm_agent_not_live', __( 'That agent is not approved.', 'ai-with-me-agent-login' ) );
		}
		global $wpdb;
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
			Schema::agents(),
			array(
				'revoked_at' => gmdate( 'Y-m-d H:i:s' ),
				'revoked_by' => $actor,
			),
			array( 'id' => $agent_id )
		);
		self::void_links( $agent_id );
		self::close_doors( (int) $row['user_id'] );
		Events::log( 'revoked', $agent_id, array( 'actor_id' => $actor ) );
		return true;
	}

	/** On deleted_user: an agent's row is marked deleted and revoked. The user's meta is already gone, so the row is found by user id. */
	public static function on_deleted_user( $user_id ): void {
		$row = self::row_for_user( (int) $user_id );
		if ( null === $row ) {
			return;
		}
		global $wpdb;
		$fields = array( 'deleted' => 1 );
		$actor  = get_current_user_id();
		if ( null === $row['revoked_at'] ) {
			$fields['revoked_at'] = gmdate( 'Y-m-d H:i:s' );
			if ( $actor > 0 ) {
				$fields['revoked_by'] = $actor;
			}
		}
		$wpdb->update( Schema::agents(), $fields, array( 'id' => (int) $row['id'] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
		self::void_links( (int) $row['id'] );
		if ( class_exists( '\AIWithMe\OAuth\Tokens' ) ) {
			\AIWithMe\OAuth\Tokens::revoke_user( (int) $user_id );
		}
		Events::log( 'deleted', (int) $row['id'], array( 'actor_id' => $actor > 0 ? $actor : null ) );
	}

	/** On set_user_role, add_user_role and remove_user_role: the row follows the owner's change to an agent's role. */
	public static function sync_role( $user_id ): void {
		if ( self::$syncing_off ) {
			return;
		}
		$row = self::row_for_user( (int) $user_id );
		if ( null === $row || null !== $row['revoked_at'] || ! self::carries_meta( (int) $user_id, (int) $row['id'] ) ) {
			return;
		}
		$user = get_userdata( (int) $user_id );
		$role = $user && $user->roles ? (string) reset( $user->roles ) : '';
		global $wpdb;
		$wpdb->update( Schema::agents(), array( 'role' => $role ), array( 'id' => (int) $row['id'] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
		Events::log( 'role_changed', (int) $row['id'], array( 'roles' => $role ) );
	}

	/**
	 * On activation: ends the sessions and AI connections of every agent user, then gives each live row its role back. A
	 * grant made while the add-on was off carried no mark, so it is gone before the role and the mark come back.
	 * A user the row no longer describes is revoked and left without a role; a user the owner gave a role while the add-on was off keeps it, and the row learns it.
	 * If core is loaded and a revoke fails, no role comes back: the restore is marked pending and the next load tries again.
	 */
	public static function restore_all(): void {
		foreach ( self::rows( '1 = 1' ) as $row ) {
			if ( get_userdata( (int) $row['user_id'] ) ) {
				WP_Session_Tokens::get_instance( (int) $row['user_id'] )->destroy_all();
			}
		}
		if ( ! self::reset_connections() && class_exists( '\AIWithMe\OAuth\Tokens' ) ) {
			if ( false === get_option( self::RESTORE_PENDING_OPTION ) ) {
				Events::log( 'reset_failed' ); // once, when the restore first goes pending, not on every load that retries it.
				update_option( self::RESTORE_PENDING_OPTION, '1', false );
			}
			return;
		}
		global $wpdb;
		foreach ( self::rows( 'revoked_at IS NULL AND deleted = 0' ) as $row ) {
			$user = get_userdata( (int) $row['user_id'] );
			if ( ! $user ) {
				continue;
			}
			if ( null === self::reapprovable_user( $row ) ) {
				$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
					Schema::agents(),
					array(
						'revoked_at' => gmdate( 'Y-m-d H:i:s' ),
						'revoked_by' => 0,
					),
					array( 'id' => (int) $row['id'] )
				);
				self::void_links( (int) $row['id'] );
				Events::log( 'revoked', (int) $row['id'] );
				continue;
			}
			if ( $user->roles ) {
				$wpdb->update( Schema::agents(), array( 'role' => (string) reset( $user->roles ) ), array( 'id' => (int) $row['id'] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
			} elseif ( '' !== $row['role'] ) {
				self::set_role_quietly( $user, (string) $row['role'] );
			}
		}
		delete_option( self::RESTORE_PENDING_OPTION );
	}

	/** Gives every user that carries the agent meta a fresh random password, so a hash set before the guards existed cannot outlive the add-on. */
	public static function scramble_passwords(): void {
		foreach ( self::agent_user_ids() as $id ) {
			wp_set_password( wp_generate_password( 64, true, true ), $id );
		}
	}

	/**
	 * Every user that carries the agent meta, whatever its row says.
	 *
	 * @return int[]
	 */
	private static function agent_user_ids(): array {
		return array_map(
			'intval',
			get_users(
				array(
					'meta_key'     => self::META, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
					'meta_compare' => 'EXISTS',
					'fields'       => 'ID',
				)
			)
		);
	}

	/** On deactivation: every live agent holds nothing, has no session and no live link. The rows keep their roles. */
	public static function strip_all(): void {
		self::$syncing_off = true;
		try {
			foreach ( self::rows( 'revoked_at IS NULL' ) as $row ) {
				self::close_doors( (int) $row['user_id'], false );
				self::void_links( (int) $row['id'] );
			}
		} finally {
			self::$syncing_off = false;
		}
	}

	/**
	 * The live row for an address hash: not revoked, its user exists and carries the row's id, and the user's current address hashes to $hash.
	 *
	 * @return array<string,string|null>|null
	 */
	public static function live_for_email_hash( string $hash ): ?array {
		global $wpdb;
		$table = Schema::agents();
		$found = (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE email_hash = %s AND revoked_at IS NULL AND deleted = 0 ORDER BY id", $hash ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		foreach ( $found as $row ) {
			$user = get_userdata( (int) $row['user_id'] );
			if ( $user && self::carries_meta( $user->ID, (int) $row['id'] ) && hash_equals( (string) $row['email_hash'], self::email_hash( $user->user_email ) ) ) {
				return $row;
			}
		}
		return null;
	}

	/**
	 * Every agent row that still has its user, oldest first.
	 *
	 * @return array<int,array<string,string|null>>
	 */
	public static function all(): array {
		return self::rows( 'deleted = 0' );
	}

	/**
	 * One row by id.
	 *
	 * @return array<string,string|null>|null
	 */
	public static function row( int $agent_id ): ?array {
		global $wpdb;
		$table = Schema::agents();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $agent_id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		return is_array( $row ) ? $row : null;
	}

	/**
	 * The row for a user id.
	 *
	 * @return array<string,string|null>|null
	 */
	private static function row_for_user( int $user_id ): ?array {
		global $wpdb;
		$table = Schema::agents();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE user_id = %d", $user_id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		return is_array( $row ) ? $row : null;
	}

	/**
	 * Rows matching a fixed condition written in this file.
	 *
	 * @return array<int,array<string,string|null>>
	 */
	private static function rows( string $where ): array {
		global $wpdb;
		$table = Schema::agents();
		return (array) $wpdb->get_results( "SELECT * FROM {$table} WHERE {$where} ORDER BY id", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
	}

	/**
	 * The newest revoked, not-deleted row for an address hash (condition 1; a deleted row is condition 6).
	 *
	 * @return array<string,string|null>|null
	 */
	private static function revoked_row_for( string $hash ): ?array {
		global $wpdb;
		$table = Schema::agents();
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE email_hash = %s AND revoked_at IS NOT NULL AND deleted = 0 ORDER BY id DESC LIMIT 1", $hash ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
		return is_array( $row ) ? $row : null;
	}

	private static function carries_meta( int $user_id, int $agent_id ): bool {
		return (string) get_user_meta( $user_id, self::META, true ) === (string) $agent_id;
	}

	/**
	 * Whether the approver holds the three capabilities and may grant the role, as that user.
	 *
	 * @return true|WP_Error
	 */
	private static function approver_may_grant( int $approver, string $role ) {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$previous = get_current_user_id();
		wp_set_current_user( $approver );
		try {
			$may = user_can( $approver, 'manage_options' ) && user_can( $approver, 'create_users' ) && user_can( $approver, 'promote_users' );
			if ( ! $may ) {
				return new WP_Error( 'aiwm_agent_caps', __( 'You may not approve agents.', 'ai-with-me-agent-login' ) );
			}
			if ( ! array_key_exists( $role, get_editable_roles() ) ) {
				return new WP_Error( 'aiwm_agent_role', __( 'You may not give that role.', 'ai-with-me-agent-login' ) );
			}
			return true;
		} finally {
			wp_set_current_user( $previous );
		}
	}

	/**
	 * Conditions 2, 3 and 4 of re-approval: the row's user exists, carries the row's id, and still has the address.
	 * Conditions 1 and 6 are in revoked_row_for()'s SQL; 5 is approver_may_grant().
	 *
	 * @param array<string,string|null> $row The revoked row.
	 */
	private static function reapprovable_user( array $row ): ?WP_User {
		$user = get_userdata( (int) $row['user_id'] );
		if ( ! $user || ! self::carries_meta( $user->ID, (int) $row['id'] ) || ! hash_equals( (string) $row['email_hash'], self::email_hash( $user->user_email ) ) ) {
			return null;
		}
		return $user;
	}

	/**
	 * Updates the revoked row and gives its user the role back.
	 *
	 * @param array<string,string|null> $row  The revoked row.
	 * @param WP_User                   $user The row's user, already checked.
	 * @return int The agent row id.
	 */
	private static function reapprove( array $row, WP_User $user, string $role, int $approver ): int {
		global $wpdb;
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
			Schema::agents(),
			array(
				'revoked_at'  => null,
				'revoked_by'  => null,
				'role'        => $role,
				'approved_by' => $approver,
				'approved_at' => gmdate( 'Y-m-d H:i:s' ),
			),
			array( 'id' => (int) $row['id'] )
		);
		self::set_role_quietly( $user, $role );
		Events::log(
			'reapproved',
			(int) $row['id'],
			array(
				'actor_id' => $approver,
				'roles'    => $role,
			)
		);
		return (int) $row['id'];
	}

	/**
	 * Creates the agent's own user and its row.
	 *
	 * @return int|WP_Error
	 */
	private static function create( string $email, string $role, int $approver ) {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/user.php';
		$fail = new WP_Error( 'aiwm_agent_create', __( 'The agent could not be created.', 'ai-with-me-agent-login' ) );
		// The user is made with no role at all: core would otherwise give it the site's default role before the guard meta exists.
		$no_role = static fn() => '';
		add_filter( 'pre_option_default_role', $no_role );
		try {
			$user_id = wp_insert_user(
				array(
					'user_login' => self::unique_login( $email ),
					'user_email' => $email,
					'user_pass'  => wp_generate_password( 64, true, true ),
					'role'       => '',
				)
			);
		} finally {
			remove_filter( 'pre_option_default_role', $no_role );
		}
		if ( is_wp_error( $user_id ) ) {
			return $fail;
		}
		$inserted = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- own table.
			Schema::agents(),
			array(
				'user_id'     => $user_id,
				'email_hash'  => self::email_hash( $email ),
				'role'        => $role,
				'approved_by' => $approver,
				'approved_at' => gmdate( 'Y-m-d H:i:s' ),
			)
		);
		if ( ! $inserted ) {
			wp_delete_user( $user_id );
			return $fail;
		}
		$agent_id = (int) $wpdb->insert_id;
		if ( ! update_user_meta( $user_id, self::META, $agent_id ) ) {
			$wpdb->delete( Schema::agents(), array( 'id' => $agent_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
			wp_delete_user( $user_id );
			return $fail;
		}
		$user = get_userdata( $user_id );
		if ( $user ) {
			self::set_role_quietly( $user, $role );
		}
		Events::log(
			'approved',
			$agent_id,
			array(
				'actor_id' => $approver,
				'roles'    => $role,
			)
		);
		return $agent_id;
	}

	/** Sets a role without the role-sync hooks writing the row or logging a role change. */
	private static function set_role_quietly( WP_User $user, string $role ): void {
		$was               = self::$syncing_off;
		self::$syncing_off = true;
		try {
			$user->set_role( $role );
		} finally {
			self::$syncing_off = $was;
		}
	}

	/** A login from the address's local part, made unique with a number. */
	private static function unique_login( string $email ): string {
		$base = strtolower( sanitize_user( strstr( $email, '@', true ), true ) );
		$base = '' !== $base ? $base : 'agent';
		$name = $base;
		for ( $i = 2; username_exists( $name ); $i++ ) {
			$name = $base . $i;
		}
		return $name;
	}

	/** Ends a user's sessions and connections and removes its roles, leaving the row's role alone. */
	private static function close_doors( int $user_id, bool $with_connections = true ): void {
		$was               = self::$syncing_off;
		self::$syncing_off = true;
		try {
			WP_Session_Tokens::get_instance( $user_id )->destroy_all();
			if ( $with_connections && class_exists( '\AIWithMe\OAuth\Tokens' ) ) {
				\AIWithMe\OAuth\Tokens::revoke_user( $user_id );
			}
			$user = get_userdata( $user_id );
			if ( $user ) {
				foreach ( $user->roles as $user_role ) {
					$user->remove_role( $user_role );
				}
			}
		} finally {
			self::$syncing_off = $was;
		}
	}

	/** Voids an agent's live links by expiring them; used_at stays NULL, so a voided link reads "expired", not "used". */
	public static function void_links( int $agent_id ): void {
		global $wpdb;
		$table = Schema::links();
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET expires_at = %s WHERE agent_id = %d AND used_at IS NULL AND expires_at > %s", gmdate( 'Y-m-d H:i:s' ), $agent_id, gmdate( 'Y-m-d H:i:s' ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a constant, from Schema.
	}
}
