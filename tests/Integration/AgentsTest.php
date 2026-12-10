<?php
/**
 * Approved agents: approve, re-approve, revoke, deleted users, role sync, strip and restore.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Agents;
use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\Schema;

class AgentsTest extends WP_UnitTestCase {

	private int $admin;

	public function set_up(): void {
		parent::set_up();
		Schema::install();
		Agents::hook();
		$this->admin = self::factory()->user->create( array( 'role' => 'administrator' ) );
	}

	private function row( int $id ): array {
		global $wpdb;
		return (array) $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . Schema::agents() . ' WHERE id = %d', $id ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
	}

	private function count_rows(): int {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Schema::agents() ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
	}

	private function approve( string $email = 'muse@example.com', string $role = 'author' ): int {
		$id = Agents::approve( $email, $role, $this->admin );
		$this->assertIsInt( $id, is_wp_error( $id ) ? $id->get_error_message() : '' );
		return $id;
	}

	private function events( string $name ): int {
		return count( array_filter( Events::recent(), static fn( $e ) => $e['event'] === $name ) );
	}

	/** An administrator with the named capability denied ('' for none), so it is the only one missing. */
	private function approver_without( string $missing ): int {
		$id   = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$user = new WP_User( $id );
		if ( '' !== $missing ) {
			$user->add_cap( $missing, false );
		}
		return $id;
	}

	public function test_email_hash_is_keyed_lowercase_and_trimmed(): void {
		$this->assertSame( hash_hmac( 'sha256', 'muse@example.com', wp_salt( 'auth' ) ), Agents::email_hash( '  Muse@Example.com ' ) );
	}

	public function test_approve_needs_all_three_caps(): void {
		foreach ( array( 'manage_options', 'create_users', 'promote_users' ) as $cap ) {
			$result = Agents::approve( 'muse@example.com', 'author', $this->approver_without( $cap ) );
			$this->assertWPError( $result, "missing {$cap}" );
			$this->assertSame( 0, $this->count_rows() );
			$this->assertFalse( email_exists( 'muse@example.com' ) );
		}
		$this->assertIsInt( Agents::approve( 'muse@example.com', 'author', $this->approver_without( '' ) ) );
	}

	public function test_approve_offers_only_editable_roles(): void {
		// A role plugin or multisite narrows what an approver may grant, through core's editable_roles filter.
		$narrow = static function ( $roles ) {
			unset( $roles['administrator'] );
			return $roles;
		};
		add_filter( 'editable_roles', $narrow );
		$this->assertWPError( Agents::approve( 'muse@example.com', 'administrator', $this->admin ) );
		$this->assertFalse( email_exists( 'muse@example.com' ) );
		$this->assertIsInt( Agents::approve( 'muse@example.com', 'author', $this->admin ) );
		remove_filter( 'editable_roles', $narrow );
		$this->assertIsInt( Agents::approve( 'boss@example.com', 'administrator', $this->admin ) );
		$this->assertWPError( Agents::approve( 'nobody@example.com', 'no_such_role', $this->admin ) );
	}

	public function test_approve_creates_a_user_with_the_role_and_meta(): void {
		$current = get_current_user_id();
		$id      = $this->approve( 'Muse@Example.com', 'editor' );
		$row     = $this->row( $id );
		$user    = get_user_by( 'email', 'muse@example.com' );
		$this->assertSame( (int) $user->ID, (int) $row['user_id'] );
		$this->assertSame( array( 'editor' ), $user->roles );
		$this->assertSame( (string) $id, (string) get_user_meta( $user->ID, 'aiwm_agent_login', true ) );
		$this->assertSame( Agents::email_hash( 'muse@example.com' ), $row['email_hash'] );
		$this->assertSame( 'editor', $row['role'] );
		$this->assertSame( (int) $this->admin, (int) $row['approved_by'] );
		$this->assertNull( $row['revoked_at'] );
		$this->assertStringStartsWith( 'muse', $user->user_login );
		$this->assertSame( 1, $this->events( 'approved' ) );
		$this->assertSame( $current, get_current_user_id(), 'the current user is put back' );
	}

	public function test_approve_makes_the_login_unique(): void {
		self::factory()->user->create( array( 'user_login' => 'muse' ) );
		$id = $this->approve();
		$this->assertNotSame( 'muse', get_userdata( (int) $this->row( $id )['user_id'] )->user_login );
	}

	public function test_approve_refuses_an_existing_email(): void {
		self::factory()->user->create( array( 'user_email' => 'taken@example.com' ) );
		$result = Agents::approve( 'taken@example.com', 'author', $this->admin );
		$this->assertWPError( $result );
		$this->assertSame( 'A user with this email already exists. Use another address.', $result->get_error_message() );
		$this->assertSame( 0, $this->count_rows() );
		$this->assertIsInt( Agents::approve( 'free@example.com', 'author', $this->admin ) );
	}

	public function test_administrator_can_be_approved_by_an_administrator(): void {
		$id = $this->approve( 'boss@example.com', 'administrator' );
		$this->assertSame( array( 'administrator' ), get_userdata( (int) $this->row( $id )['user_id'] )->roles );
	}

	/** A revoked agent ready to be re-approved. */
	private function revoked( string $email = 'muse@example.com' ): array {
		$id  = $this->approve( $email );
		$uid = (int) $this->row( $id )['user_id'];
		$this->assertTrue( Agents::revoke( $id, $this->admin ) );
		return array( $id, $uid );
	}

	/** A fresh client's id. */
	private function client_id(): string {
		$client = \AIWithMe\OAuth\Clients::register(
			array(
				'redirect_uris' => array( 'http://127.0.0.1:8123/cb' ),
				'client_name'   => 'Test app',
			)
		);
		$this->assertIsArray( $client, is_wp_error( $client ) ? $client->get_error_message() : '' );
		return $client['client_id'];
	}

	/** A grant for a user through a fresh client, at a ceiling it may pick ('drafts' suits any user, a role-less one included). */
	private function grant_for( int $uid, string $role = 'drafts' ): int {
		$grant = \AIWithMe\OAuth\Tokens::create_grant( $this->client_id(), $uid, array(), $role );
		$this->assertGreaterThan( 0, $grant );
		return $grant;
	}

	private function outside( int $grant ): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT outside FROM %i WHERE id = %d', $wpdb->prefix . 'aiwm_grants', $grant ) );
	}

	private function grant_revoked( int $grant ): bool {
		global $wpdb;
		return null !== $wpdb->get_var( $wpdb->prepare( 'SELECT revoked_at FROM %i WHERE id = %d', $wpdb->prefix . 'aiwm_grants', $grant ) );
	}

	public function test_reapprove_needs_each_of_the_six_conditions(): void {
		global $wpdb;
		$users = $wpdb->users;

		// 1. A revoked row is found by the email's hash: a stranger's address does not match, even though that user exists.
		self::factory()->user->create( array( 'user_email' => 'stranger@example.com' ) );
		$this->assertWPError( Agents::approve( 'stranger@example.com', 'author', $this->admin ) );

		// 2 and 4 are refused only while the user still holds the address; see the two tests that follow.
		list( $id, $uid ) = $this->revoked();

		// 3. The user's aiwm_agent_login equals the row id.
		update_user_meta( $uid, 'aiwm_agent_login', $id + 1000 );
		$this->assertWPError( Agents::approve( 'muse@example.com', 'author', $this->admin ) );
		update_user_meta( $uid, 'aiwm_agent_login', $id );

		// 5. The approver holds the three capabilities and may grant the role.
		$this->assertWPError( Agents::approve( 'muse@example.com', 'author', $this->approver_without( 'promote_users' ) ) );
		$this->assertWPError( Agents::approve( 'muse@example.com', 'no_such_role', $this->admin ) );

		// 6. The row is not from a deleted user.
		$wpdb->update( Schema::agents(), array( 'deleted' => 1 ), array( 'id' => $id ) );
		$this->assertWPError( Agents::approve( 'muse@example.com', 'author', $this->admin ), 'the user still exists, so the address is taken' );
		$wpdb->update( Schema::agents(), array( 'deleted' => 0 ), array( 'id' => $id ) );

		// All six hold: the same row is updated, with no new row and no new user.
		$users_before = count_users()['total_users'];
		$result       = Agents::approve( 'muse@example.com', 'editor', $this->admin );
		$this->assertSame( $id, $result );
		$this->assertSame( 1, $this->count_rows() );
		$this->assertSame( $users_before, count_users()['total_users'] );
		$row = $this->row( $id );
		$this->assertNull( $row['revoked_at'] );
		$this->assertNull( $row['revoked_by'] );
		$this->assertSame( 'editor', $row['role'] );
		$this->assertSame( array( 'editor' ), get_userdata( $uid )->roles );
		$this->assertSame( 1, $this->events( 'reapproved' ) );
	}

	public function test_a_vanished_user_does_not_block_the_address(): void {
		global $wpdb;
		list( $id, $uid ) = $this->revoked();
		// Condition 2 broken: the row's user is gone without the hook firing, and the address is free.
		$wpdb->delete( $wpdb->users, array( 'ID' => $uid ) );
		clean_user_cache( $uid );
		$new = Agents::approve( 'muse@example.com', 'author', $this->admin );
		$this->assertIsInt( $new );
		$this->assertNotSame( $id, $new );
		$this->assertNotSame( $uid, (int) $this->row( $new )['user_id'] );
		$this->assertSame( array( 'author' ), get_userdata( (int) $this->row( $new )['user_id'] )->roles );
		$this->assertSame( 2, $this->count_rows() );
		$this->assertNotNull( $this->row( $id )['revoked_at'], 'the old row stays revoked' );
	}

	public function test_a_user_who_changed_address_does_not_block_the_old_address(): void {
		global $wpdb;
		list( $id, $uid ) = $this->revoked();
		// Condition 4 broken: the user's address changed, so the old address is free.
		$wpdb->update( $wpdb->users, array( 'user_email' => 'other@example.com' ), array( 'ID' => $uid ) );
		clean_user_cache( $uid );
		$new = Agents::approve( 'muse@example.com', 'author', $this->admin );
		$this->assertIsInt( $new );
		$this->assertNotSame( $id, $new );
		$this->assertSame( 'muse@example.com', get_userdata( (int) $this->row( $new )['user_id'] )->user_email );
		$this->assertSame( 'other@example.com', get_userdata( $uid )->user_email, 'the old user is untouched' );
		// And the refusal stays when a user still holds the address.
		$this->assertWPError( Agents::approve( 'other@example.com', 'author', $this->admin ) );
	}

	public function test_a_user_never_holds_a_role_without_the_guard_meta(): void {
		$seen = array();
		$spy  = static function ( $user_id, $role ) use ( &$seen ) {
			if ( '' !== $role ) {
				$seen[] = (string) get_user_meta( $user_id, 'aiwm_agent_login', true );
			}
		};
		add_action( 'set_user_role', $spy, 5, 2 );
		$roles_at_register = null;
		add_action(
			'user_register',
			static function ( $user_id ) use ( &$roles_at_register ) {
				$roles_at_register = get_userdata( $user_id )->roles;
			}
		);
		$id = $this->approve( 'muse@example.com', 'editor' );
		$this->assertSame( array(), $roles_at_register, 'no role at insert, not even the default role' );
		$this->assertSame( array( (string) $id ), $seen, 'the meta was there when the role was set' );
		$this->assertSame( array( 'editor' ), get_user_by( 'email', 'muse@example.com' )->roles );
		$this->assertSame( 0, $this->events( 'role_changed' ) );
	}

	public function test_a_failed_row_insert_deletes_the_user(): void {
		$break = static fn( $query ) => ( str_starts_with( $query, 'INSERT INTO' ) && str_contains( $query, Schema::agents() ) ) ? 'INSERT INTO aiwm_no_such_table VALUES (1)' : $query;
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		add_filter( 'query', $break );
		$result = Agents::approve( 'muse@example.com', 'author', $this->admin );
		remove_filter( 'query', $break );
		$wpdb->suppress_errors( $quiet );
		$this->assertWPError( $result );
		$this->assertFalse( email_exists( 'muse@example.com' ), 'no role-less or role-holding user is left behind' );
		$this->assertSame( 0, $this->count_rows() );
	}

	public function test_a_live_agents_address_is_not_reapprovable(): void {
		$this->approve();
		$this->assertWPError( Agents::approve( 'muse@example.com', 'author', $this->admin ) );
	}

	public function test_deleted_users_row_is_never_reapproved_and_a_new_user_is_made(): void {
		list( $id, $uid ) = $this->revoked();
		wp_delete_user( $uid );
		$this->assertSame( '1', (string) $this->row( $id )['deleted'] );
		$new = Agents::approve( 'muse@example.com', 'author', $this->admin );
		$this->assertIsInt( $new );
		$this->assertNotSame( $id, $new );
		$this->assertNotSame( $uid, (int) $this->row( $new )['user_id'] );
		$this->assertSame( '1', (string) $this->row( $id )['deleted'] );
		$this->assertSame( 2, $this->count_rows() );
	}

	public function test_revoke_ends_sessions_links_and_connections_and_removes_the_role(): void {
		global $wpdb;
		$id  = $this->approve();
		$uid = (int) $this->row( $id )['user_id'];
		WP_Session_Tokens::get_instance( $uid )->create( time() + 3600 );
		$now = gmdate( 'Y-m-d H:i:s' );
		$wpdb->insert(
			Schema::links(),
			array(
				'agent_id'   => $id,
				'token_hash' => str_repeat( 'a', 64 ),
				'created_at' => $now,
				'expires_at' => gmdate( 'Y-m-d H:i:s', time() + 900 ),
			)
		);
		$grant = $this->grant_for( $uid, 'author' );

		$this->assertTrue( Agents::revoke( $id, $this->admin ) );

		$row = $this->row( $id );
		$this->assertNotNull( $row['revoked_at'] );
		$this->assertSame( (int) $this->admin, (int) $row['revoked_by'] );
		$this->assertSame( array(), WP_Session_Tokens::get_instance( $uid )->get_all() );
		$this->assertNull( $wpdb->get_var( 'SELECT used_at FROM ' . Schema::links() . ' WHERE agent_id = ' . (int) $id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
		$this->assertLessThanOrEqual( gmdate( 'Y-m-d H:i:s' ), $wpdb->get_var( 'SELECT expires_at FROM ' . Schema::links() . ' WHERE agent_id = ' . (int) $id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
		$this->assertTrue( $this->grant_revoked( $grant ) );
		$this->assertSame( array(), get_userdata( $uid )->roles );
		$this->assertSame( 1, $this->events( 'revoked' ) );
		$this->assertInstanceOf( WP_Error::class, Agents::revoke( $id, $this->admin ), 'a second revoke does nothing' );
	}

	/** @return array<string,array{0:string}> */
	public static function role_changes(): array {
		return array(
			'set'    => array( 'set' ),
			'add'    => array( 'add' ),
			'remove' => array( 'remove' ),
		);
	}

	/** @dataProvider role_changes */
	public function test_role_change_by_owner_writes_the_row( string $how ): void {
		$id   = $this->approve();
		$user = new WP_User( (int) $this->row( $id )['user_id'] );
		switch ( $how ) {
			case 'set':
				$user->set_role( 'editor' );
				$expect = 'editor';
				break;
			case 'add':
				$user->add_role( 'subscriber' );
				$expect = 'author';
				$this->assertSame( 'author', $this->row( $id )['role'], 'the first role stays first' );
				break;
			default:
				$user->add_role( 'subscriber' );
				$user->remove_role( 'author' );
				$expect = 'subscriber';
		}
		$this->assertSame( $expect, $this->row( $id )['role'] );
		$this->assertGreaterThanOrEqual( 1, $this->events( 'role_changed' ) );
	}

	public function test_removing_the_last_role_writes_an_empty_role(): void {
		$id = $this->approve();
		( new WP_User( (int) $this->row( $id )['user_id'] ) )->remove_role( 'author' );
		$this->assertSame( '', $this->row( $id )['role'] );
	}

	public function test_a_role_change_on_a_non_agent_writes_nothing(): void {
		$other = self::factory()->user->create( array( 'role' => 'author' ) );
		( new WP_User( $other ) )->set_role( 'editor' );
		$this->assertSame( 0, $this->events( 'role_changed' ) );
	}

	public function test_revoke_and_deactivate_do_not_write_the_row(): void {
		$one = $this->approve( 'one@example.com', 'editor' );
		$two = $this->approve( 'two@example.com', 'author' );
		Agents::revoke( $one, $this->admin );
		Agents::strip_all();
		$this->assertSame( 'editor', $this->row( $one )['role'] );
		$this->assertSame( 'author', $this->row( $two )['role'] );
		$this->assertSame( 0, $this->events( 'role_changed' ) );
		( new WP_User( (int) $this->row( $two )['user_id'] ) )->set_role( 'contributor' );
		$this->assertSame( 'contributor', $this->row( $two )['role'], 'the flag is reset, so the owner can change a role again' );
	}

	public function test_deactivate_then_activate_restores_the_current_role(): void {
		$id  = $this->approve( 'boss@example.com', 'administrator' );
		$uid = (int) $this->row( $id )['user_id'];
		( new WP_User( $uid ) )->set_role( 'author' );
		WP_Session_Tokens::get_instance( $uid )->create( time() + 3600 );

		Agents::strip_all();
		$this->assertSame( array(), get_userdata( $uid )->roles );
		$this->assertSame( array(), WP_Session_Tokens::get_instance( $uid )->get_all() );
		$this->assertSame( 'author', $this->row( $id )['role'] );

		// A session opened while the add-on was off must be gone before the role returns.
		$sessions_when_role_set = null;
		add_action(
			'set_user_role',
			static function ( $user_id ) use ( &$sessions_when_role_set ) {
				$sessions_when_role_set = count( WP_Session_Tokens::get_instance( (int) $user_id )->get_all() );
			}
		);
		WP_Session_Tokens::get_instance( $uid )->create( time() + 3600 );
		Agents::restore_all();
		$this->assertSame( 0, $sessions_when_role_set );
		$this->assertSame( array( 'author' ), get_userdata( $uid )->roles );
	}

	public function test_activation_ends_sessions_of_revoked_agents_too(): void {
		list( $id, $uid ) = $this->revoked();
		WP_Session_Tokens::get_instance( $uid )->create( time() + 3600 );
		Agents::restore_all();
		$this->assertSame( array(), WP_Session_Tokens::get_instance( $uid )->get_all() );
		$this->assertSame( array(), get_userdata( $uid )->roles );
	}

	public function test_activation_revokes_a_row_whose_user_lost_the_guard_meta_or_address(): void {
		global $wpdb;
		$meta    = $this->approve( 'meta@example.com', 'editor' );
		$changed = $this->approve( 'changed@example.com', 'editor' );
		$kept    = $this->approve( 'kept@example.com', 'editor' );
		$meta_u  = (int) $this->row( $meta )['user_id'];
		$chg_u   = (int) $this->row( $changed )['user_id'];
		$kept_u  = (int) $this->row( $kept )['user_id'];
		Agents::strip_all();
		delete_user_meta( $meta_u, 'aiwm_agent_login' );
		$wpdb->update( $wpdb->users, array( 'user_email' => 'elsewhere@example.com' ), array( 'ID' => $chg_u ) );
		clean_user_cache( $chg_u );
		Agents::restore_all();
		foreach ( array( $meta, $changed ) as $revoked_id ) {
			$row = $this->row( $revoked_id );
			$this->assertNotNull( $row['revoked_at'] );
			$this->assertSame( '0', (string) $row['revoked_by'] );
		}
		$this->assertSame( array(), get_userdata( $meta_u )->roles );
		$this->assertSame( array(), get_userdata( $chg_u )->roles );
		$this->assertNull( $this->row( $kept )['revoked_at'] );
		$this->assertSame( array( 'editor' ), get_userdata( $kept_u )->roles, 'a row that still matches is restored' );
	}

	public function test_activation_keeps_a_role_the_owner_gave_while_it_was_off(): void {
		$id  = $this->approve( 'muse@example.com', 'administrator' );
		$uid = (int) $this->row( $id )['user_id'];
		Agents::strip_all();
		// With the add-on off its sync hooks are not there, so the row is not written by the role change.
		foreach ( array( 'set_user_role', 'add_user_role', 'remove_user_role' ) as $hook ) {
			remove_action( $hook, array( Agents::class, 'sync_role' ) );
		}
		( new WP_User( $uid ) )->set_role( 'subscriber' );
		foreach ( array( 'set_user_role', 'add_user_role', 'remove_user_role' ) as $hook ) {
			add_action( $hook, array( Agents::class, 'sync_role' ) );
		}
		$this->assertSame( 'administrator', $this->row( $id )['role'], 'control: the row was not synced' );
		Agents::restore_all();
		$this->assertSame( array( 'subscriber' ), get_userdata( $uid )->roles );
		$this->assertSame( 'subscriber', $this->row( $id )['role'] );
	}

	public function test_activation_logs_no_role_change(): void {
		$this->approve( 'muse@example.com', 'editor' );
		Agents::strip_all();
		Agents::restore_all();
		$this->assertSame( 0, $this->events( 'role_changed' ) );
	}

	public function test_strip_and_restore_leave_revoked_and_deleted_rows_alone(): void {
		list( $revoked_id, $revoked_uid ) = $this->revoked();
		Agents::restore_all();
		$this->assertSame( array(), get_userdata( $revoked_uid )->roles );
		$live = $this->approve( 'live@example.com', 'editor' );
		Agents::strip_all();
		Agents::restore_all();
		$this->assertSame( array( 'editor' ), get_userdata( (int) $this->row( $live )['user_id'] )->roles );
		$this->assertSame( array(), get_userdata( $revoked_uid )->roles );
	}

	public function test_deleted_user_marks_the_row_deleted(): void {
		$id  = $this->approve();
		$uid = (int) $this->row( $id )['user_id'];
		wp_delete_user( $uid );
		$row = $this->row( $id );
		$this->assertSame( '1', (string) $row['deleted'] );
		$this->assertNotNull( $row['revoked_at'] );
		$this->assertSame( 1, $this->events( 'deleted' ) );
	}

	public function test_live_for_email_hash_is_one_query_whatever_the_hash(): void {
		global $wpdb;
		foreach ( array( "a", "b", "c" ) as $n ) {
			Agents::approve( "{$n}-q@example.com", "author", $this->admin );
		}
		wp_cache_flush();
		$counts = array();
		foreach ( array( 'a-q@example.com', 'nobody@example.com' ) as $email ) {
			$wpdb->queries = array();
			$before        = $wpdb->num_queries;
			Agents::live_for_email_hash( Agents::email_hash( $email ) );
			$counts[ $email ] = $wpdb->num_queries - $before;
		}
		$this->assertSame( 1, $counts['nobody@example.com'], 'an unknown hash costs one indexed query, not a walk of every agent' );
	}

	public function test_live_for_email_hash(): void {
		global $wpdb;
		$id   = $this->approve();
		$uid  = (int) $this->row( $id )['user_id'];
		$hash = Agents::email_hash( 'muse@example.com' );
		$this->assertSame( $id, (int) Agents::live_for_email_hash( $hash )['id'] );
		$this->assertNull( Agents::live_for_email_hash( Agents::email_hash( 'no@example.com' ) ) );

		update_user_meta( $uid, 'aiwm_agent_login', $id + 1 );
		$this->assertNull( Agents::live_for_email_hash( $hash ) );
		update_user_meta( $uid, 'aiwm_agent_login', $id );
		$this->assertNotNull( Agents::live_for_email_hash( $hash ) );

		$wpdb->update( $wpdb->users, array( 'user_email' => 'other@example.com' ), array( 'ID' => $uid ) );
		clean_user_cache( $uid );
		$this->assertNull( Agents::live_for_email_hash( $hash ) );
		$wpdb->update( $wpdb->users, array( 'user_email' => 'muse@example.com' ), array( 'ID' => $uid ) );
		clean_user_cache( $uid );

		Agents::revoke( $id, $this->admin );
		$this->assertNull( Agents::live_for_email_hash( $hash ) );
	}

	public function test_events_hold_no_email_or_hash(): void {
		$this->approve();
		$blob = wp_json_encode( Events::recent() );
		$this->assertStringNotContainsString( 'muse@example.com', $blob );
		$this->assertStringNotContainsString( Agents::email_hash( 'muse@example.com' ), $blob );
	}

	public function test_any_user_carrying_the_agent_meta_makes_outside_grants_revoked_or_not(): void {
		$author = (int) $this->row( $this->approve() )['user_id'];
		$boss   = (int) $this->row( $this->approve( 'boss@example.com', 'administrator' ) )['user_id'];
		list( , $gone ) = $this->revoked( 'gone@example.com' );
		$person = self::factory()->user->create( array( 'role' => 'administrator' ) );

		$this->assertTrue( apply_filters( 'aiwm_grant_outside', false, $author, 'c' ), 'an Author agent' );
		$this->assertTrue( apply_filters( 'aiwm_grant_outside', false, $boss, 'c' ), 'an Administrator agent' );
		$this->assertTrue( apply_filters( 'aiwm_grant_outside', false, $gone, 'c' ), 'a revoked agent\'s user: fail closed' );
		$this->assertFalse( apply_filters( 'aiwm_grant_outside', false, $person, 'c' ), 'a person is inside' );
		$this->assertTrue( apply_filters( 'aiwm_grant_outside', true, $person, 'c' ), 'another add-on\'s mark stays' );
		$this->assertFalse( apply_filters( 'aiwm_grant_outside', false, 0, 'c' ) );
	}

	public function test_the_upgrade_resets_every_agent_users_connections_once(): void {
		list( , $gone ) = $this->revoked( 'gone@example.com' );
		$live           = (int) $this->row( $this->approve() )['user_id'];
		$person         = self::factory()->user->create( array( 'role' => 'editor' ) );
		$grants         = array(
			'live'   => $this->grant_for( $live ),
			'gone'   => $this->grant_for( $gone ),
			'person' => $this->grant_for( $person ),
		);
		delete_option( Agents::RESET_OPTION );

		\AIWithMeAgentLogin\Plugin::start( true );
		$this->assertTrue( $this->grant_revoked( $grants['live'] ), 'a live agent\'s grant' );
		$this->assertTrue( $this->grant_revoked( $grants['gone'] ), 'a revoked agent\'s user\'s grant' );
		$this->assertFalse( $this->grant_revoked( $grants['person'] ), 'a person\'s grant stays' );
		$this->assertSame( 2, $this->events( 'connections_reset' ) );

		$again = $this->grant_for( $live );
		\AIWithMeAgentLogin\Plugin::start( true );
		$this->assertFalse( $this->grant_revoked( $again ), 'the next load revokes nothing more' );
		$this->assertSame( 2, $this->events( 'connections_reset' ) );
	}

	public function test_a_failed_revoke_leaves_the_upgrade_reset_to_try_again(): void {
		$this->grant_for( (int) $this->row( $this->approve() )['user_id'] );
		delete_option( Agents::RESET_OPTION );
		$fail = static fn( $q ) => str_contains( $q, 'SET revoked_at' ) ? 'UPDATE aiwm_no_such_table SET x = 1' : $q;
		add_filter( 'query', $fail, 1 );
		$GLOBALS['wpdb']->suppress_errors( true );
		$this->assertFalse( Agents::reset_connections() );
		$GLOBALS['wpdb']->suppress_errors( false );
		remove_filter( 'query', $fail, 1 );
		$this->assertFalse( get_option( Agents::RESET_OPTION ), 'not marked done' );
		$this->assertTrue( Agents::reset_connections() );
		$this->assertSame( '1', get_option( Agents::RESET_OPTION ) );
	}

	public function test_activation_revokes_a_grant_made_while_the_add_on_was_off_before_the_role_returns(): void {
		$id  = $this->approve();
		$uid = (int) $this->row( $id )['user_id'];
		Agents::strip_all();
		$this->assertSame( array(), get_userdata( $uid )->roles, 'control: off, no role' );
		$grant = $this->grant_for( $uid );

		$revoked_when_role_set = null;
		add_action(
			'set_user_role',
			function () use ( &$revoked_when_role_set, $grant ) {
				$revoked_when_role_set = $this->grant_revoked( $grant );
			}
		);
		Agents::restore_all();
		$this->assertTrue( $revoked_when_role_set, 'gone before the role came back' );
		$this->assertSame( array( 'author' ), get_userdata( $uid )->roles );
		$this->assertSame( 1, $this->events( 'connections_reset' ) );
	}

	public function test_a_real_grant_by_an_agent_user_stores_outside_1_revoked_included(): void {
		$author = (int) $this->row( $this->approve() )['user_id'];
		list( , $gone ) = $this->revoked( 'gone@example.com' );
		$person = self::factory()->user->create( array( 'role' => 'editor' ) );
		$this->assertSame( 1, $this->outside( $this->grant_for( $author, 'author' ) ), 'an Author agent' );
		$this->assertSame( 1, $this->outside( $this->grant_for( $gone ) ), 'a revoked agent\'s user, at drafts' );
		$this->assertSame( 0, $this->outside( $this->grant_for( $person, 'editor' ) ), 'a person' );
	}

	public function test_an_author_agent_is_refused_an_editor_or_administrator_grant(): void {
		$author = (int) $this->row( $this->approve() )['user_id'];
		foreach ( array( 'editor', 'administrator' ) as $role ) {
			$this->assertSame( 0, \AIWithMe\OAuth\Tokens::create_grant( $this->client_id(), $author, array(), $role ), $role );
		}
		$this->assertSame( 1, $this->outside( $this->grant_for( $author, 'author' ) ), 'control: author is allowed, and outside' );
	}

	public function test_the_upgrade_reset_waits_for_a_core_that_stores_the_mark(): void {
		$this->assertTrue( Agents::core_marks(), 'control: this core stores the mark' );
		$grant = $this->grant_for( (int) $this->row( $this->approve() )['user_id'] );
		delete_option( Agents::RESET_OPTION );

		// An older core: its grants table has no outside column.
		$old = static fn( $q ) => preg_match( '/^SHOW COLUMNS FROM .*aiwm_grants.* LIKE .outside./', $q ) ? 'SELECT 1 FROM DUAL WHERE 1 = 0' : $q;
		add_filter( 'query', $old );
		$this->assertFalse( Agents::core_marks() );
		\AIWithMeAgentLogin\Plugin::start( true );
		$this->assertFalse( $this->grant_revoked( $grant ), 'no reset against a core with no mark' );
		$this->assertSame( 0, $this->events( 'connections_reset' ) );
		$this->assertTrue( Agents::reset_connections(), 'activation still revokes' );
		$this->assertTrue( $this->grant_revoked( $grant ) );
		$this->assertFalse( get_option( Agents::RESET_OPTION ), 'but is not recorded as the upgrade reset' );
		remove_filter( 'query', $old );

		// Core upgrades: the next load runs the reset and records it.
		\AIWithMeAgentLogin\Plugin::start( true );
		$this->assertSame( '1', get_option( Agents::RESET_OPTION ) );
		$this->assertSame( 2, $this->events( 'connections_reset' ) );
	}

	public function test_activation_keeps_roles_off_when_the_reset_fails(): void {
		$uid = (int) $this->row( $this->approve() )['user_id'];
		Agents::strip_all();
		$grant = $this->grant_for( $uid );
		$fail  = static fn( $q ) => str_contains( $q, 'SET revoked_at' ) ? 'UPDATE aiwm_no_such_table SET x = 1' : $q;
		add_filter( 'query', $fail, 1 );
		$GLOBALS['wpdb']->suppress_errors( true );
		Agents::restore_all();
		Agents::restore_all(); // a later load that retries and fails again logs nothing new
		$GLOBALS['wpdb']->suppress_errors( false );
		remove_filter( 'query', $fail, 1 );
		$this->assertFalse( $this->grant_revoked( $grant ), 'control: the grant made while off is still live' );
		$this->assertSame( array(), get_userdata( $uid )->roles, 'no role back beside a live connection' );
		$this->assertSame( 1, $this->events( 'reset_failed' ) );
		$this->assertSame( '1', get_option( Agents::RESTORE_PENDING_OPTION ) );
	}

	public function test_the_next_load_retries_and_gives_roles_back_once_the_reset_works(): void {
		$uid = (int) $this->row( $this->approve() )['user_id'];
		Agents::strip_all();
		$grant = $this->grant_for( $uid );
		update_option( Agents::RESTORE_PENDING_OPTION, '1', false );
		\AIWithMeAgentLogin\Plugin::start( true );
		$this->assertTrue( $this->grant_revoked( $grant ) );
		$this->assertSame( array( 'author' ), get_userdata( $uid )->roles );
		$this->assertFalse( get_option( Agents::RESTORE_PENDING_OPTION ) );
		$this->assertSame( 0, $this->events( 'reset_failed' ) );
	}

	public function test_a_core_that_stores_no_outside_mark_approves_and_reapproves_nobody(): void {
		list( $id, $uid ) = $this->revoked( 'gone@example.com' );
		$users_before     = count_users()['total_users'];
		// An older core: its grants table has no outside column.
		$old = static fn( $q ) => preg_match( '/^SHOW COLUMNS FROM .*aiwm_grants.* LIKE .outside./', $q ) ? 'SELECT 1 FROM DUAL WHERE 1 = 0' : $q;
		add_filter( 'query', $old );
		$this->assertFalse( Agents::core_marks() );
		foreach ( array( 'a new agent' => 'muse@example.com', 'a revoked agent' => 'gone@example.com' ) as $label => $email ) {
			$result = Agents::approve( $email, 'author', $this->admin );
			$this->assertWPError( $result, $label );
			$this->assertSame( 'aiwm_agent_core_too_old', $result->get_error_code(), $label );
			$this->assertSame( "Update AI With Me to 0.4.17 or later before approving an agent. Older versions can't keep an agent's AI apps away from your settings.", $result->get_error_message(), $label );
		}
		remove_filter( 'query', $old );
		$this->assertFalse( email_exists( 'muse@example.com' ), 'no user was made' );
		$this->assertSame( $users_before, count_users()['total_users'] );
		$this->assertSame( 1, $this->count_rows() );
		$this->assertNotNull( $this->row( $id )['revoked_at'], 'the revoked row stays revoked' );
		$this->assertSame( array(), get_userdata( $uid )->roles );
		$this->assertSame( 0, $this->events( 'reapproved' ) );

		// Control: once core stores the mark, both go through.
		$this->assertSame( $id, Agents::approve( 'gone@example.com', 'author', $this->admin ) );
		$this->approve();
	}
}
