<?php
/**
 * The three tables.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Plugin;
use AIWithMeAgentLogin\Schema;

class SchemaTest extends WP_UnitTestCase {

	public function test_tables_exist_after_install_and_are_gone_after_drop(): void {
		Schema::drop();
		$this->assertFalse( Schema::exists(), 'control: dropped' );
		Schema::install();
		$this->assertTrue( Schema::exists() );
		$this->assertSame( Schema::VERSION, get_option( Schema::VERSION_OPTION ) );
		Schema::drop();
		$this->assertFalse( Schema::exists() );
		$this->assertFalse( get_option( Schema::VERSION_OPTION ) );
	}

	public function test_user_id_and_token_hash_are_unique(): void {
		global $wpdb;
		Schema::install();
		$now = gmdate( 'Y-m-d H:i:s' );
		$agent = array(
			'user_id'     => 7,
			'email_hash'  => str_repeat( 'a', 64 ),
			'role'        => 'author',
			'approved_by' => 1,
			'approved_at' => $now,
		);
		$this->assertSame( 1, $wpdb->insert( Schema::agents(), $agent ) );
		$wpdb->suppress_errors( true );
		$this->assertFalse( $wpdb->insert( Schema::agents(), $agent ), 'a second row for one user is refused' );
		$wpdb->suppress_errors( false );
		$this->assertSame( 1, $wpdb->insert( Schema::agents(), array_merge( $agent, array( 'user_id' => 8 ) ) ), 'control: another user is fine' );

		$link = array(
			'agent_id'   => 1,
			'token_hash' => str_repeat( 'b', 64 ),
			'created_at' => $now,
			'expires_at' => $now,
		);
		$this->assertSame( 1, $wpdb->insert( Schema::links(), $link ) );
		$wpdb->suppress_errors( true );
		$this->assertFalse( $wpdb->insert( Schema::links(), $link ), 'a repeated token hash is refused' );
		$wpdb->suppress_errors( false );
		$this->assertSame( 1, $wpdb->insert( Schema::links(), array_merge( $link, array( 'token_hash' => str_repeat( 'c', 64 ) ) ) ), 'control: another hash is fine' );
	}

	public function test_an_existing_site_gets_the_code_column_when_the_version_changes(): void {
		global $wpdb;
		Schema::drop();
		$links = Schema::links();
		// The links table as version 1 made it.
		$wpdb->query( "CREATE TABLE {$links} ( id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, agent_id BIGINT UNSIGNED NOT NULL, token_hash CHAR(64) NOT NULL, created_at DATETIME NOT NULL, expires_at DATETIME NOT NULL, used_at DATETIME NULL, PRIMARY KEY (id), UNIQUE KEY token_hash (token_hash), KEY agent_id (agent_id) )" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		update_option( Schema::VERSION_OPTION, '1' );
		$this->assertNotContains( 'code_hash', $wpdb->get_col( "SHOW COLUMNS FROM {$links}" ), 'control: the old table has no code_hash' ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		Plugin::boot( false );
		$this->assertSame( Schema::VERSION, get_option( Schema::VERSION_OPTION ) );
		$column = $wpdb->get_row( "SHOW COLUMNS FROM {$links} WHERE Field = 'code_hash'", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$this->assertSame( 'char(64)', strtolower( $column['Type'] ) );
		$this->assertSame( 'YES', $column['Null'] );
		$index = $wpdb->get_col( "SHOW INDEX FROM {$links} WHERE Key_name = 'agent_code'", 4 ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$this->assertSame( array( 'agent_id', 'code_hash' ), $index, 'KEY agent_code (agent_id, code_hash)' );
	}
}
