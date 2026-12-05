<?php
/**
 * The three tables.
 *
 * @package AIWithMeAgentLogin
 */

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
}
