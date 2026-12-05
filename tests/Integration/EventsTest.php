<?php
/**
 * The event record.
 *
 * @package AIWithMeAgentLogin
 */

use AIWithMeAgentLogin\Events;
use AIWithMeAgentLogin\Schema;

class EventsTest extends WP_UnitTestCase {

	public function set_up(): void {
		parent::set_up();
		Schema::install();
	}

	/** Moves every row to this many days ago. */
	private function age_rows( int $days ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'UPDATE ' . Schema::events() . ' SET created_at = %s', gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
	}

	public function test_log_stores_the_allowed_fields(): void {
		Events::log(
			'approved',
			5,
			array(
				'actor_id'  => 1,
				'roles'     => 'author',
				'ip_bucket' => '203.0.113.0',
			)
		);
		$rows = Events::recent();
		$this->assertCount( 1, $rows );
		$this->assertSame( 'approved', $rows[0]['event'] );
		$this->assertSame( '5', (string) $rows[0]['agent_id'] );
		$this->assertSame( '1', (string) $rows[0]['actor_id'] );
		$this->assertSame( 'author', $rows[0]['roles'] );
		$this->assertSame( '203.0.113.0', $rows[0]['ip_bucket'] );
	}

	public function test_events_never_store_a_token_or_address(): void {
		global $wpdb;
		Events::log(
			'refused_invalid',
			null,
			array(
				'token'      => 'SECRET-TOKEN-VALUE',
				'token_hash' => 'HASHED-TOKEN-VALUE',
				'email'      => 'stranger@example.com',
				'email_hash' => 'HASHED-EMAIL-VALUE',
				'ip_bucket'  => '203.0.113.0',
			)
		);
		$row  = $wpdb->get_row( 'SELECT * FROM ' . Schema::events(), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
		$dump = wp_json_encode( $row );
		foreach ( array( 'SECRET-TOKEN-VALUE', 'HASHED-TOKEN-VALUE', 'stranger@example.com', 'HASHED-EMAIL-VALUE' ) as $needle ) {
			$this->assertStringNotContainsString( $needle, $dump );
		}
		$this->assertSame( array( 'id', 'agent_id', 'event', 'actor_id', 'roles', 'ip_bucket', 'created_at' ), array_keys( $row ), 'control: the row holds only the known columns' );
		$this->assertSame( $wpdb->get_col( 'DESCRIBE ' . Schema::events() ), array_keys( $row ), "a stored row's columns are exactly the table's own" ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery -- table name from Schema.
		$this->assertSame( '203.0.113.0', $row['ip_bucket'], 'control: the allowed key beside the stray ones is kept' );
	}

	public function test_count_unapproved_counts_and_stores_no_address(): void {
		global $wpdb;
		$this->assertSame( 0, Events::unapproved_total() );
		Events::count_unapproved();
		Events::count_unapproved();
		$this->assertSame( 2, Events::unapproved_total() );
		$this->assertSame( 0, (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Schema::events() ), 'counting writes no event row' ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
	}

	public function test_purge_keeps_89_days_and_drops_91(): void {
		global $wpdb;
		Events::log( 'signed_in', 1 );
		$this->age_rows( 89 );
		Events::purge();
		$this->assertSame( 1, (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Schema::events() ), '89 days old stays' ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
		$this->age_rows( 91 );
		Events::purge();
		$this->assertSame( 0, (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . Schema::events() ), '91 days old goes' ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- table name from Schema.
	}

	public function test_recent_lists_30_days_newest_first(): void {
		Events::log( 'link_sent', 1 );
		$this->age_rows( 31 );
		Events::log( 'signed_in', 1 );
		$rows = Events::recent();
		$this->assertCount( 1, $rows, 'a 31 day old row is not listed' );
		$this->assertSame( 'signed_in', $rows[0]['event'] );
		$this->assertCount( 2, Events::recent( 60 ), 'control: a wider window lists both' );
	}
}
