<?php
/**
 * The transient store.
 *
 * @package SugarCommerce\Security
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests\RateLimit;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use SugarCommerce\Security\RateLimit\Limiter;
use SugarCommerce\Security\RateLimit\Stores\Transients;

final class TransientsTest extends TestCase {

	private const NOW = 1800000123;

	protected function setUp(): void {
		ts_reset();
		unset( $GLOBALS['rl_cache'], $GLOBALS['rl_cache_ttl'], $GLOBALS['rl_ext_cache'], $GLOBALS['rl_cache_broken'] );
	}

	protected function tearDown(): void {
		ts_reset();
		unset( $GLOBALS['rl_cache'], $GLOBALS['rl_cache_ttl'], $GLOBALS['rl_ext_cache'], $GLOBALS['rl_cache_broken'] );
	}

	public function test_counts_in_one_transient_per_counter(): void {
		$store = new Transients( 'myplugin_rl_' );

		$this->assertSame( 1, $store->increment( 'k1', 600 ) );
		$this->assertSame( 2, $store->increment( 'k1', 600 ) );
		$this->assertSame( 1, $store->increment( 'k2', 600 ) );
		$this->assertSame( 2, $store->get( 'k1' ) );
		$this->assertSame( 0, $store->get( 'missing' ) );
		$this->assertSame( array( 'myplugin_rl_k1', 'myplugin_rl_k2' ), array_keys( $GLOBALS['ts_transients'] ) );
	}

	public function test_forget_removes_one_counter(): void {
		$store = new Transients( 'myplugin_rl_' );

		$store->increment( 'k1', 600 );
		$store->increment( 'k2', 600 );
		$store->forget( 'k1' );

		$this->assertSame( 0, $store->get( 'k1' ) );
		$this->assertSame( 1, $store->get( 'k2' ) );
		$this->assertSame( 1, $store->increment( 'k1', 600 ), 'Starts again from one.' );
	}

	public function test_reads_a_count_the_options_table_gave_back_as_a_string(): void {
		$GLOBALS['ts_transients']['myplugin_rl_k1'] = '4';

		$store = new Transients( 'myplugin_rl_' );

		$this->assertSame( 4, $store->get( 'k1' ) );
		$this->assertSame( 5, $store->increment( 'k1', 600 ) );
	}

	public function test_junk_in_the_transient_reads_as_nought(): void {
		$GLOBALS['ts_transients']['myplugin_rl_k1'] = array( 'count' => 9 );
		$GLOBALS['ts_transients']['myplugin_rl_k2'] = '-3';

		$store = new Transients( 'myplugin_rl_' );

		$this->assertSame( 0, $store->get( 'k1' ) );
		$this->assertSame( 0, $store->get( 'k2' ) );
		$this->assertSame( 1, $store->increment( 'k1', 600 ) );
	}

	public function test_a_failed_write_counts_nothing(): void {
		$GLOBALS['ts_transients_broken'] = true;

		$this->assertSame( 0, ( new Transients( 'myplugin_rl_' ) )->increment( 'k1', 600 ) );
	}

	public function test_a_failed_write_is_the_limiters_failure_policy(): void {
		$GLOBALS['ts_transients_broken'] = true;

		$limiter  = ( new Limiter( new Transients( 'myplugin_rl_' ), 's', self::NOW ) )->on_failure( static fn() => null );
		$decision = $limiter->hit( 'contact:203.0.113.9', 5, 3600 );

		$this->assertTrue( $decision->failed );
		$this->assertTrue( $decision->denied() );
	}

	public function test_expiry_is_the_ttl_asked_for_and_at_least_a_second(): void {
		$store = new Transients( 'myplugin_rl_' );

		$store->increment( 'k1', 600 );
		$store->increment( 'k2', 0 );

		$this->assertSame( 600, $GLOBALS['ts_transient_ttl']['myplugin_rl_k1'] );
		$this->assertSame( 1, $GLOBALS['ts_transient_ttl']['myplugin_rl_k2'] );
	}

	public function test_through_the_limiter_expiry_matches_the_window(): void {
		$store   = new Transients( 'myplugin_rl_' );
		$limiter = new Limiter( $store, 's', self::NOW );

		$limiter->hit( 'contact:203.0.113.9', 5, 3600 );

		$name = $store->name( $limiter->key( 'contact:203.0.113.9', 3600, self::NOW ) );

		// Kept until the end of the window after this one, as every store is.
		$this->assertSame( ( intdiv( self::NOW, 3600 ) + 2 ) * 3600 - self::NOW, $GLOBALS['ts_transient_ttl'][ $name ] );

		// A write later in the same window asks for the same moment.
		( new Limiter( $store, 's', self::NOW + 100 ) )->hit( 'contact:203.0.113.9', 5, 3600 );

		$this->assertSame( ( intdiv( self::NOW, 3600 ) + 2 ) * 3600 - self::NOW - 100, $GLOBALS['ts_transient_ttl'][ $name ] );
	}

	public function test_limits_through_the_limiter(): void {
		$limiter = new Limiter( new Transients( 'myplugin_rl_' ), 's', self::NOW );
		$limit   = $limiter->for( 'contact', '203.0.113.9' );

		for ( $i = 1; $i <= 3; $i++ ) {
			$this->assertTrue( $limit->hit( 3, 3600 )->allowed, "Attempt {$i}." );
		}

		$this->assertTrue( $limit->hit( 3, 3600 )->denied() );
		$this->assertSame( 4, $limit->count( 3600 ) );
		$this->assertTrue( $limiter->for( 'contact', '198.51.100.7' )->hit( 3, 3600 )->allowed, 'Another visitor has their own count.' );

		$limit->reset( 3600 );

		$this->assertTrue( $limit->hit( 3, 3600 )->allowed );
	}

	public function test_with_a_persistent_cache_counts_in_the_cache_as_a_transient(): void {
		$GLOBALS['rl_ext_cache'] = true;

		$store = new Transients( 'myplugin_rl_' );

		$this->assertSame( 1, $store->increment( 'k1', 120 ) );
		$this->assertSame( 2, $store->increment( 'k1', 120 ) );
		$this->assertSame( 2, $store->get( 'k1' ) );
		$this->assertSame( 2, $GLOBALS['rl_cache']['transient']['myplugin_rl_k1'], 'Where core keeps the transient of that name.' );
		$this->assertSame( 120, $GLOBALS['rl_cache_ttl']['transient']['myplugin_rl_k1'] );
		$this->assertSame( array(), $GLOBALS['ts_transients'], 'Never the options table.' );

		$store->forget( 'k1' );

		$this->assertSame( 0, $store->get( 'k1' ) );
	}

	public function test_with_a_cache_that_cannot_increment_counts_nothing(): void {
		$GLOBALS['rl_ext_cache']    = true;
		$GLOBALS['rl_cache_broken'] = true;

		$this->assertSame( 0, ( new Transients( 'myplugin_rl_' ) )->increment( 'k1', 60 ) );
	}

	public function test_a_long_key_is_hashed_to_fit(): void {
		$store = new Transients( 'myplugin_rl_' );
		$long  = str_repeat( 'k', 200 );

		$this->assertSame( 'myplugin_rl_' . hash( 'sha256', $long ), $store->name( $long ) );
		$this->assertSame( 'myplugin_rl_' . str_repeat( 'a', 64 ), $store->name( str_repeat( 'a', 64 ) ), 'A limiter key fits as it is.' );
		$this->assertSame( 1, $store->increment( $long, 60 ) );
		$this->assertSame( 1, $store->get( $long ) );
	}

	public function test_an_empty_prefix_is_refused(): void {
		$this->expectException( InvalidArgumentException::class );

		new Transients( '' );
	}
}
