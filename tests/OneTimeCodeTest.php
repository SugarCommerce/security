<?php
/**
 * One-time codes: issued, kept as a hash, checked, limited.
 *
 * @package SugarCommerce\Security
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests;

use PHPUnit\Framework\TestCase;
use SugarCommerce\Dates\Clock;
use SugarCommerce\Security\Models\OneTimeCode\Outcome;
use SugarCommerce\Security\OneTimeCode;
use SugarCommerce\Security\OneTimeCode\Store;
use SugarCommerce\Security\OneTimeCode\Transients;
use SugarCommerce\Security\RateLimit\Limiter;
use SugarCommerce\Security\RateLimit\Stores\Memory;

final class OneTimeCodeTest extends TestCase {

	private const NOW = 1800000123;

	private Memory $counters;

	protected function setUp(): void {
		ts_reset();
		Clock::freeze( self::NOW );

		$this->counters = new Memory();
	}

	protected function tearDown(): void {
		Clock::reset();
	}

	private function codes( ?Store $store = null, string $name = 'code' ): OneTimeCode {
		return new OneTimeCode(
			new Limiter( $this->counters, 'limiter-secret' ),
			$store ?? new Transients( 'test_code_' ),
			name: $name
		);
	}

	/**
	 * A six-digit code that is not this one.
	 */
	private static function other( string $code ): string {
		return '000000' === $code ? '111111' : '000000';
	}

	public function test_an_issued_code_is_accepted_once_with_its_data(): void {
		$codes  = $this->codes();
		$issued = $codes->issue( '42', 'dave@example.com', array( 'customer' => 7 ) );

		$this->assertTrue( $issued->ok() );
		$this->assertMatchesRegularExpression( '/^\d{6}$/', $issued->code );
		$this->assertSame( self::NOW + 600, $issued->expires_at );
		$this->assertSame( 600, $issued->lifetime );

		$result = $codes->verify( '42', 'dave@example.com', $issued->code );

		$this->assertTrue( $result->accepted() );
		$this->assertSame( array( 'customer' => 7 ), $result->data );
		$this->assertSame( self::NOW, $result->issued_at );

		// Used up: the same code again finds nothing waiting.
		$this->assertSame( Outcome::Expired, $codes->verify( '42', 'dave@example.com', $issued->code )->outcome );
	}

	public function test_spaces_and_dashes_in_what_was_typed_are_ignored(): void {
		$codes = $this->codes();
		$code  = $codes->issue( '42', 'dave@example.com' )->code;
		$typed = substr( $code, 0, 3 ) . ' - ' . substr( $code, 3 );

		$this->assertTrue( $codes->verify( '42', 'dave@example.com', $typed )->accepted() );
	}

	public function test_a_wrong_code_is_wrong_and_the_right_one_still_works(): void {
		$codes = $this->codes();
		$code  = $codes->issue( '42', 'dave@example.com' )->code;

		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', self::other( $code ) )->outcome );
		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', $code . '0' )->outcome );
		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', '' )->outcome );
		$this->assertTrue( $codes->verify( '42', 'dave@example.com', $code )->accepted() );
	}

	public function test_a_code_runs_out_after_its_lifetime(): void {
		$codes = $this->codes();
		$code  = $codes->issue( '42', 'dave@example.com' )->code;

		Clock::advance( 600 );
		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', self::other( $code ) )->outcome, 'The last second is still in.' );

		Clock::advance( 1 );
		$this->assertSame( Outcome::Expired, $codes->verify( '42', 'dave@example.com', $code )->outcome );
	}

	public function test_nothing_issued_is_expired(): void {
		$this->assertSame( Outcome::Expired, $this->codes()->verify( '42', 'dave@example.com', '123456' )->outcome );
	}

	public function test_the_guess_after_the_last_is_refused_even_when_right(): void {
		$codes = $this->codes();
		$code  = $codes->issue( '42', 'dave@example.com' )->code;

		for ( $i = 0; $i < 5; $i++ ) {
			$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', self::other( $code ) )->outcome, "guess $i" );
		}

		$this->assertSame( Outcome::Spent, $codes->verify( '42', 'dave@example.com', $code )->outcome );
	}

	public function test_a_new_code_starts_its_guesses_again(): void {
		$codes = $this->codes();
		$first = $codes->issue( '42', 'dave@example.com' )->code;

		for ( $i = 0; $i < 6; $i++ ) {
			$ignored = $codes->verify( '42', 'dave@example.com', self::other( $first ) );
		}

		Clock::advance( 1 );
		$second = $codes->issue( '42', 'dave@example.com' )->code;

		$this->assertTrue( $codes->verify( '42', 'dave@example.com', $second )->accepted() );
	}

	public function test_a_new_code_replaces_the_last(): void {
		$codes  = $this->codes();
		$first  = $codes->issue( '42', 'dave@example.com' )->code;
		$second = $codes->issue( '42', 'dave@example.com' )->code;

		if ( $first !== $second ) {
			$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', $first )->outcome );
		}

		$this->assertTrue( $codes->verify( '42', 'dave@example.com', $second )->accepted() );
	}

	public function test_a_subject_is_sent_only_so_many_codes(): void {
		$codes = $this->codes();

		for ( $i = 0; $i < 3; $i++ ) {
			$this->assertTrue( $codes->issue( 'cart-' . $i, 'dave@example.com' )->ok(), "send $i" );
		}

		$refused = $codes->issue( 'cart-9', 'dave@example.com' );

		$this->assertFalse( $refused->ok() );
		$this->assertTrue( $refused->limited() );
		$this->assertSame( '', $refused->code );
		$this->assertFalse( get_transient( 'test_code_cart-9' ), 'Nothing is kept for a refused send.' );

		// Somebody else is not held up by it.
		$this->assertTrue( $codes->issue( 'cart-9', 'eve@example.com' )->ok() );
	}

	public function test_the_send_limit_lifts_with_the_window(): void {
		$codes = $this->codes();

		for ( $i = 0; $i < 4; $i++ ) {
			$last = $codes->issue( '42', 'dave@example.com' );
		}

		$this->assertTrue( $last->limited() );

		Clock::advance( 600 );
		$this->assertTrue( $codes->issue( '42', 'dave@example.com' )->ok() );
	}

	public function test_a_subject_is_sent_only_so_many_codes_in_a_day(): void {
		$codes = $this->codes();

		// Three every ten minutes, waited out, until the day's ten are gone.
		for ( $i = 0; $i < 10; $i++ ) {
			if ( $i > 0 && 0 === $i % 3 ) {
				Clock::advance( 600 );
			}

			$this->assertTrue( $codes->issue( 'cart-' . $i, 'dave@example.com' )->ok(), "send $i" );
		}

		Clock::advance( 600 );

		$this->assertTrue( $codes->issue( 'cart-10', 'dave@example.com' )->limited(), 'The eleventh in a day is refused, whatever the ten-minute window says.' );
		$this->assertTrue( $codes->issue( 'cart-10', 'eve@example.com' )->ok(), 'Somebody else is not held up by it.' );

		Clock::advance( 86400 );

		$this->assertTrue( $codes->issue( 'cart-10', 'dave@example.com' )->ok(), 'And it lifts the next day.' );
	}

	public function test_a_subject_gets_only_so_many_wrong_guesses_in_a_day_whatever_the_code(): void {
		$codes = $this->codes();

		// Twenty wrong guesses, five at each of four codes: new codes do not
		// start the day's count again.
		for ( $round = 0; $round < 4; $round++ ) {
			Clock::advance( 600 );
			$code = $codes->issue( '42', 'dave@example.com' )->code;

			for ( $i = 0; $i < 5; $i++ ) {
				$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', self::other( $code ) )->outcome, "round $round guess $i" );
			}
		}

		Clock::advance( 600 );
		$code = $codes->issue( '42', 'dave@example.com' )->code;

		$this->assertSame( Outcome::Spent, $codes->verify( '42', 'dave@example.com', $code )->outcome, 'Even the right code, once the day\'s guesses are gone.' );

		$eve = $codes->issue( '43', 'eve@example.com' )->code;
		$this->assertTrue( $codes->verify( '43', 'eve@example.com', $eve )->accepted(), 'Somebody else is not held up by it.' );

		Clock::advance( 86400 );
		$code = $codes->issue( '42', 'dave@example.com' )->code;

		$this->assertTrue( $codes->verify( '42', 'dave@example.com', $code )->accepted(), 'And it lifts the next day.' );
	}

	public function test_no_daily_limit_is_refused(): void {
		$this->expectException( \InvalidArgumentException::class );

		new OneTimeCode( new Limiter( $this->counters, 'limiter-secret' ), new Transients( 'test_code_' ), daily: 0 );
	}

	public function test_a_code_for_one_subject_does_not_check_out_for_another(): void {
		$codes = $this->codes();
		$code  = $codes->issue( '42', 'dave@example.com' )->code;

		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'eve@example.com', $code )->outcome );
		$this->assertTrue( $codes->verify( '42', 'dave@example.com', $code )->accepted() );
	}

	public function test_a_record_moved_to_another_slot_does_not_check_out_there(): void {
		$codes = $this->codes();
		$code  = $codes->issue( '42', 'dave@example.com' )->code;

		$GLOBALS['ts_transients']['test_code_43'] = $GLOBALS['ts_transients']['test_code_42'];

		$this->assertSame( Outcome::Wrong, $codes->verify( '43', 'dave@example.com', $code )->outcome );
	}

	public function test_two_kinds_of_code_are_kept_apart(): void {
		$store  = new Transients( 'test_code_' );
		$code   = $this->codes( $store, 'checkout' )->issue( '42', 'dave@example.com' )->code;

		$this->assertSame( Outcome::Wrong, $this->codes( $store, 'login' )->verify( '42', 'dave@example.com', $code )->outcome );
	}

	public function test_the_code_is_not_kept_in_the_clear(): void {
		$issued = $this->codes()->issue( '42', 'dave@example.com', array( 'customer' => 7 ) );
		$stored = get_transient( 'test_code_42' );

		$this->assertIsArray( $stored );
		$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $stored['hash'] );
		$this->assertStringNotContainsString( $issued->code, serialize( $stored ) );
		$this->assertStringNotContainsString( $issued->code, print_r( $issued, true ) );
		$this->assertSame( self::NOW + 600, $stored['expires'] );
	}

	public function test_a_decoy_is_never_accepted_and_looks_like_any_other(): void {
		$codes  = $this->codes();
		$issued = $codes->issue( '42', 'nobody@example.com', array(), decoy: true );

		$this->assertTrue( $issued->ok() );
		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'nobody@example.com', $issued->code )->outcome );
		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'nobody@example.com', $issued->code )->outcome, 'Still waiting, still wrong.' );
	}

	public function test_a_counter_that_cannot_count_refuses(): void {
		$broken = new class() implements \SugarCommerce\Security\RateLimit\Store {
			public function increment( string $key, int $ttl ): int {
				return 0;
			}

			public function get( string $key ): int {
				return 0;
			}

			public function forget( string $key ): void {
			}
		};

		$codes = new OneTimeCode( ( new Limiter( $broken, 'limiter-secret' ) )->on_failure( static fn() => null ), new Transients( 'test_code_' ) );

		$this->assertTrue( $codes->issue( '42', 'dave@example.com' )->limited() );
	}

	public function test_forget_drops_a_waiting_code(): void {
		$codes = $this->codes();
		$code  = $codes->issue( '42', 'dave@example.com' )->code;

		$codes->forget( '42' );

		$this->assertSame( Outcome::Expired, $codes->verify( '42', 'dave@example.com', $code )->outcome );
	}

	public function test_any_store_will_do(): void {
		$store = new class() implements Store {
			/** @var array<string, array<string, mixed>> */
			public array $records = array();

			public function get( string $slot ): ?array {
				return $this->records[ $slot ] ?? null;
			}

			public function put( string $slot, array $record, int $ttl ): bool {
				$this->records[ $slot ] = $record;

				return true;
			}

			public function forget( string $slot ): void {
				unset( $this->records[ $slot ] );
			}
		};

		$codes = $this->codes( $store );
		$code  = $codes->issue( 'user:5', 'dave@example.com' )->code;

		$this->assertArrayHasKey( 'user:5', $store->records );
		$this->assertTrue( $codes->verify( 'user:5', 'dave@example.com', $code )->accepted() );
		$this->assertSame( array(), $store->records );
	}

	public function test_a_store_that_will_not_keep_it_makes_no_code(): void {
		$store = new class() implements Store {
			public function get( string $slot ): ?array {
				return null;
			}

			public function put( string $slot, array $record, int $ttl ): bool {
				return false;
			}

			public function forget( string $slot ): void {
			}
		};

		$issued = $this->codes( $store )->issue( '42', 'dave@example.com' );

		$this->assertFalse( $issued->ok() );
		$this->assertFalse( $issued->limited() );
	}

	public function test_a_long_slot_still_makes_a_transient_core_accepts(): void {
		$name = ( new Transients( 'test_code_' ) )->name( str_repeat( 'x', 300 ) );

		$this->assertLessThan( 172, strlen( $name ) );
	}

	public function test_an_empty_slot_or_subject_is_refused(): void {
		$this->expectException( \InvalidArgumentException::class );

		$this->codes()->issue( '42', ' ' );
	}

	public function test_no_tries_limit_is_refused(): void {
		$this->expectException( \InvalidArgumentException::class );

		new OneTimeCode( new Limiter( $this->counters, 'limiter-secret' ), new Transients( 'test_code_' ), tries: 0 );
	}

	public function test_longer_codes(): void {
		$codes = new OneTimeCode( new Limiter( $this->counters, 'limiter-secret' ), new Transients( 'test_code_' ), digits: 8 );
		$code  = $codes->issue( '42', 'dave@example.com' )->code;

		$this->assertMatchesRegularExpression( '/^\d{8}$/', $code );
		$this->assertSame( Outcome::Wrong, $codes->verify( '42', 'dave@example.com', substr( $code, 0, 6 ) )->outcome );
		$this->assertTrue( $codes->verify( '42', 'dave@example.com', $code )->accepted() );
	}
}
