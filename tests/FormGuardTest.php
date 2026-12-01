<?php
/**
 * FormGuard test suite.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.3.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests;

use PHPUnit\Framework\TestCase;
use SugarCommerce\Security\Tokens\Signer;
use SugarCommerce\Security\FormGuard;

/**
 * Class FormGuardTest
 *
 * Too fast is a script, too late is a replay, and a stamp is only good for
 * the form it was drawn for.
 */
final class FormGuardTest extends TestCase {

	private const string SECRET = 'a-secret-that-is-at-least-thirty-two-bytes';

	private const int NOW = 1_800_000_000;

	private static function guard( int $now = self::NOW, string $form = 'report', string $secret = self::SECRET ): FormGuard {
		return new FormGuard( new Signer( $secret, timestamp: self::NOW ), $form, now: $now );
	}

	public function test_a_form_sent_after_a_person_could_type_passes(): void {
		$stamp = self::guard()->stamp();

		$this->assertTrue( self::guard( self::NOW + 30 )->human( $stamp ) );
		$this->assertTrue( self::guard( self::NOW + FormGuard::MIN )->human( $stamp ) );
	}

	public function test_a_form_sent_too_quickly_fails(): void {
		$stamp = self::guard()->stamp();

		$this->assertFalse( self::guard()->human( $stamp ) );
		$this->assertFalse( self::guard( self::NOW + FormGuard::MIN - 1 )->human( $stamp ) );
	}

	public function test_a_stale_form_fails(): void {
		$this->assertFalse( self::guard( self::NOW + FormGuard::MAX )->human( self::guard()->stamp() ) );
	}

	public function test_a_stamp_from_another_form_or_key_fails(): void {
		$this->assertFalse( self::guard( self::NOW + 30, 'contact' )->human( self::guard()->stamp() ) );
		$this->assertFalse( self::guard( self::NOW + 30 )->human( self::guard( secret: str_repeat( 'x', 40 ) )->stamp() ) );
	}

	/**
	 * A backdated stamp is the obvious forgery: it is not signed.
	 */
	public function test_a_forged_or_missing_stamp_fails(): void {
		$this->assertFalse( self::guard()->human( ( self::NOW - 60 ) . '.deadbeef' ) );
		$this->assertFalse( self::guard()->human( '' ) );
	}

	public function test_the_trap_is_anything_but_blank(): void {
		$this->assertTrue( FormGuard::trapped( 'http://spam.example' ) );
		$this->assertFalse( FormGuard::trapped( '' ) );
		$this->assertFalse( FormGuard::trapped( "  \n" ) );
	}

	public function test_the_limits_can_be_changed(): void {
		$guard = new FormGuard( new Signer( self::SECRET, timestamp: self::NOW ), 'quick', 0, 10, self::NOW );

		$this->assertTrue( $guard->human( $guard->stamp() ) );
	}

	/**
	 * A bound stamp is good only for what it was drawn for, and an unbound
	 * one for nothing bound.
	 */
	public function test_a_bound_stamp_is_good_only_for_its_binding(): void {
		$later = self::guard( self::NOW + 30 );
		$stamp = self::guard()->stamp( 'basket-one' );

		$this->assertTrue( $later->human( $stamp, 'basket-one' ) );
		$this->assertFalse( $later->human( $stamp, 'basket-two' ) );
		$this->assertFalse( $later->human( $stamp ) );
		$this->assertFalse( $later->human( self::guard()->stamp(), 'basket-one' ) );
		$this->assertTrue( $later->human( self::guard()->stamp() ) );
	}

	/**
	 * What a stamp is bound to may be a credential: it is signed as a
	 * digest, and the value itself never travels in the stamp.
	 */
	public function test_a_binding_is_not_carried_in_the_stamp(): void {
		$stamp  = self::guard()->stamp( 'secret-basket-token' );
		$claims = (string) base64_decode( strtr( explode( '.', $stamp )[0], '-_', '+/' ) );

		$this->assertStringNotContainsString( 'secret-basket-token', $claims );
		$this->assertStringContainsString( '"b":"', $claims );
	}

	/**
	 * A minimum of a second means a second, not "into the next second":
	 * drawn just before a second turns and sent just after, a tenth of a
	 * second later, is too fast.
	 */
	public function test_the_minimum_is_kept_to_the_millisecond(): void {
		$guard = new FormGuard( new Signer( self::SECRET ), 'quick', 1.0, 60 );

		while ( fmod( microtime( true ), 1.0 ) < 0.9 ) {
			usleep( 10_000 );
		}

		$stamp = $guard->stamp();

		usleep( (int) ( ( 1.05 - fmod( microtime( true ), 1.0 ) ) * 1_000_000 ) );

		$this->assertFalse( $guard->human( $stamp ), 'Sent a fraction of a second after it was drawn.' );

		$half = new FormGuard( new Signer( self::SECRET ), 'quick', 0.04, 60 );
		$this->assertTrue( $half->human( $stamp ), 'A fraction of a second is a minimum too.' );
	}

	/**
	 * How long a stamp lasts is the guard's to say.
	 */
	public function test_the_lifetime_can_be_changed(): void {
		$short = static fn ( int $now ): FormGuard => new FormGuard( new Signer( self::SECRET, timestamp: self::NOW ), 'quick', 1, 100, $now );
		$stamp = $short( self::NOW )->stamp();

		$this->assertTrue( $short( self::NOW + 99 )->human( $stamp ) );
		$this->assertFalse( $short( self::NOW + 100 )->human( $stamp ) );
	}

	/**
	 * A page drawn before stamps were kept to the millisecond is still
	 * read: its moment is in seconds.
	 */
	public function test_a_stamp_in_seconds_is_still_read(): void {
		$stamp = ( new Signer( self::SECRET, timestamp: self::NOW ) )->sign( 'form-guard.report', array( 't' => self::NOW ), FormGuard::MAX );

		$this->assertTrue( self::guard( self::NOW + 30 )->human( $stamp ) );
		$this->assertFalse( self::guard( self::NOW + 1 )->human( $stamp ) );
	}
}
