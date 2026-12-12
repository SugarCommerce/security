<?php
/**
 * URL-safe base64.
 *
 * @package SugarCommerce\Security
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests;

use PHPUnit\Framework\TestCase;
use SugarCommerce\Security\Base64Url;

/**
 * Round trips, and every way an encoding is refused.
 */
final class Base64UrlTest extends TestCase {

	public function test_every_length_round_trips(): void {
		for ( $length = 0; $length < 70; $length++ ) {
			$bytes   = $length > 0 ? random_bytes( $length ) : '';
			$encoded = Base64Url::encode( $bytes );

			$this->assertMatchesRegularExpression( '/^[A-Za-z0-9_-]*$/', $encoded );
			$this->assertSame( 0 === $length ? false : $bytes, Base64Url::decode( $encoded ) );
		}
	}

	public function test_it_matches_rfc_4648(): void {
		$this->assertSame( 'Zm9vYmFy', Base64Url::encode( 'foobar' ) );
		$this->assertSame( 'Zm9vYg', Base64Url::encode( 'foob' ) );
		$this->assertSame( '-_8', Base64Url::encode( "\xfb\xff" ) );
	}

	public function test_anything_else_is_refused(): void {
		foreach ( [ '', 'Zm9vYg==', '+/8', 'Zm9v Yg', "Zm9vYg\n", 'Z', 'Zm9vYh' ] as $input ) {
			$this->assertFalse( Base64Url::decode( $input ), var_export( $input, true ) );
		}
	}
}
