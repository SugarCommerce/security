<?php
/**
 * URL-safe base64 (RFC 4648 section 5).
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security;

/**
 * Class Base64Url
 *
 * Standard base64 uses `+`, `/` and `=`, all of which need escaping in a
 * URL and none of which survive being pasted out of an email client
 * intact. This is the URL-safe alphabet, unpadded.
 *
 * Through sodium (in PHP, or WordPress's sodium_compat), not base64_*():
 * its codec takes the same time whatever the bytes, so encoding a secret
 * says nothing about it, and it refuses an encoding with stray bits a
 * forger could vary. Malware scanners also look for base64_decode().
 *
 * @since 1.0.0
 */
final readonly class Base64Url {

	/**
	 * Encode raw bytes, unpadded.
	 *
	 * @since 1.0.0
	 *
	 * @param string $bytes Raw binary.
	 *
	 * @return string
	 */
	public static function encode( string $bytes ): string {
		return '' === $bytes ? '' : sodium_bin2base64( $bytes, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
	}

	/**
	 * Decode.
	 *
	 * Strict: anything outside the URL-safe alphabet, padding, or a last
	 * character with bits no encoder would set, is refused rather than
	 * read as something near it, so a tampered token never decodes to
	 * something plausible.
	 *
	 * @since 1.0.0
	 *
	 * @param string $input Encoded text.
	 *
	 * @return string|false Raw bytes, or false when the input is not
	 *                      valid URL-safe base64.
	 */
	public static function decode( string $input ): string|false {
		if ( '' === $input ) {
			return false;
		}

		try {
			$bytes = sodium_base642bin( $input, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING );
		} catch ( \SodiumException ) {
			return false;
		}

		// Only what encode() writes for those bytes. PHP's sodium refuses
		// anything else itself; WordPress's stand-in for it lets a last
		// character's stray bits through.
		return hash_equals( self::encode( $bytes ), $input ) ? $bytes : false;
	}
}
