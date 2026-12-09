<?php
/**
 * Keys a WordPress site already has.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security;

/**
 * A signer and a keyed hash each need a secret, and neither cares where it
 * comes from. On a WordPress site there is already somewhere sensible: the
 * keys and salts in wp-config.php, which every install has and which are
 * not in the database. This is the one place they are turned into keys.
 *
 * Each key is derived for its job rather than being a salt used directly.
 * `wp_salt()` returns the same value to every caller, so handing it straight
 * to a signer would mean this library, a session token and anything else
 * reaching for the same salt were all keyed identically -- and a weakness in
 * one becomes a weakness in all of them.
 *
 * The derivations are fixed: changing one would stop every token already
 * emailed from verifying. (The encryption key is sugarcommerce/encryption's
 * `Key`.)
 *
 * @since 1.0.0
 */
final readonly class Keys {

	/**
	 * Domain separation for a signing key.
	 *
	 * Versioned, and still named for the library that first signed with
	 * it, so links signed before the move keep verifying after it.
	 *
	 * @since 1.0.0
	 */
	private const string SIGNING_CONTEXT = 'arraypress/wp-signed-tokens/secret/v1/';

	/**
	 * A signing secret derived from this site's salts.
	 *
	 * @since 1.0.0
	 *
	 * @param string $purpose What the key is for. Two callers passing
	 *                        different purposes get unrelated keys, so a
	 *                        plugin does not have to share one with the site.
	 *
	 * @return string 64 hex characters.
	 *
	 * @throws \RuntimeException When the site has no usable salt.
	 */
	public static function signing( string $purpose = 'default' ): string {
		return self::hash( self::SIGNING_CONTEXT . $purpose );
	}

	/**
	 * HMAC-SHA256 of a value under the site's auth salt.
	 *
	 * Core's `wp_hash( $data, 'auth', 'sha256' )` is exactly
	 * `hash_hmac( 'sha256', $data, wp_salt( 'auth' ) )`, so every key this
	 * class has handed out is the same bytes through it (as long as nothing
	 * replaces the pluggable wp_hash(), which would change core's own
	 * cookies too). The guard stays in
	 * front: core never returns its placeholder from wp_salt() (it swaps one
	 * for a generated, stored secret), but the `salt` filter and a plugin
	 * replacing the pluggable wp_salt() can return anything, and a key
	 * derived from a short or public salt is no key.
	 *
	 * @since 1.0.0
	 *
	 * @param string $data What to hash.
	 *
	 * @return string 64 hex characters.
	 *
	 * @throws \RuntimeException When the site has no usable salt.
	 */
	private static function hash( string $data ): string {
		$salt = wp_salt( 'auth' );

		// A site left on the placeholder salts, or one where wp-config was
		// generated without them, has nothing secret to derive from. Failing
		// loudly beats signing every token in the installation with the
		// string "put your unique phrase here".
		if ( strlen( $salt ) < 32 || str_contains( $salt, 'put your unique phrase here' ) ) {
			throw new \RuntimeException(
				'This site has no usable AUTH_SALT. Define the salts in wp-config.php '
				. '-- https://api.wordpress.org/secret-key/1.1/salt/ -- or pass a secret '
				. 'of your own.'
			);
		}

		return wp_hash( $data, 'auth', 'sha256' );
	}

	/**
	 * A key for anything else, derived from this site's salts.
	 *
	 * For a keyed hash, say ({@see Hash::site()}). Separate from the
	 * signing keys: no context given here produces a key a signer uses.
	 *
	 * @since 1.0.0
	 *
	 * @param string $context What the key is for, such as `hash/visitors`.
	 *
	 * @return string 64 hex characters.
	 *
	 * @throws \RuntimeException When the site has no usable salt.
	 */
	public static function derive( string $context ): string {
		return self::hash( 'sugarcommerce/security/' . $context );
	}
}
