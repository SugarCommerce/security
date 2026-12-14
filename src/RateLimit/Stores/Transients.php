<?php
/**
 * Counters in transients.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\RateLimit\Stores;

use SugarCommerce\Security\RateLimit\Store;

/**
 * Counts in transients: for a plugin with no table of its own.
 *
 * **Not atomic under a burst, without a persistent object cache.** There
 * a transient is two rows in `wp_options`, and adding one is a read and a
 * write: two requests arriving together both read four and both write
 * five. A script that sends twenty at once can be counted as far fewer.
 * That is fine for a contact form, a "send me the link again" button and
 * the like -- limits that slow a person or a casual script down -- and
 * not for anything that must hold under a burst (sign-in, codes, coupon
 * guessing): use {@see Table} for those.
 *
 * **With a persistent object cache** -- Redis, Memcached -- transients
 * are the object cache, so this counts with the cache's own increment
 * through {@see ObjectCache}, in the `transient` group under the same
 * name a transient would have: atomic, and no query at all (with the same
 * caveat about drop-ins that implement `wp_cache_incr()` as a read and a
 * write).
 *
 * A counter expires with its window: the limiter asks for it to be kept
 * until the end of the window after the current one, and that is the
 * transient's expiry -- the same moment on every write, as the limiter
 * works it out from the clock.
 *
 *     new Limiter( new Transients( 'myplugin_rl_' ) )
 *
 * @since 1.0.0
 */
final readonly class Transients implements Store {

	/**
	 * Transient names this long and longer are refused by core (the
	 * option name is `_transient_timeout_` plus this, in 191 characters).
	 */
	private const int MAX_NAME = 172;

	/**
	 * The object-cache group core keeps transients in.
	 */
	private const string GROUP = 'transient';

	/**
	 * A store.
	 *
	 * @param string $prefix Put before every counter's key: `myplugin_rl_`.
	 *                       Keep it the plugin's own, so two plugins
	 *                       limiting the same action count separately.
	 *
	 * @since 1.0.0
	 *
	 * @throws \InvalidArgumentException When the prefix is empty.
	 */
	public function __construct( private string $prefix ) {
		if ( '' === $prefix ) {
			throw new \InvalidArgumentException( 'Rate-limit transients need a prefix of the plugin\'s own, or two plugins limiting the same action share one counter.' );
		}
	}

	/**
	 * {@inheritDoc}
	 *
	 * Without a persistent object cache: a read and a write, so not
	 * atomic. 0 when the write fails.
	 */
	#[\Override]
	public function increment( string $key, int $ttl ): int {
		$name = $this->name( $key );

		if ( wp_using_ext_object_cache() ) {
			return self::cache()->increment( $name, $ttl );
		}

		$count = self::read( get_transient( $name ) ) + 1;

		return set_transient( $name, $count, max( 1, $ttl ) ) ? $count : 0;
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function get( string $key ): int {
		$name = $this->name( $key );

		if ( wp_using_ext_object_cache() ) {
			return self::cache()->get( $name );
		}

		return self::read( get_transient( $name ) );
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function forget( string $key ): void {
		$name = $this->name( $key );

		if ( wp_using_ext_object_cache() ) {
			self::cache()->forget( $name );

			return;
		}

		delete_transient( $name );
	}

	/**
	 * The transient's name for a counter.
	 *
	 * The key as it is when it fits -- the limiter's keys always do -- and
	 * hashed when it would not.
	 *
	 * @param string $key Which counter.
	 *
	 * @return string
	 * @since 1.0.0
	 */
	public function name( string $key ): string {
		$name = $this->prefix . $key;

		return strlen( $name ) < self::MAX_NAME ? $name : $this->prefix . hash( 'sha256', $key );
	}

	/**
	 * The object-cache store, in the group transients live in.
	 *
	 * @return ObjectCache
	 * @since 1.0.0
	 */
	private static function cache(): ObjectCache {
		return new ObjectCache( self::GROUP );
	}

	/**
	 * A stored count, as a number.
	 *
	 * @param mixed $stored What get_transient() answered: false when there
	 *                      is none, a string when it came from the options
	 *                      table.
	 *
	 * @return int
	 * @since 1.0.0
	 */
	private static function read( mixed $stored ): int {
		return is_numeric( $stored ) ? max( 0, (int) $stored ) : 0;
	}
}
