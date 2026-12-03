<?php
/**
 * One-time code records in transients.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\OneTimeCode;

/**
 * Records kept as transients, one per slot, named prefix + slot.
 *
 * The obvious home for something that lasts ten minutes: it expires by
 * itself, and with a persistent object cache it never touches the
 * database. A transient can be evicted early from a cache; the code then
 * reads as run out and the person asks for another, which is the right
 * failure for a code.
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
	 * A store.
	 *
	 * @since 1.0.0
	 *
	 * @param string $prefix Put before the slot: `myplugin_code_`. Keep it
	 *                       the plugin's own, so two plugins' slot 42 are
	 *                       two transients.
	 *
	 * @throws \InvalidArgumentException When the prefix is empty.
	 */
	public function __construct( private string $prefix ) {
		if ( '' === $prefix ) {
			throw new \InvalidArgumentException( 'One-time code transients need a prefix, or slot 42 is every plugin\'s slot 42.' );
		}
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function get( string $slot ): ?array {
		$record = get_transient( $this->name( $slot ) );

		return is_array( $record ) ? $record : null;
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function put( string $slot, array $record, int $ttl ): bool {
		return (bool) set_transient( $this->name( $slot ), $record, max( 1, $ttl ) );
	}

	/**
	 * {@inheritDoc}
	 */
	#[\Override]
	public function forget( string $slot ): void {
		delete_transient( $this->name( $slot ) );
	}

	/**
	 * The transient's name.
	 *
	 * The slot as it is when it fits -- an id usually does, and then the
	 * name is one a person can find -- and hashed when it would not.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slot Where the code is kept.
	 *
	 * @return string
	 */
	public function name( string $slot ): string {
		$name = $this->prefix . $slot;

		return strlen( $name ) < self::MAX_NAME ? $name : $this->prefix . hash( 'sha256', $slot );
	}
}
