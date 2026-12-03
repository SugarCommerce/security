<?php
/**
 * Where a one-time code's record is kept.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\OneTimeCode;

/**
 * Somewhere to keep one small record per slot for a few minutes.
 *
 * The record never holds the code, only its keyed hash, so a store need
 * not be private: a transient, user meta, a session row. It does need to
 * drop the record when told to, or a code that has been used works again.
 *
 * Nothing here has to be atomic. The guesses are counted by the rate
 * limiter, which is; the record only says what the right answer is.
 *
 * @since 1.0.0
 */
interface Store {

	/**
	 * The record kept for a slot.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slot Where the code is kept: a basket's id, a user's.
	 *
	 * @return array<string, mixed>|null Null when there is none.
	 */
	public function get( string $slot ): ?array;

	/**
	 * Keep a record for a slot, replacing whatever was there.
	 *
	 * @since 1.0.0
	 *
	 * @param string               $slot   Where the code is kept.
	 * @param array<string, mixed> $record What to keep.
	 * @param int                  $ttl    How long it is needed, in seconds.
	 *                                     Keeping it longer is harmless: the
	 *                                     record carries its own expiry.
	 *
	 * @return bool Whether it was kept.
	 */
	public function put( string $slot, array $record, int $ttl ): bool;

	/**
	 * Drop the record for a slot.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slot Where the code is kept.
	 *
	 * @return void
	 */
	public function forget( string $slot ): void;
}
