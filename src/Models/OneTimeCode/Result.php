<?php
/**
 * The answer to a one-time code typed in.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Models\OneTimeCode;

/**
 * The answer to a one-time code typed in.
 *
 * @since 1.0.0
 */
final readonly class Result {

	/**
	 * What checking a code came to, with what was kept beside it.
	 *
	 * @since 1.0.0
	 *
	 * @param Outcome              $outcome   How it went.
	 * @param array<string, mixed> $data      What was kept with the code
	 *                                        when it was issued; empty
	 *                                        unless accepted.
	 * @param int                  $issued_at Unix time the code was made;
	 *                                        0 when there was none.
	 */
	public function __construct(
		public Outcome $outcome,
		public array $data = array(),
		public int $issued_at = 0,
	) {}

	/**
	 * Whether the code was right.
	 *
	 * @since 1.0.0
	 *
	 * @return bool
	 */
	public function accepted(): bool {
		return Outcome::Accepted === $this->outcome;
	}
}
