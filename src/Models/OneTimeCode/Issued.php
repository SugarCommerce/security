<?php
/**
 * A one-time code just made, or the reason none was.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Models\OneTimeCode;

use SugarCommerce\Security\Models\RateLimit\Decision;

/**
 * Holds the code in the clear, the one time it ever is: send it, then let
 * this go. Nothing else keeps it.
 *
 * @since 1.0.0
 */
final readonly class Issued {

	/**
	 * What issuing a code came to: the code, when it runs out, and what the
	 * send limit said.
	 *
	 * @since 1.0.0
	 *
	 * @param string   $code       The code to send; '' when none was made.
	 * @param int      $expires_at Unix time it stops working; 0 when none
	 *                             was made.
	 * @param int      $lifetime   Seconds it lasts, for "it lasts ten
	 *                             minutes".
	 * @param Decision $limit      The send limit's answer.
	 */
	public function __construct(
		#[\SensitiveParameter]
		public string $code,
		public int $expires_at,
		public int $lifetime,
		public Decision $limit,
	) {}

	/**
	 * Keep the code out of `var_dump()` and `print_r()`.
	 *
	 * @since 1.0.0
	 *
	 * @return array<string, mixed>
	 */
	public function __debugInfo(): array {
		return array(
			'code'       => '' === $this->code ? '' : '[redacted]',
			'expires_at' => $this->expires_at,
			'lifetime'   => $this->lifetime,
			'limit'      => $this->limit,
		);
	}

	/**
	 * Whether a code was made.
	 *
	 * @since 1.0.0
	 *
	 * @return bool
	 */
	public function ok(): bool {
		return '' !== $this->code;
	}

	/**
	 * Whether none was made because too many have been sent.
	 *
	 * False with no code means the store would not keep it.
	 *
	 * @since 1.0.0
	 *
	 * @return bool
	 */
	public function limited(): bool {
		return $this->limit->denied();
	}
}
