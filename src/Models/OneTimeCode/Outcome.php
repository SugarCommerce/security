<?php
/**
 * How checking a one-time code went.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Models\OneTimeCode;

/**
 * Enum Outcome
 *
 * Four answers, because each asks the person for something different:
 * try again, ask for a new code, or stop guessing.
 *
 * What they deliberately do not say apart: a wrong guess at a real code,
 * any guess at a decoy, and a guess against a different subject are all
 * `Wrong`. Telling those apart would tell a stranger which addresses
 * were really sent something.
 *
 * @since 1.0.0
 */
enum Outcome: string {

	/**
	 * The code was right, and has now been used up.
	 */
	case Accepted = 'accepted';

	/**
	 * Not the code: try again, while there are tries left.
	 */
	case Wrong = 'wrong';

	/**
	 * No code is waiting -- it ran out, was used, or was never made. Ask
	 * for a new one.
	 */
	case Expired = 'expired';

	/**
	 * Too many guesses at this code. Refused whether or not this one was
	 * right; ask for a new one.
	 */
	case Spent = 'spent';
}
