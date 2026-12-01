<?php
/**
 * Telling the owner that Turnstile is on and not working.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Turnstile;

use SugarCommerce\Security\BotCheck\Notice as Base;

/**
 * The bot check's Notice, by its old name.
 *
 * @deprecated 1.1.0 Use {@see Base}; this is it, under the name it had
 *             before there was more than one service.
 * @since      1.0.0
 */
final readonly class Notice extends Base {
}
