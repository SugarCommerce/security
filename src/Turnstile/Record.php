<?php
/**
 * What happened the last time Turnstile was asked.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Turnstile;

use SugarCommerce\Security\BotCheck\Record as Base;

/**
 * The bot check's Record, by its old name.
 *
 * @deprecated 1.1.0 Use {@see Base}; this is it, under the name it had
 *             before there was more than one service.
 * @since      1.0.0
 */
final readonly class Record extends Base {
}
