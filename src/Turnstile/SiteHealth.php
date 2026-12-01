<?php
/**
 * What Site Health says about Turnstile.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Turnstile;

use SugarCommerce\Security\BotCheck\SiteHealth as Base;

/**
 * The bot check's SiteHealth, by its old name.
 *
 * @deprecated 1.1.0 Use {@see Base}; this is it, under the name it had
 *             before there was more than one service.
 * @since      1.0.0
 */
final readonly class SiteHealth extends Base {
}
