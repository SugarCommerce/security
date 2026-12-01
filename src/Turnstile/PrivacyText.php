<?php
/**
 * What a site using Turnstile should say in its privacy policy.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Turnstile;

use SugarCommerce\Security\BotCheck\PrivacyText as Base;
use SugarCommerce\Security\BotCheck\Providers\Turnstile as Cloudflare;

/**
 * The bot check's privacy paragraph, by its old name.
 *
 * @deprecated 1.1.0 Use {@see Base}; this is it, under the name it had
 *             before there was more than one service.
 * @since      1.0.0
 */
final readonly class PrivacyText extends Base {

	/**
	 * Cloudflare's privacy policy.
	 *
	 * @since 1.0.0
	 */
	public const string POLICY = Cloudflare::POLICY;

	/**
	 * Cloudflare's Turnstile privacy addendum.
	 *
	 * @since 1.0.0
	 */
	public const string ADDENDUM = Cloudflare::ADDENDUM;
}
