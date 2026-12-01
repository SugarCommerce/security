<?php
/**
 * The library's own wording, for Turnstile.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Turnstile;

use SugarCommerce\Security\BotCheck\Messages as BotCheckMessages;
use SugarCommerce\Security\BotCheck\Providers;
use SugarCommerce\Security\BotCheck\Providers\Turnstile as Cloudflare;

/**
 * Every sentence a visitor or an owner can see, by key, about Turnstile.
 *
 * @deprecated 1.1.0 Use {@see BotCheckMessages}, which is told the service.
 * @since      1.0.0
 */
final class Messages {

	/**
	 * One message.
	 *
	 * @param string $key   The message.
	 * @param string $label The plugin's name, for the few that say it.
	 *
	 * @return string '' for a key that is not one.
	 * @since 1.0.0
	 */
	public static function get( string $key, string $label = '' ): string {
		return BotCheckMessages::get( $key, $label, Providers::get( Cloudflare::ID ) );
	}

	/**
	 * Every key there is.
	 *
	 * @return string[]
	 * @since 1.0.0
	 */
	public static function keys(): array {
		return BotCheckMessages::keys();
	}
}
