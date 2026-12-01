<?php
/**
 * The bot-check services there are.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

use SugarCommerce\Security\BotCheck\Providers\Hcaptcha;
use SugarCommerce\Security\BotCheck\Providers\Recaptcha;
use SugarCommerce\Security\BotCheck\Providers\Turnstile;

/**
 * Cloudflare Turnstile, Google reCAPTCHA and hCaptcha, by id.
 *
 * A setting stores the id; BotCheck asks for the provider each time it
 * needs one, so changing the setting changes the service with nothing to
 * rebuild.
 *
 * @since 1.1.0
 */
final class Providers {

	/**
	 * The ones made so far.
	 *
	 * @var array<string, Provider>
	 */
	private static array $made = array();

	/**
	 * Every id there is, in the order an owner is offered them.
	 *
	 * @return string[]
	 * @since 1.1.0
	 */
	public static function ids(): array {
		return array( Turnstile::ID, Recaptcha::ID, Hcaptcha::ID );
	}

	/**
	 * One provider.
	 *
	 * @param string $id `turnstile`, `recaptcha` or `hcaptcha`.
	 *
	 * @return Provider|null Null for '' and for anything that is not one.
	 * @since 1.1.0
	 */
	public static function get( string $id ): ?Provider {
		$id = strtolower( trim( $id ) );

		if ( isset( self::$made[ $id ] ) ) {
			return self::$made[ $id ];
		}

		$provider = match ( $id ) {
			Turnstile::ID => new Turnstile(),
			Recaptcha::ID => new Recaptcha(),
			Hcaptcha::ID  => new Hcaptcha(),
			default       => null,
		};

		if ( null !== $provider ) {
			self::$made[ $id ] = $provider;
		}

		return $provider;
	}

	/**
	 * Every provider, by id.
	 *
	 * @return array<string, Provider>
	 * @since 1.1.0
	 */
	public static function all(): array {
		$all = array();

		foreach ( self::ids() as $id ) {
			$all[ $id ] = self::get( $id );
		}

		return array_filter( $all );
	}

	/**
	 * Every provider's name, by id: the choices of a settings field.
	 *
	 * @return array<string, string>
	 * @since 1.1.0
	 */
	public static function names(): array {
		return array_map( static fn( Provider $provider ): string => (string) $provider->message( 'name' ), self::all() );
	}
}
