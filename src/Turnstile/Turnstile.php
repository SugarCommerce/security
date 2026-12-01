<?php
/**
 * Cloudflare Turnstile for one plugin's forms.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Turnstile;

use InvalidArgumentException;
use SugarCommerce\Security\BotCheck\BotCheck;
use SugarCommerce\Security\BotCheck\Providers\Turnstile as Cloudflare;

/**
 * A bot check that is always Cloudflare Turnstile, switched on and off by
 * its `enabled` option.
 *
 * What this was before there was a choice of service, kept so code
 * written for it works as it did: the same options, the same names
 * (`{id}_turnstile_*` hooks, the `turnstile` field, `{id}-turnstile`
 * script, module and class), the same Turnstile\Widget, Record and
 * KeyTest. Everything it does is BotCheck's, with the `provider` fixed.
 *
 *     $turnstile = Turnstile::register( [
 *         'id'         => 'my_plugin',
 *         'enabled'    => fn() => (bool) get_option( 'my_plugin_turnstile' ),
 *         'site_key'   => fn() => (string) get_option( 'my_plugin_site_key' ),
 *         'secret_key' => fn() => (string) get_option( 'my_plugin_secret_key' ),
 *         'places'     => [ 'signup' => __( 'Sign-up form', 'my-plugin' ) ],
 *     ] );
 *
 * @deprecated 1.1.0 Use {@see BotCheck} with `'provider' => 'turnstile'`,
 *             or with the owner's choice.
 * @since      1.0.0
 */
final class Turnstile extends BotCheck {

	/**
	 * The widget, under its old class.
	 *
	 * @var Widget|null
	 */
	private ?Widget $old_widget = null;

	/**
	 * The record, under its old class.
	 *
	 * @var Record|null
	 */
	private ?Record $old_record = null;

	/**
	 * Turnstile for one plugin.
	 *
	 * @param array<string, mixed> $config See the README. `id` is required.
	 *
	 * @throws InvalidArgumentException Without an id.
	 * @since 1.0.0
	 */
	public function __construct( array $config ) {
		$id = self::slug( $config['id'] ?? '' );

		if ( '' === $id ) {
			throw new InvalidArgumentException( 'Turnstile needs an id: the plugin it belongs to, such as "my_plugin".' );
		}

		$snake = str_replace( '-', '_', $id );
		$kebab = str_replace( '_', '-', $id );

		parent::__construct(
			array_merge(
				array(
					'prefix'        => $snake . '_turnstile',
					'enabled'       => false,
					'field'         => 'turnstile',
					'info_key'      => 'turnstile',
					'script_handle' => $kebab . '-turnstile-api',
					'module_id'     => $kebab . '-turnstile',
					'class'         => $kebab . '-turnstile',
				),
				$config,
				array( 'provider' => Cloudflare::ID )
			)
		);
	}

	/**
	 * A registered instance that is a Turnstile.
	 *
	 * @param string $id The plugin's id.
	 *
	 * @return self|null
	 * @since 1.0.0
	 */
	public static function get( string $id ): ?self {
		$found = parent::get( $id );

		return $found instanceof self ? $found : null;
	}

	/**
	 * The record of the last success and the last problem.
	 *
	 * @return Record
	 * @since 1.0.0
	 */
	public function record(): Record {
		$this->old_record ??= new Record( (string) $this->option( 'record_option' ) );

		return $this->old_record;
	}

	/**
	 * The widget.
	 *
	 * @return Widget
	 * @since 1.0.0
	 */
	public function widget(): Widget {
		$this->old_widget ??= new Widget( $this );

		return $this->old_widget;
	}

	/**
	 * The Test Keys check.
	 *
	 * @return KeyTest
	 * @since 1.0.0
	 */
	public function key_test(): KeyTest {
		return new KeyTest( $this );
	}
}
