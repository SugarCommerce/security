<?php
/**
 * The Turnstile widget in a form.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Turnstile;

use SugarCommerce\Security\BotCheck\Providers\Turnstile as Cloudflare;
use SugarCommerce\Security\BotCheck\Widget as Base;

/**
 * The bot check's widget, by its old name, with its old markup.
 *
 * The slot is marked `data-turnstile-slot` and its box
 * `data-turnstile-widget`, as a theme's stylesheet may expect, and the
 * module is assets/js/turnstile.js, which is the library's one script
 * under the name it had.
 *
 * @deprecated 1.1.0 Use {@see Base}.
 * @since      1.0.0
 */
final readonly class Widget extends Base {

	/**
	 * Cloudflare's script, asked not to draw anything by itself.
	 *
	 * @since 1.0.0
	 */
	public const string SCRIPT = Cloudflare::SCRIPT;

	/**
	 * The slot's rules, under the old attribute names.
	 *
	 * @since 1.0.0
	 */
	protected const string STYLES = '[data-turnstile-slot]{height:0;overflow:hidden;pointer-events:none;position:absolute;left:0;top:0;width:100%}'
		. '[data-turnstile-slot].is-visible{height:auto;min-height:65px;overflow:visible;pointer-events:auto;position:static}'
		. '[data-turnstile-widget]{max-width:25em}';

	/**
	 * The module, under its old name.
	 *
	 * @since 1.0.0
	 */
	protected const string MODULE_FILE = 'js/turnstile.js';

	/**
	 * The slot's markup, under the old attribute names.
	 *
	 * @param array{place?: string, class?: string, label?: string} $args From slot_args().
	 *
	 * @return string
	 * @since 1.0.0
	 */
	public static function markup( array $args ): string {
		$class = (string) ( $args['class'] ?? 'turnstile' );

		return sprintf(
			'<div class="%1$s" role="group" aria-label="%2$s" data-place="%3$s" data-turnstile-slot><div class="%1$s__widget" data-turnstile-widget></div></div>',
			esc_attr( $class ),
			esc_attr( (string) ( $args['label'] ?? '' ) ),
			esc_attr( (string) ( $args['place'] ?? '' ) )
		);
	}
}
