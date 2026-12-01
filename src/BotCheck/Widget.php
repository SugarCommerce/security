<?php
/**
 * The bot check's widget in a form.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

use SugarCommerce\Plugin\Assets;

/**
 * Where the check sits in a form, and the chosen service's script for it.
 *
 * **The service is only ever contacted from a page that shows a protected
 * form.** Its script is asked for by slot(), which a form calls as it is
 * drawn, and by nothing else: not on any other page, never in wp-admin,
 * and not at all until the owner has chosen a service and saved both
 * keys. Somebody signed in is not shown it either, by default.
 *
 * **Drawn by the library's script, not the service's.** Each service's
 * script is loaded so it draws nothing by itself (`render=explicit`; for
 * reCAPTCHA v3 there is nothing to draw), and assets/js/bot-check.js, a
 * script module the form's own script imports, draws the widget when the
 * form wants it and hands the form a token when it is sent -- the same
 * `mount()` and the same six states whichever service it is (see the
 * script). No `<script>` is printed: both scripts are enqueued.
 *
 * **Room only when there is something to show.** The slot takes none
 * until the widget asks the visitor for something: Turnstile's
 * `interaction-only` box when Cloudflare wants a tick, the "I'm not a
 * robot" box of reCAPTCHA v2 and hCaptcha at once. reCAPTCHA's invisible
 * and v3 kinds never take room in the form; Google's badge sits in the
 * corner of the page.
 *
 * @since 1.1.0
 */
readonly class Widget {

	/**
	 * The slot's rules: no room until there is something to show.
	 *
	 * Attribute selectors, so they apply whatever the slot's class is
	 * called. A plugin with its own stylesheet turns them off (`styles`).
	 *
	 * @since 1.1.0
	 */
	protected const string STYLES = '[data-bot-check-slot]{height:0;overflow:hidden;pointer-events:none;position:absolute;left:0;top:0;width:100%}'
		. '[data-bot-check-slot].is-visible{height:auto;min-height:65px;overflow:visible;pointer-events:auto;position:static}'
		. '[data-bot-check-widget]{max-width:25em}';

	/**
	 * The library's script module, from the package's assets folder.
	 *
	 * @since 1.1.0
	 */
	protected const string MODULE_FILE = 'js/bot-check.js';

	/**
	 * The widget for one plugin's bot check.
	 *
	 * @param BotCheck $check Its configuration and policy.
	 *
	 * @since 1.1.0
	 */
	public function __construct( protected BotCheck $check ) {
	}

	/**
	 * Whether this visitor is shown the check in a place.
	 *
	 * @param string $place The place.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function shown( string $place ): bool {
		$rule  = $this->check->option( 'shown' );
		$shown = $this->check->enabled( $place ) && ( is_callable( $rule ) ? (bool) $rule( $place ) : ! is_user_logged_in() );

		/**
		 * Filter whether a visitor is shown the bot check.
		 *
		 * False by default for somebody signed in, who is not asked to
		 * pass it. A plugin that requires it of them shows it here.
		 *
		 * @param bool   $shown Whether it is shown.
		 * @param string $place The place.
		 *
		 * @since 1.1.0
		 */
		return (bool) apply_filters( $this->check->hook( 'shown' ), $shown, $place );
	}

	/**
	 * The place in a form where the check goes, with its scripts asked for.
	 *
	 * Empty, and nothing is loaded, wherever the check is not shown. The
	 * `template` option draws it instead, for a plugin whose theme
	 * templates can be overridden.
	 *
	 * @param string $place The place.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function slot( string $place ): string {
		$args = $this->slot_args( $place );

		if ( array() === $args ) {
			return '';
		}

		$template = $this->check->option( 'template' );

		if ( is_callable( $template ) ) {
			return (string) $template( $args );
		}

		return static::markup( $args );
	}

	/**
	 * What a slot is drawn from, with the scripts asked for.
	 *
	 * @param string $place The place.
	 *
	 * @return array{place?: string, class?: string, label?: string, provider?: string} Empty
	 *         wherever the check is not shown.
	 * @since 1.1.0
	 */
	public function slot_args( string $place ): array {
		if ( ! $this->shown( $place ) ) {
			return array();
		}

		$this->enqueue();

		return array(
			'place'    => BotCheck::place( $place ),
			'class'    => (string) $this->check->option( 'class' ),
			'label'    => $this->check->message( 'slot_label' ),
			'provider' => (string) $this->check->provider()?->id(),
		);
	}

	/**
	 * The slot's markup.
	 *
	 * Named for screen readers. The script finds the slot by `data-place`
	 * and the box inside it by `data-bot-check-widget` (or, in a template
	 * of a plugin's own, its first child).
	 *
	 * @param array{place?: string, class?: string, label?: string} $args From slot_args().
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public static function markup( array $args ): string {
		$class = (string) ( $args['class'] ?? 'bot-check' );

		return sprintf(
			'<div class="%1$s" role="group" aria-label="%2$s" data-place="%3$s" data-bot-check-slot><div class="%1$s__widget" data-bot-check-widget></div></div>',
			esc_attr( $class ),
			esc_attr( (string) ( $args['label'] ?? '' ) ),
			esc_attr( (string) ( $args['place'] ?? '' ) )
		);
	}

	/**
	 * What the script needs to draw the widget in a place.
	 *
	 * Handed to the page by the plugin (in its own state or data
	 * attribute), and given to the script's `mount()`.
	 *
	 * @param string $place The place.
	 *
	 * @return array{provider: string, mode: string, params: array<string, mixed>, script: string, messages: array<string, string>}|null
	 *         Null wherever it is not shown.
	 * @since 1.1.0
	 */
	public function config( string $place ): ?array {
		$provider = $this->check->provider();

		if ( null === $provider || ! $this->shown( $place ) ) {
			return null;
		}

		$params = array_merge( $provider->params( $this->check, $place ), (array) $this->check->option( 'widget' ) );

		/**
		 * Filter how the bot check's widget is drawn.
		 *
		 * In the chosen service's own names: Cloudflare's `theme`, `size`,
		 * `appearance`, `language`; Google's `theme`, `size`, `badge`;
		 * hCaptcha's `theme`, `size`, `hl`.
		 *
		 * @param array<string, mixed> $params   What the service's render() is given.
		 * @param string               $place    The place.
		 * @param string               $provider The service: `turnstile`, `recaptcha`, `hcaptcha`.
		 *
		 * @since 1.1.0
		 */
		$params = (array) apply_filters( $this->check->hook( 'widget' ), $params, $place, $provider->id() );
		$mode   = $provider->mode( $this->check );

		// A box made invisible through the options is run when the form
		// is sent, like reCAPTCHA's own invisible kind.
		if ( 'checkbox' === $mode && 'invisible' === ( $params['size'] ?? '' ) ) {
			$mode = 'invisible';
		}

		return array(
			'provider' => $provider->id(),
			'mode'     => $mode,
			'params'   => $params,
			'script'   => $this->check->option( 'script_handle' ) . '-js',
			'messages' => array(
				'incomplete' => $this->check->message( 'widget_incomplete' ),
				'failed'     => $this->check->message( 'widget_failed' ),
				'blocked'    => $this->check->message( 'widget_blocked' ),
			),
		);
	}

	/**
	 * Ask for the service's script, the module and the slot's rules on this page.
	 *
	 * The service's is deferred and goes in the footer, so it never holds
	 * the page up, and carries no version: it is the service's to version,
	 * and loaded from its exact address.
	 *
	 * @return void
	 * @since 1.1.0
	 */
	public function enqueue(): void {
		$provider = $this->check->provider();

		if ( null === $provider ) {
			return;
		}

		$this->register_module();

		wp_enqueue_script(
			(string) $this->check->option( 'script_handle' ),
			$provider->script( $this->check ),
			array(),
			null, // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- The service's script, at the service's address.
			array(
				'strategy'  => 'defer',
				'in_footer' => true,
			)
		);

		if ( $this->check->option( 'styles' ) ) {
			$handle = (string) $this->check->option( 'module_id' );

			if ( ! wp_style_is( $handle, 'registered' ) ) {
				wp_register_style( $handle, false, array(), (string) $this->check->option( 'module_version' ) );
				wp_add_inline_style( $handle, static::STYLES );
			}

			wp_enqueue_style( $handle );
		}
	}

	/**
	 * Make the module known, so a form's script can import it.
	 *
	 * Registering loads nothing: a module is fetched when something
	 * imports it.
	 *
	 * @return void
	 * @since 1.1.0
	 */
	public function register_module(): void {
		if ( ! function_exists( 'wp_register_script_module' ) ) {
			return;
		}

		$url = $this->module_url();

		if ( '' !== $url ) {
			wp_register_script_module( (string) $this->check->option( 'module_id' ), $url, array(), (string) $this->check->option( 'module_version' ) );
		}
	}

	/**
	 * Where the module is: the `module_url` option, or the library's own copy.
	 *
	 * The copy's URL comes from Plugin\Assets, which finds this package
	 * wherever the host put it.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function module_url(): string {
		$given = $this->check->option( 'module_url' );

		if ( is_string( $given ) && '' !== $given ) {
			return $given;
		}

		return Assets::url( __FILE__, static::MODULE_FILE ) ?? '';
	}
}
