<?php
/**
 * The library's own wording.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

/**
 * Every sentence a visitor or an owner can see, by key.
 *
 * A plugin replaces any of them with its `messages` option; these are what
 * it gets otherwise. Written for any form, so they say "visitors" and
 * "forms" and nothing about what the form is for.
 *
 * Most name the service, its company or where its keys are kept, and take
 * those words from the provider (Provider::message(): `name`, `short`,
 * `company`, `dashboard`). A provider may give a whole sentence of its own
 * instead -- each gives its privacy paragraph -- and that wins.
 *
 * Translated when asked for, not when the plugin is configured.
 *
 * @since 1.1.0
 */
final class Messages {

	/**
	 * One message.
	 *
	 * @param string        $key      The message.
	 * @param string        $label    The plugin's name, for the few that say it.
	 * @param Provider|null $provider The service it is about. Null when none is chosen.
	 *
	 * @return string '' for a key that is not one.
	 * @since 1.1.0
	 */
	public static function get( string $key, string $label = '', ?Provider $provider = null ): string {
		$own = $provider?->message( $key, $label );

		if ( is_string( $own ) ) {
			return $own;
		}

		$name      = $provider?->message( 'name' ) ?? __( 'Bot check', 'sugarcommerce' );
		$short     = $provider?->message( 'short' ) ?? __( 'The bot check', 'sugarcommerce' );
		$company   = $provider?->message( 'company' ) ?? __( 'The service', 'sugarcommerce' );
		$dashboard = $provider?->message( 'dashboard' ) ?? __( 'the service’s dashboard', 'sugarcommerce' );

		return match ( $key ) {
			// Visitors: the server's answers, and the widget's.
			'incomplete'           => __( 'Please confirm you are not a robot and try again.', 'sugarcommerce' ),
			'failed'               => __( 'The security check did not pass. Please try again.', 'sugarcommerce' ),
			'widget_incomplete'    => __( 'Please confirm you are not a robot and try again.', 'sugarcommerce' ),
			'widget_failed'        => __( 'The security check did not pass. Reload the page and try again.', 'sugarcommerce' ),
			'widget_blocked'       => __( 'The security check could not load. Turn off content blockers for this site and reload.', 'sugarcommerce' ),
			'slot_label'           => __( 'Security check', 'sugarcommerce' ),

			// The settings card's status.
			'status_off'           => __( 'Off', 'sugarcommerce' ),
			'status_no_keys'       => __( 'Keys missing', 'sugarcommerce' ),
			'status_refused'       => __( 'Key not accepted', 'sugarcommerce' ),
			'status_nowhere'       => __( 'Not used anywhere', 'sugarcommerce' ),
			'status_test_keys'     => __( 'On with test keys', 'sugarcommerce' ),
			'status_on'            => __( 'On', 'sugarcommerce' ),

			// The admin notice, and Site Health's warning, when the secret
			// key is refused. Which detail depends on the fail-open policy.
			/* translators: %s: the service, such as "Turnstile". */
			'refused'              => sprintf( __( '%s is switched on but its secret key is not accepted, so it is not protecting your forms.', 'sugarcommerce' ), $short ),
			/* translators: %s: where the keys are kept, such as "your Cloudflare dashboard". */
			'refused_open'         => sprintf( __( 'Visitors are being let through without the check. Copy the secret key again from %s and save it.', 'sugarcommerce' ), $dashboard ),
			/* translators: %s: where the keys are kept, such as "your Cloudflare dashboard". */
			'refused_closed'       => sprintf( __( 'Every visitor is being refused. Copy the secret key again from %s and save it.', 'sugarcommerce' ), $dashboard ),
			/* translators: %s: the service, such as "Turnstile". */
			'settings_button'      => sprintf( __( 'Open %s settings', 'sugarcommerce' ), $short ),

			// Site Health.
			'health_title'         => $name,
			'health_off'           => __( 'Off', 'sugarcommerce' ),
			'health_no_keys'       => __( 'On, but keys are missing', 'sugarcommerce' ),
			'health_nowhere'       => __( 'On, but not used anywhere', 'sugarcommerce' ),
			/* translators: %s: a list of places, such as "Sign-up, Log-in". */
			'health_on'            => __( 'On: %s', 'sugarcommerce' ),
			/* translators: %s: the service, such as "Turnstile". */
			'health_checked'       => sprintf( __( '%s last checked a visitor', 'sugarcommerce' ), $short ),
			'health_never'         => __( 'Not yet', 'sugarcommerce' ),
			/* translators: %s: the service, such as "Turnstile". */
			'health_problem'       => sprintf( __( '%s last could not check a visitor', 'sugarcommerce' ), $short ),
			/* translators: %s: the company, such as "Cloudflare". */
			'health_problem_key'   => sprintf( __( '%s did not accept the secret key', 'sugarcommerce' ), $company ),
			/* translators: %s: the company, such as "Cloudflare". */
			'health_problem_down'  => sprintf( __( '%s could not be reached', 'sugarcommerce' ), $company ),
			/* translators: 1: a date and time, 2: what went wrong. */
			'health_problem_value' => __( '%1$s: %2$s', 'sugarcommerce' ),
			/* translators: %s: the service, such as "Turnstile". */
			'health_test_no_keys'  => sprintf( __( '%s is switched on but has no keys', 'sugarcommerce' ), $short ),
			/* translators: 1: where the keys are kept, such as "your Cloudflare dashboard", 2: the service, such as "Turnstile". */
			'health_test_add_keys' => sprintf( __( 'Nothing is being checked. Paste the site key and the secret key from %1$s, or switch %2$s off.', 'sugarcommerce' ), $dashboard, $short ),
			/* translators: %s: the service, such as "Turnstile". */
			'health_test_good'     => sprintf( __( '%s is protecting your forms', 'sugarcommerce' ), $short ),
			/* translators: %s: the service, such as "Cloudflare Turnstile". */
			'health_test_in_place' => sprintf( __( '%s is switched on and its keys are in place.', 'sugarcommerce' ), $name ),
			/* translators: %s: the service, such as "Turnstile". */
			'health_action'        => sprintf( __( 'Open %s settings', 'sugarcommerce' ), $short ),

			// The Test Keys button.
			'test_save_first'      => __( 'Save both keys first, then test them.', 'sugarcommerce' ),
			/* translators: %s: where the keys are kept, such as "your Cloudflare dashboard". */
			'test_site_key'        => sprintf( __( 'The site key does not look right. Copy it again from %s.', 'sugarcommerce' ), $dashboard ),
			/* translators: 1: the company, such as "Cloudflare", 2: where the keys are kept, such as "your Cloudflare dashboard". */
			'test_refused'         => sprintf( __( '%1$s does not accept the secret key. Copy it again from %2$s and save it.', 'sugarcommerce' ), $company, $dashboard ),
			/* translators: %s: where the keys are kept, such as "your hCaptcha dashboard". */
			'test_mismatch'        => sprintf( __( 'The site key and the secret key do not belong together. Copy both again from %s and save them.', 'sugarcommerce' ), $dashboard ),
			/* translators: %s: the company, such as "Cloudflare". */
			'test_unreachable'     => sprintf( __( 'Could not reach %s. Your keys may be fine: try again in a minute.', 'sugarcommerce' ), $company ),
			/* translators: %s: the company, such as "Cloudflare". */
			'test_test_keys'       => sprintf( __( 'These are %s’s test keys. They work, but they do not check anybody. Replace them before you rely on this.', 'sugarcommerce' ), $company ),
			/* translators: %s: the company, such as "Cloudflare". */
			'test_accepted'        => sprintf( __( '%s accepts your secret key. The site key can only be checked in a browser: open your site in a private window and try a protected form.', 'sugarcommerce' ), $company ),
			/* translators: %s: the company, such as "Google". */
			'test_answered'        => sprintf( __( '%s answered, but it checks the secret key only with a real visitor’s check, so it cannot be confirmed from here. Open your site in a private window and try a protected form.', 'sugarcommerce' ), $company ),

			// The privacy policy guide. The paragraph itself is each
			// provider's own.
			/* translators: %s: the service, such as "Cloudflare Turnstile". */
			'privacy_title'        => sprintf( __( 'Bot protection (%s)', 'sugarcommerce' ), $name ),
			'privacy_suggested'    => __( 'Suggested text:', 'sugarcommerce' ),

			default                => '',
		};
	}

	/**
	 * Every key there is.
	 *
	 * @return string[]
	 * @since 1.1.0
	 */
	public static function keys(): array {
		return array(
			'incomplete',
			'failed',
			'widget_incomplete',
			'widget_failed',
			'widget_blocked',
			'slot_label',
			'status_off',
			'status_no_keys',
			'status_refused',
			'status_nowhere',
			'status_test_keys',
			'status_on',
			'refused',
			'refused_open',
			'refused_closed',
			'settings_button',
			'health_title',
			'health_off',
			'health_no_keys',
			'health_nowhere',
			'health_on',
			'health_checked',
			'health_never',
			'health_problem',
			'health_problem_key',
			'health_problem_down',
			'health_problem_value',
			'health_test_no_keys',
			'health_test_add_keys',
			'health_test_good',
			'health_test_in_place',
			'health_action',
			'test_save_first',
			'test_site_key',
			'test_refused',
			'test_mismatch',
			'test_unreachable',
			'test_test_keys',
			'test_accepted',
			'test_answered',
			'privacy_title',
			'privacy_tutorial',
			'privacy_suggested',
			'privacy_text',
			'privacy_policy_link',
			'privacy_addendum',
		);
	}
}
