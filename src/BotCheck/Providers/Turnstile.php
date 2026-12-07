<?php
/**
 * Cloudflare Turnstile, as a bot-check provider.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck\Providers;

use SensitiveParameter;
use SugarCommerce\Security\BotCheck\BotCheck;
use SugarCommerce\Security\BotCheck\Expect;
use SugarCommerce\Security\BotCheck\Provider;
use SugarCommerce\Security\Models\BotCheck\Verification;
use SugarCommerce\Security\Turnstile\Verifier;

/**
 * Cloudflare's free check, which most visitors pass without seeing it.
 *
 * The asking is Turnstile\Verifier's, as it always was: siteverify with an
 * idempotency key, the token held to the site's hostnames, the form's
 * action and the age asked for, and none of that for Cloudflare's own
 * test secrets, whose answers "always return example.com as the hostname"
 * (developers.cloudflare.com/turnstile/troubleshooting/testing).
 *
 * The widget is drawn with `render=explicit`, `appearance:
 * interaction-only` and `size: flexible`: nothing shows until Cloudflare
 * wants a box ticked, and then it fits the form.
 *
 * What Cloudflare does with what it is sent is from its Turnstile Privacy
 * Addendum (cloudflare.com/turnstile-privacy-policy): "the purpose of
 * collecting these Signals is not to identify, profile or target any
 * individuals but solely to detect and block bots".
 *
 * @since 1.1.0
 */
final readonly class Turnstile implements Provider {

	/**
	 * Its id.
	 *
	 * @since 1.1.0
	 */
	public const string ID = 'turnstile';

	/**
	 * Cloudflare's script, asked not to draw anything by itself.
	 *
	 * @since 1.1.0
	 */
	public const string SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Turnstile works only with Cloudflare's own script, loaded only on a form the owner protects with it.

	/**
	 * Cloudflare's privacy policy.
	 *
	 * @since 1.1.0
	 */
	public const string POLICY = 'https://www.cloudflare.com/privacypolicy/'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- A link to Cloudflare's policy, not something loaded.

	/**
	 * Cloudflare's Turnstile privacy addendum.
	 *
	 * @since 1.1.0
	 */
	public const string ADDENDUM = 'https://www.cloudflare.com/turnstile-privacy-policy/'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- A link to Cloudflare's policy, not something loaded.

	/**
	 * {@inheritDoc}
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function id(): string {
		return self::ID;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param string $key   The message.
	 * @param string $label The plugin's name.
	 *
	 * @return string|null
	 * @since 1.1.0
	 */
	public function message( string $key, string $label = '' ): ?string {
		return match ( $key ) {
			'name'                => __( 'Cloudflare Turnstile', 'sugarcommerce' ),
			'short'               => __( 'Turnstile', 'sugarcommerce' ),
			'company'             => __( 'Cloudflare', 'sugarcommerce' ),
			'dashboard'           => __( 'your Cloudflare dashboard', 'sugarcommerce' ),
			'keys_url'            => 'https://dash.cloudflare.com/?to=/:account/turnstile', // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- A link to the owner's dashboard, not something loaded.
			'privacy_tutorial'    => sprintf(
				/* translators: %s: the plugin's name. */
				__( 'This applies only if you have switched on Cloudflare Turnstile in %s. If you have, visitors’ browsers load a script from Cloudflare on the pages with a protected form, and your site sends Cloudflare each visitor’s IP address with the result of the check. Your policy should say so.', 'sugarcommerce' ),
				$label
			),
			/* translators: 1: a link to Cloudflare's privacy policy, 2: a link to Cloudflare's Turnstile privacy addendum. */
			'privacy_text'        => __( 'To keep automated programs out of our forms we use Cloudflare Turnstile. When you use a form it protects, your browser contacts Cloudflare, which looks at technical details of your connection and browser, including your IP address, to tell a person from a program. We then send Cloudflare your IP address and the result of that check so that it can be confirmed. Cloudflare says it uses this only to detect and block bots and to improve the service, not to identify you. See %1$s and %2$s.', 'sugarcommerce' ),
			'privacy_policy_link' => __( 'Cloudflare’s privacy policy', 'sugarcommerce' ),
			'privacy_addendum'    => __( 'its Turnstile privacy addendum', 'sugarcommerce' ),
			default               => null,
		};
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function script( BotCheck $check ): string {
		return self::SCRIPT;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function mode( BotCheck $check ): string {
		return 'managed';
	}

	/**
	 * {@inheritDoc}
	 *
	 * Cloudflare's names (developers.cloudflare.com/turnstile/get-started/client-side-rendering/widget-configurations).
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array<string, mixed>
	 * @since 1.1.0
	 */
	public function params( BotCheck $check, string $place ): array {
		return array(
			'sitekey'    => $check->site_key(),

			// Comes back from Cloudflare with the token, so one made for
			// one form cannot be sent to another.
			'action'     => BotCheck::place( $place ),
			'theme'      => $check->theme(),
			'size'       => 'flexible',
			'appearance' => 'interaction-only',
		);
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string[]
	 * @since 1.1.0
	 */
	public function themes( BotCheck $check ): array {
		return array( 'auto', 'light', 'dark' );
	}

	/**
	 * {@inheritDoc}
	 *
	 * The place, which the widget was given as its action. No score:
	 * Turnstile has none.
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array{action: string, min_score: float|null}
	 * @since 1.1.0
	 */
	public function expects( BotCheck $check, string $place ): array {
		return array(
			'action'    => BotCheck::place( $place ),
			'min_score' => null,
		);
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param string $secret The secret key.
	 * @param string $token  What the widget produced.
	 * @param string $ip     The visitor's address, or ''.
	 * @param Expect $expect What a good answer has to show.
	 *
	 * @return Verification
	 * @since 1.1.0
	 */
	public function verify( #[SensitiveParameter] string $secret, #[SensitiveParameter] string $token, string $ip, Expect $expect ): Verification {
		$verifier = new Verifier( $secret, $expect->hostnames, $expect->action, $expect->timeout, $expect->max_age, $expect->now );

		return Verification::from_turnstile( $verifier->verify( $token, $ip, wp_generate_uuid4() ) );
	}

	/**
	 * {@inheritDoc}
	 *
	 * Yes: a wrong secret is answered `invalid-input-secret` ("Secret key
	 * is invalid or expired", with an HTTP 400) whatever the token.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function judges_secret_first(): bool {
		return true;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param string $key A site key.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function site_key_looks_right( string $key ): bool {
		return 1 === preg_match( '/^[A-Za-z0-9_-]{10,}$/', $key );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param string $secret A secret key.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function is_test_secret( #[SensitiveParameter] string $secret ): bool {
		return Verifier::is_test_secret( $secret );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @return array{policy: string, second: string}
	 * @since 1.1.0
	 */
	public function privacy_links(): array {
		return array(
			'policy' => self::POLICY,
			'second' => self::ADDENDUM,
		);
	}
}
