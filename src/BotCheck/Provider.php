<?php
/**
 * A service that tells a person from a script.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

use SensitiveParameter;
use SugarCommerce\Security\Models\BotCheck\Verification;

/**
 * Everything about a bot check that differs from one service to the next.
 *
 * Its script and what its widget is drawn with, how a token is asked
 * about and what the answer has to show, what its keys look like, and its
 * own words -- its name, where its keys are kept, and what a privacy
 * policy should say about it. Everything else (where it is used, who has
 * to pass, what a failure lets through, telling the owner) is BotCheck's,
 * and the same for all of them.
 *
 * Cloudflare Turnstile, Google reCAPTCHA and hCaptcha are in Providers.
 *
 * @since 1.1.0
 */
interface Provider {

	/**
	 * What it is stored and asked for as: `turnstile`, `recaptcha`, `hcaptcha`.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function id(): string;

	/**
	 * Its own words, where they differ from the library's.
	 *
	 * `name` (Cloudflare Turnstile), `short` (Turnstile), `company`
	 * (Cloudflare), `dashboard` (your Cloudflare dashboard), `keys_url`,
	 * and the privacy policy's `privacy_tutorial`, `privacy_text`,
	 * `privacy_policy_link` and `privacy_addendum`. Anything else may be
	 * given too.
	 *
	 * @param string $key   The message.
	 * @param string $label The plugin's name, for a sentence that says it.
	 *
	 * @return string|null Null for the library's own.
	 * @since 1.1.0
	 */
	public function message( string $key, string $label = '' ): ?string;

	/**
	 * The address of its script, as the widget asks for it.
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function script( BotCheck $check ): string;

	/**
	 * How the token is come by, for the library's script.
	 *
	 * `managed` (Turnstile: it runs by itself and asks for a tick when it
	 * must), `checkbox` (a box the visitor ticks), `invisible` (run when
	 * the form is sent, with a challenge when needed), `score` (run when
	 * the form is sent, never a challenge).
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function mode( BotCheck $check ): string;

	/**
	 * What its widget is drawn with, in its own names, before the
	 * plugin's `widget` option and filter.
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array<string, mixed>
	 * @since 1.1.0
	 */
	public function params( BotCheck $check, string $place ): array;

	/**
	 * The themes its widget takes, `auto` first where it is offered.
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string[] Empty where it draws nothing to colour.
	 * @since 1.1.0
	 */
	public function themes( BotCheck $check ): array;

	/**
	 * What a good answer has to show, beyond the site's hostnames.
	 *
	 * The action the token must carry, and the lowest score let through.
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array{action: string, min_score: float|null}
	 * @since 1.1.0
	 */
	public function expects( BotCheck $check, string $place ): array;

	/**
	 * Ask the service about a token, and hold its answer to what is expected.
	 *
	 * @param string $secret The secret key.
	 * @param string $token  What the widget produced.
	 * @param string $ip     The visitor's address, or ''.
	 * @param Expect $expect What a good answer has to show.
	 *
	 * @return Verification
	 * @since 1.1.0
	 */
	public function verify( #[SensitiveParameter] string $secret, #[SensitiveParameter] string $token, string $ip, Expect $expect ): Verification;

	/**
	 * Whether its siteverify judges the secret before the token.
	 *
	 * The key test asks about a token that is deliberately not one. Only a
	 * service that looks at the secret first then says which is wrong:
	 * Cloudflare answers `invalid-input-secret` for a wrong secret, while
	 * Google and hCaptcha answer `invalid-input-response` either way, and
	 * so cannot be said to accept the secret.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function judges_secret_first(): bool;

	/**
	 * Whether a site key is shaped like one of its own.
	 *
	 * @param string $key A site key.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function site_key_looks_right( string $key ): bool;

	/**
	 * Whether a secret is one of its published test secrets, which pass everybody.
	 *
	 * @param string $secret A secret key.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function is_test_secret( #[SensitiveParameter] string $secret ): bool;

	/**
	 * The two links the privacy policy's paragraph gives.
	 *
	 * @return array{policy: string, second: string}
	 * @since 1.1.0
	 */
	public function privacy_links(): array;
}
