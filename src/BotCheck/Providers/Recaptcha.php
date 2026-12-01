<?php
/**
 * Google reCAPTCHA, as a bot-check provider.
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
use SugarCommerce\Security\BotCheck\Siteverify;
use SugarCommerce\Security\Models\BotCheck\Verification;

/**
 * Google's check, in its three kinds -- the BotCheck's `recaptcha_version`:
 *
 *  - `v2_checkbox`: the "I'm not a robot" box, ticked by the visitor.
 *  - `v2_invisible`: no box; run when the form is sent, with a picture
 *    challenge for the few Google is unsure of. Google's badge sits in the
 *    corner of the page.
 *  - `v3`: no box and never a challenge; run when the form is sent, and
 *    answered with a score from 0.0 (a bot) to 1.0 (a person). "By
 *    default, you can use a threshold of 0.5" -- the BotCheck's
 *    `recaptcha_threshold`.
 *
 * A key is made for one kind, so the setting has to match the keys.
 *
 * **Server side** (developers.google.com/recaptcha/docs/verify): a POST of
 * `secret`, `response` and `remoteip` to siteverify; the answer has
 * `success`, `challenge_ts`, `hostname`, `error-codes`, and for v3
 * `score` and `action`. Held here, as siteverify does not: the hostname
 * to the site's own; for v3 the action to the form's ("you should verify
 * that the action name is the name you expect") and the score to the
 * threshold. An answer with no score is a v2 token, and refused on a v3
 * form. "Each reCAPTCHA user response token is valid for two minutes, and
 * can only be verified once."
 *
 * Google's published test keys (developers.google.com/recaptcha/docs/faq)
 * are v2 keys for which "all verification requests will pass"; their
 * answers are not held to anything -- they report the hostname
 * `testkey.google.com`, which the FAQ does not say. There are none for v3.
 *
 * Siteverify judges the token before the secret: a made-up token is
 * answered `invalid-input-response` whether the secret is right, wrong or
 * missing, and `invalid-input-secret` -- "The secret parameter is invalid
 * or malformed" -- comes only with a real token. So the key test cannot
 * vouch for the secret (judges_secret_first()), and a wrong one shows
 * when the first real visitor is checked.
 *
 * @since 1.1.0
 */
final readonly class Recaptcha implements Provider {

	/**
	 * Its id.
	 *
	 * @since 1.1.0
	 */
	public const string ID = 'recaptcha';

	/**
	 * Google's siteverify endpoint.
	 *
	 * @since 1.1.0
	 */
	public const string ENDPOINT = 'https://www.google.com/recaptcha/api/siteverify';

	/**
	 * Google's script, without its `render` parameter.
	 *
	 * @since 1.1.0
	 */
	public const string SCRIPT = 'https://www.google.com/recaptcha/api.js';

	/**
	 * The box the visitor ticks.
	 *
	 * @since 1.1.0
	 */
	public const string V2_CHECKBOX = 'v2_checkbox';

	/**
	 * No box, a challenge when needed.
	 *
	 * @since 1.1.0
	 */
	public const string V2_INVISIBLE = 'v2_invisible';

	/**
	 * A score, never a challenge.
	 *
	 * @since 1.1.0
	 */
	public const string V3 = 'v3';

	/**
	 * Google's suggested v3 threshold.
	 *
	 * @since 1.1.0
	 */
	public const float THRESHOLD = 0.5;

	/**
	 * Google's v2 test site key.
	 *
	 * @since 1.1.0
	 */
	public const string TEST_SITE_KEY = '6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI';

	/**
	 * Google's v2 test secret key.
	 *
	 * @since 1.1.0
	 */
	public const string TEST_SECRET = '6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe';

	/**
	 * Google's privacy policy.
	 *
	 * @since 1.1.0
	 */
	public const string POLICY = 'https://policies.google.com/privacy';

	/**
	 * Google's terms of service.
	 *
	 * @since 1.1.0
	 */
	public const string TERMS = 'https://policies.google.com/terms';

	/**
	 * The kinds, and what an owner calls them.
	 *
	 * @return array<string, string>
	 * @since 1.1.0
	 */
	public static function versions(): array {
		return array(
			self::V2_CHECKBOX  => __( 'v2 – “I’m not a robot” box', 'sugarcommerce' ),
			self::V2_INVISIBLE => __( 'v2 – invisible', 'sugarcommerce' ),
			self::V3           => __( 'v3 – score, no box', 'sugarcommerce' ),
		);
	}

	/**
	 * The kind a BotCheck is set to. Anything unknown is the box.
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public static function version( BotCheck $check ): string {
		$version = (string) BotCheck::resolve( $check->option( 'recaptcha_version' ) );

		return in_array( $version, array( self::V2_CHECKBOX, self::V2_INVISIBLE, self::V3 ), true ) ? $version : self::V2_CHECKBOX;
	}

	/**
	 * The lowest v3 score let through, between 0 and 1.
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return float
	 * @since 1.1.0
	 */
	public static function threshold( BotCheck $check ): float {
		$given = BotCheck::resolve( $check->option( 'recaptcha_threshold' ) );

		return is_numeric( $given ) ? max( 0.0, min( 1.0, (float) $given ) ) : self::THRESHOLD;
	}

	/**
	 * A place as a v3 action: "alphanumeric characters, slashes, and underscores".
	 *
	 * @param string $place The place.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public static function action( string $place ): string {
		return str_replace( '-', '_', BotCheck::place( $place ) );
	}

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
			'name'                => __( 'Google reCAPTCHA', 'sugarcommerce' ),
			'short'               => __( 'reCAPTCHA', 'sugarcommerce' ),
			'company'             => __( 'Google', 'sugarcommerce' ),
			'dashboard'           => __( 'the reCAPTCHA admin console', 'sugarcommerce' ),
			'keys_url'            => 'https://www.google.com/recaptcha/admin/create',
			'privacy_tutorial'    => sprintf(
				/* translators: %s: the plugin's name. */
				__( 'This applies only if you have chosen Google reCAPTCHA in %s. If you have, visitors’ browsers load a script from Google on the pages with a protected form, which may set a cookie and looks at the visitor’s device and how they use the page, and your site sends Google each visitor’s IP address with the result of the check. Your policy should say so.', 'sugarcommerce' ),
				$label
			),
			/* translators: 1: a link to Google's privacy policy, 2: a link to Google's terms of service. */
			'privacy_text'        => __( 'To keep automated programs out of our forms we use Google reCAPTCHA. When you use a form it protects, your browser contacts Google, which looks at technical details of your connection and browser, including your IP address, and at how you use the page, and may set a cookie, to tell a person from a program. We then send Google your IP address and the result of that check so that it can be confirmed. Google’s %1$s and %2$s apply.', 'sugarcommerce' ),
			'privacy_policy_link' => __( 'Privacy Policy', 'sugarcommerce' ),
			'privacy_addendum'    => __( 'Terms of Service', 'sugarcommerce' ),
			default               => null,
		};
	}

	/**
	 * {@inheritDoc}
	 *
	 * `render=explicit` for v2, so the library's script draws the widget
	 * when the form wants it; `render=` the site key for v3, which is how
	 * Google is told the page uses v3.
	 *
	 * @param BotCheck $check The configuration.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function script( BotCheck $check ): string {
		$render = self::V3 === self::version( $check ) ? rawurlencode( $check->site_key() ) : 'explicit';

		return self::SCRIPT . '?render=' . $render;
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
		return match ( self::version( $check ) ) {
			self::V3           => 'score',
			self::V2_INVISIBLE => 'invisible',
			default            => 'checkbox',
		};
	}

	/**
	 * {@inheritDoc}
	 *
	 * Google's names (developers.google.com/recaptcha/docs/display and
	 * docs/invisible). `auto` is the library's: its script picks light or
	 * dark from the visitor's own setting, as Google has no such theme.
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array<string, mixed>
	 * @since 1.1.0
	 */
	public function params( BotCheck $check, string $place ): array {
		return match ( self::version( $check ) ) {
			self::V3           => array(
				'sitekey' => $check->site_key(),
				'action'  => self::action( $place ),
			),
			self::V2_INVISIBLE => array(
				'sitekey' => $check->site_key(),
				'size'    => 'invisible',
				'badge'   => 'bottomright',
				'theme'   => $check->theme(),
			),
			default            => array(
				'sitekey' => $check->site_key(),
				'size'    => 'normal',
				'theme'   => $check->theme(),
			),
		};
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
		return self::V3 === self::version( $check ) ? array() : array( 'auto', 'light', 'dark' );
	}

	/**
	 * {@inheritDoc}
	 *
	 * For v3, the form's action and the threshold. A v2 answer carries
	 * neither.
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array{action: string, min_score: float|null}
	 * @since 1.1.0
	 */
	public function expects( BotCheck $check, string $place ): array {
		$v3 = self::V3 === self::version( $check );

		return array(
			'action'    => $v3 ? self::action( $place ) : '',
			'min_score' => $v3 ? self::threshold( $check ) : null,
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
		$answer = ( new Siteverify( self::ENDPOINT ) )->ask( $secret, $token, $ip, array(), $expect->timeout );

		return $this->is_test_secret( $secret ) ? $answer : $expect->hold( $answer );
	}

	/**
	 * {@inheritDoc}
	 *
	 * No: a made-up token is answered `invalid-input-response` whatever
	 * the secret.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function judges_secret_first(): bool {
		return false;
	}

	/**
	 * {@inheritDoc}
	 *
	 * Google's keys are forty characters; twenty is enough to tell one
	 * from a stray word.
	 *
	 * @param string $key A site key.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function site_key_looks_right( string $key ): bool {
		return 1 === preg_match( '/^[A-Za-z0-9_-]{20,}$/', $key );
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
		return self::TEST_SECRET === $secret;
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
			'second' => self::TERMS,
		);
	}
}
