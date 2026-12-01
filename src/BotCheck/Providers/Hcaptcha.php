<?php
/**
 * hCaptcha, as a bot-check provider.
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
use SugarCommerce\Security\Models\BotCheck\Reason;
use SugarCommerce\Security\Models\BotCheck\Verification;

/**
 * hCaptcha's check: a box the visitor ticks, with a picture challenge
 * when hCaptcha is unsure.
 *
 * **Server side** (docs.hcaptcha.com, "Verify the User Response Server
 * Side"): a form-encoded POST of `secret`, `response`, `remoteip`
 * ("Recommended") and `sitekey`, which is sent "as it will prevent tokens
 * issued on one sitekey from being redeemed elsewhere". The answer has
 * `success`, `challenge_ts`, `hostname` and `error-codes`; there is no
 * action. "Tokens can only be used once", and expire after 120 seconds.
 *
 * The hostname is held to the site's, like the others, with one
 * exception: hCaptcha may answer `not-provided` "under high traffic", and
 * says the field "should not be used for authentication of any kind". An
 * answer that says so is let through on the site key, which hCaptcha
 * itself has held the token to; a hostname that is given and wrong is
 * refused.
 *
 * Its test keys (docs.hcaptcha.com, "Integration Testing: Test Keys")
 * "provide no anti-bot protection"; their answers are not held to
 * anything -- the hostname they report is `dummy-key-pass`, which the
 * docs do not say. Three test site keys share the one test secret, whose
 * "keypair will never challenge and always produce the same response
 * token". A test site key saved with any other secret can only ever be
 * refused ("You have used a testing sitekey but have not used its
 * matching secret"), so it is reported as the keys being wrong
 * (Reason::MismatchedKeys) without asking: every visitor would otherwise
 * be turned away as though their token were at fault.
 *
 * Its siteverify judges the token before the secret: a made-up token is
 * answered `invalid-input-response` with a wrong secret too, so the key
 * test cannot vouch for the secret (judges_secret_first()).
 *
 * @since 1.1.0
 */
final readonly class Hcaptcha implements Provider {

	/**
	 * Its id.
	 *
	 * @since 1.1.0
	 */
	public const string ID = 'hcaptcha';

	/**
	 * hCaptcha's siteverify endpoint.
	 *
	 * @since 1.1.0
	 */
	public const string ENDPOINT = 'https://api.hcaptcha.com/siteverify';

	/**
	 * hCaptcha's script, asked not to draw anything by itself nor to stand
	 * in for reCAPTCHA's `grecaptcha`.
	 *
	 * @since 1.1.0
	 */
	public const string SCRIPT = 'https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off';

	/**
	 * What hCaptcha says for a hostname it does not have.
	 *
	 * @since 1.1.0
	 */
	public const string NOT_PROVIDED = 'not-provided';

	/**
	 * hCaptcha's test site key.
	 *
	 * @since 1.1.0
	 */
	public const string TEST_SITE_KEY = '10000000-ffff-ffff-ffff-000000000001';

	/**
	 * Every test site key hCaptcha publishes: the publisher's, and the
	 * Enterprise "safe end user" and "bot detected" ones.
	 *
	 * @var string[]
	 * @since 1.1.0
	 */
	public const array TEST_SITE_KEYS = array(
		self::TEST_SITE_KEY,
		'20000000-ffff-ffff-ffff-000000000002',
		'30000000-ffff-ffff-ffff-000000000003',
	);

	/**
	 * hCaptcha's test secret, for every test site key.
	 *
	 * @since 1.1.0
	 */
	public const string TEST_SECRET = '0x0000000000000000000000000000000000000000'; // phpcs:ignore PHPCompatibility.Miscellaneous.ValidIntegers.HexNumericStringFound -- A key, never a number.

	/**
	 * hCaptcha's privacy policy.
	 *
	 * @since 1.1.0
	 */
	public const string POLICY = 'https://www.hcaptcha.com/privacy';

	/**
	 * hCaptcha's terms of service.
	 *
	 * @since 1.1.0
	 */
	public const string TERMS = 'https://www.hcaptcha.com/terms';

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
			'name'                => __( 'hCaptcha', 'sugarcommerce' ),
			'short'               => __( 'hCaptcha', 'sugarcommerce' ),
			'company'             => __( 'hCaptcha', 'sugarcommerce' ),
			'dashboard'           => __( 'your hCaptcha dashboard', 'sugarcommerce' ),
			'keys_url'            => 'https://dashboard.hcaptcha.com/sites',
			'privacy_tutorial'    => sprintf(
				/* translators: %s: the plugin's name. */
				__( 'This applies only if you have chosen hCaptcha in %s. If you have, visitors’ browsers load a script from hCaptcha on the pages with a protected form, which looks at the visitor’s device and how they use the page, and your site sends hCaptcha each visitor’s IP address with the result of the check. Your policy should say so.', 'sugarcommerce' ),
				$label
			),
			/* translators: 1: a link to hCaptcha's privacy policy, 2: a link to hCaptcha's terms of service. */
			'privacy_text'        => __( 'To keep automated programs out of our forms we use hCaptcha, a service of Intuition Machines, Inc. When you use a form it protects, your browser contacts hCaptcha, which looks at technical details of your connection and browser, including your IP address, and at how you use the page, to tell a person from a program. We then send hCaptcha your IP address and the result of that check so that it can be confirmed. hCaptcha’s %1$s and %2$s apply.', 'sugarcommerce' ),
			'privacy_policy_link' => __( 'Privacy Policy', 'sugarcommerce' ),
			'privacy_addendum'    => __( 'Terms of Service', 'sugarcommerce' ),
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
		return 'checkbox';
	}

	/**
	 * {@inheritDoc}
	 *
	 * hCaptcha's names (docs.hcaptcha.com/configuration). `size` may be
	 * made `invisible` through the BotCheck's `widget` option; the
	 * library's script then runs it when the form is sent. `auto` is the
	 * library's: its script picks light or dark from the visitor's own
	 * setting.
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array<string, mixed>
	 * @since 1.1.0
	 */
	public function params( BotCheck $check, string $place ): array {
		return array(
			'sitekey' => $check->site_key(),
			'theme'   => $check->theme(),
			'size'    => 'normal',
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
	 * Nothing beyond the hostname: hCaptcha has no action, and its score
	 * is an Enterprise feature measured the other way up.
	 *
	 * @param BotCheck $check The configuration.
	 * @param string   $place The place.
	 *
	 * @return array{action: string, min_score: float|null}
	 * @since 1.1.0
	 */
	public function expects( BotCheck $check, string $place ): array {
		return array(
			'action'    => '',
			'min_score' => null,
		);
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param string $secret The secret key.
	 * @param string $token  What the widget produced.
	 * @param string $ip     The visitor's address, or ''.
	 * @param Expect $expect What a good answer has to show; its site key is sent.
	 *
	 * @return Verification
	 * @since 1.1.0
	 */
	public function verify( #[SensitiveParameter] string $secret, #[SensitiveParameter] string $token, string $ip, Expect $expect ): Verification {
		if ( '' !== $secret && self::is_test_site_key( $expect->site_key ) && ! $this->is_test_secret( $secret ) ) {
			return Verification::unanswered( Reason::MismatchedKeys );
		}

		$answer = ( new Siteverify( self::ENDPOINT ) )->ask( $secret, $token, $ip, array( 'sitekey' => $expect->site_key ), $expect->timeout );

		if ( $this->is_test_secret( $secret ) ) {
			return $answer;
		}

		return $expect->hold( $answer, self::NOT_PROVIDED !== $answer->hostname );
	}

	/**
	 * Whether a site key is one of hCaptcha's test keys.
	 *
	 * @param string $key A site key.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public static function is_test_site_key( string $key ): bool {
		return in_array( strtolower( trim( $key ) ), self::TEST_SITE_KEYS, true );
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
	 * hCaptcha's site keys are UUIDs.
	 *
	 * @param string $key A site key.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function site_key_looks_right( string $key ): bool {
		return 1 === preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iD', $key );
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
