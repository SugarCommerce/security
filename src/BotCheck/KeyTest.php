<?php
/**
 * A Test Keys button.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

use SugarCommerce\Security\Models\BotCheck\ErrorCode;

/**
 * Checks the saved keys as far as they can be checked from the server.
 *
 * Only a browser can make a real token, so a whole check cannot be run
 * from here. What can be learnt is whether the service accepts the secret
 * key: its siteverify is asked about a token that is deliberately not
 * one, and its answer is about the token (`invalid-input-response`) when
 * the secret is good and about the secret (`invalid-input-secret`) when it
 * is not. hCaptcha is sent the site key too, and may say the two are not
 * a pair (`sitekey-secret-mismatch`).
 *
 * Otherwise the site key's shape is looked at and the owner is told to
 * try a protected form, which is the only real test. A reCAPTCHA key made
 * for v2 and one made for v3 cannot be told apart from here.
 *
 * It tests what is saved, not what is typed: a secret is never in the
 * page to send.
 *
 * @since 1.1.0
 */
readonly class KeyTest {

	/**
	 * The test for one plugin's keys.
	 *
	 * @param BotCheck $check Its configuration.
	 *
	 * @since 1.1.0
	 */
	public function __construct( protected BotCheck $check ) {
	}

	/**
	 * Run it, for the button.
	 *
	 * @return array{success: bool, message: string}
	 * @since 1.1.0
	 */
	public function run(): array {
		$provider = $this->check->provider();
		$site     = $this->check->site_key();
		$secret   = $this->check->secret();

		if ( null === $provider || '' === $site || '' === $secret ) {
			return self::say( false, $this->check->message( 'test_save_first' ) );
		}

		if ( ! $provider->site_key_looks_right( $site ) ) {
			return self::say( false, $this->check->message( 'test_site_key' ) );
		}

		$answer = $provider->verify(
			$secret,
			(string) $this->check->option( 'key_test_token' ),
			'',
			new Expect( array(), '', null, $site, (int) $this->check->option( 'timeout' ) )
		);

		if ( $answer->misconfigured() ) {
			$this->check->record()->problem( 'misconfigured', 'test', $answer->summary(), $secret );

			return self::say( false, $this->check->message( 'test_refused' ) );
		}

		if ( $answer->unavailable() ) {
			return self::say( false, $this->check->message( 'test_unreachable' ) );
		}

		if ( $answer->has( ErrorCode::SitekeySecretMismatch ) ) {
			return self::say( false, $this->check->message( 'test_mismatch' ) );
		}

		// An answer about the token, which is what was hoped for: the
		// secret is one the service knows.
		$this->check->record()->answered();

		if ( $provider->is_test_secret( $secret ) ) {
			return self::say( true, $this->check->message( 'test_test_keys' ) );
		}

		return self::say( true, $this->check->message( 'test_accepted' ) );
	}

	/**
	 * An answer in the shape a button reads.
	 *
	 * @param bool   $success Whether the keys look right.
	 * @param string $message What to tell the owner.
	 *
	 * @return array{success: bool, message: string}
	 * @since 1.1.0
	 */
	private static function say( bool $success, string $message ): array {
		return array(
			'success' => $success,
			'message' => $message,
		);
	}
}
