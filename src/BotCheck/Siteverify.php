<?php
/**
 * Asking a siteverify endpoint about a token.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

use SensitiveParameter;
use SugarCommerce\Security\Models\BotCheck\Reason;
use SugarCommerce\Security\Models\BotCheck\Verification;

/**
 * One form-encoded POST of `secret`, `response` and `remoteip`, and the
 * answer read for what it is.
 *
 * Google's (developers.google.com/recaptcha/docs/verify) and hCaptcha's
 * (docs.hcaptcha.com, "Verify the User Response Server Side") endpoints
 * take the same three parameters and answer in the same JSON as
 * Cloudflare's, so they are asked the same way, through WordPress's HTTP
 * API with a short timeout and no redirects:
 *
 *  - no answer, a 5xx, or a 200 that is not siteverify's JSON is the
 *    service being unavailable;
 *  - a 4xx is a refusal, not an outage: the request carried the
 *    visitor's token, so a visitor able to make the service answer 400
 *    (or 429, by flooding it) must not slip through a site that fails
 *    open;
 *  - anything else is the service's answer, which the provider then holds
 *    to the site (Expect).
 *
 * Knows nothing about a site and always refuses when the service cannot
 * be asked. Whether a visitor is let through then is policy, in BotCheck.
 *
 * @since 1.1.0
 */
final readonly class Siteverify {

	/**
	 * Seconds to wait. Short, because somebody is waiting.
	 *
	 * @since 1.1.0
	 */
	public const int TIMEOUT = 5;

	/**
	 * The most of an answer that is read, in bytes.
	 *
	 * @since 1.1.0
	 */
	public const int MAX_ANSWER = 65536;

	/**
	 * The longest token asked about. Neither Google nor hCaptcha publishes
	 * a limit; theirs run to a few thousand characters, and anything past
	 * this is not one.
	 *
	 * @since 1.1.0
	 */
	public const int MAX_TOKEN = 16384;

	/**
	 * An endpoint.
	 *
	 * @param string $endpoint Its address.
	 *
	 * @since 1.1.0
	 */
	public function __construct( private string $endpoint ) {
	}

	/**
	 * Ask about a token.
	 *
	 * No secret, no token and a token longer than MAX_TOKEN are refused
	 * here, without a request.
	 *
	 * @param string                $secret  The secret key.
	 * @param string                $token   What the widget produced.
	 * @param string                $ip      The visitor's address, or ''.
	 * @param array<string, string> $extra   More parameters, such as hCaptcha's `sitekey`. Empty ones are left out.
	 * @param int                   $timeout Seconds to wait. At least one.
	 *
	 * @return Verification The service's answer, not yet held to the site.
	 * @since 1.1.0
	 */
	public function ask( #[SensitiveParameter] string $secret, #[SensitiveParameter] string $token, string $ip = '', array $extra = array(), int $timeout = self::TIMEOUT ): Verification {
		if ( '' === $secret ) {
			return Verification::unanswered( Reason::NoSecret );
		}

		if ( '' === $token ) {
			return Verification::unanswered( Reason::NoToken );
		}

		if ( strlen( $token ) > self::MAX_TOKEN ) {
			return Verification::unanswered( Reason::TokenTooLong );
		}

		$body = array_merge(
			array(
				'secret'   => $secret,
				'response' => $token,
				'remoteip' => false === filter_var( $ip, FILTER_VALIDATE_IP ) ? '' : $ip,
			),
			$extra
		);

		$response = wp_remote_post(
			$this->endpoint,
			array(
				'timeout'             => max( 1, $timeout ),
				'redirection'         => 0,
				'limit_response_size' => self::MAX_ANSWER,
				'headers'             => array( 'Accept' => 'application/json' ),
				'body'                => array_filter( array_map( 'strval', $body ), static fn( string $value ): bool => '' !== $value ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return Verification::unanswered( Reason::Unreachable );
		}

		$raw    = (string) wp_remote_retrieve_body( $response );
		$data   = json_validate( $raw ) ? json_decode( $raw, true ) : null;
		$status = (int) wp_remote_retrieve_response_code( $response );

		if ( 200 !== $status ) {
			$reason = $status >= 400 && $status < 500 ? Reason::Rejected : Reason::HttpError;

			return is_array( $data )
				? Verification::from_siteverify( $data )->refused( $reason )
				: Verification::unanswered( $reason );
		}

		if ( ! is_array( $data ) || ! is_bool( $data['success'] ?? null ) ) {
			return Verification::unanswered( Reason::Unreadable );
		}

		return Verification::from_siteverify( $data );
	}
}
