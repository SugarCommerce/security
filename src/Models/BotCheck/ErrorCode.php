<?php
/**
 * The error codes the siteverify endpoints answer with.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Models\BotCheck;

/**
 * Enum ErrorCode
 *
 * Cloudflare, Google and hCaptcha each answer siteverify with an
 * `error-codes` list, and share most of the names: Google's six are all
 * Cloudflare's too (developers.google.com/recaptcha/docs/verify), and
 * hCaptcha adds its own (docs.hcaptcha.com, "Siteverify Error Codes
 * Table"). One list, then, in three groups, and only the first is the
 * visitor's doing:
 *
 * - **The token.** Fake, expired, or already spent -- show the check again.
 * - **The configuration.** A missing or wrong secret. Every visitor fails
 *   until somebody fixes it; {@see self::misconfigured()} picks them out.
 * - **The service.** An internal error, which may be retried.
 *
 * Three of hCaptcha's are about keys and are still not counted as the
 * site's fault: `sitekey-secret-mismatch`, and `not-using-dummy-passcode`
 * (`not-using-dummy-secret` as the service spells it), can be brought
 * about by a token made on another site key -- hCaptcha's public test
 * token, say -- which a visitor chooses, and a site that fails open would
 * then let them through. The key test reads the first for what it is, and
 * a site whose own site key is a test key is caught before the service is
 * asked (Reason::MismatchedKeys).
 *
 * A code added later is {@see self::Unknown}, never an exception.
 *
 * @since 1.1.0
 */
enum ErrorCode: string {

	/**
	 * No secret was sent.
	 */
	case MissingInputSecret = 'missing-input-secret';

	/**
	 * The secret is wrong, does not exist, or has expired.
	 */
	case InvalidInputSecret = 'invalid-input-secret';

	/**
	 * The secret could not be read. Cloudflare's.
	 */
	case InvalidParsedSecret = 'invalid-parsed-secret';

	/**
	 * The widget the token came from does not exist. Cloudflare's.
	 */
	case InvalidWidgetId = 'invalid-widget-id';

	/**
	 * The site key is not registered with the secret. hCaptcha's.
	 */
	case SitekeySecretMismatch = 'sitekey-secret-mismatch';

	/**
	 * A test site key's token, asked about with a real secret. hCaptcha's,
	 * as its docs name it ("You have used a testing sitekey but have not
	 * used its matching secret").
	 */
	case NotUsingDummyPasscode = 'not-using-dummy-passcode';

	/**
	 * The same, as hCaptcha's siteverify actually spells it: asked about
	 * its test token with any other secret, it answers this, which its
	 * error table does not list (seen December 2026).
	 */
	case NotUsingDummySecret = 'not-using-dummy-secret';

	/**
	 * No token was sent.
	 */
	case MissingInputResponse = 'missing-input-response';

	/**
	 * The token is malformed or has expired -- usually a made-up one.
	 */
	case InvalidInputResponse = 'invalid-input-response';

	/**
	 * The token was already redeemed, or is too old. Cloudflare's and Google's.
	 */
	case TimeoutOrDuplicate = 'timeout-or-duplicate';

	/**
	 * The token is too old. hCaptcha's.
	 */
	case ExpiredInputResponse = 'expired-input-response';

	/**
	 * The token was already verified once. hCaptcha's.
	 */
	case AlreadySeenResponse = 'already-seen-response';

	/**
	 * The visitor's address was required and not sent. hCaptcha's.
	 */
	case MissingRemoteip = 'missing-remoteip';

	/**
	 * The visitor's address is not one. hCaptcha's.
	 */
	case InvalidRemoteip = 'invalid-remoteip';

	/**
	 * The request was malformed.
	 */
	case BadRequest = 'bad-request';

	/**
	 * The service failed; the request may be retried. Cloudflare's.
	 */
	case InternalError = 'internal-error';

	/**
	 * A code this library does not know.
	 */
	case Unknown = 'unknown';

	/**
	 * From the code the service sent.
	 *
	 * @param string $code One entry of `error-codes`.
	 *
	 * @return self Unknown for anything unrecognised, including our own
	 *              placeholder: a service saying "unknown" is not a code.
	 * @since 1.1.0
	 */
	public static function from_code( string $code ): self {
		$known = self::tryFrom( $code );

		return null === $known || self::Unknown === $known ? self::Unknown : $known;
	}

	/**
	 * Whether this is the site's secret key rather than the visitor's token.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function misconfigured(): bool {
		return match ( $this ) {
			self::MissingInputSecret, self::InvalidInputSecret, self::InvalidParsedSecret, self::InvalidWidgetId => true,
			default => false,
		};
	}

	/**
	 * Whether the token was real once and is now spent or too old.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function stale(): bool {
		return match ( $this ) {
			self::TimeoutOrDuplicate, self::ExpiredInputResponse, self::AlreadySeenResponse => true,
			default => false,
		};
	}
}
