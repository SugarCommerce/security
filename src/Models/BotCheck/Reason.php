<?php
/**
 * Why a bot-check token was not accepted.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Models\BotCheck;

/**
 * Every refusal has exactly one, whichever service was asked.
 *
 * The same values as Turnstile's own {@see \SugarCommerce\Security\Models\Turnstile\Reason},
 * and three more: a reCAPTCHA v3 score under the site's threshold, a
 * token whose service answered about another site key, and a test site
 * key saved with a real secret. The values are
 * what is written to a log and what the `_failed` action passes when the
 * service gave no code, so they never change.
 *
 * @since 1.1.0
 */
enum Reason: string {

	/**
	 * There is no secret key, so nothing can be verified.
	 */
	case NoSecret = 'no_secret';

	/**
	 * The form came back without a token.
	 */
	case NoToken = 'no_token';

	/**
	 * The token is longer than the service ever issues.
	 */
	case TokenTooLong = 'token_too_long';

	/**
	 * The service could not be reached, or did not answer in time.
	 */
	case Unreachable = 'unreachable';

	/**
	 * The service answered with a server error, or anything else that is
	 * neither 200 nor a 4xx.
	 */
	case HttpError = 'http_error';

	/**
	 * The answer was not the JSON siteverify sends.
	 */
	case Unreadable = 'unreadable';

	/**
	 * The service said no; see the error codes. A 4xx answer is one too:
	 * the request it refused carried the visitor's token.
	 */
	case Rejected = 'rejected';

	/**
	 * The service said yes, for a token issued on another hostname.
	 */
	case WrongHostname = 'wrong_hostname';

	/**
	 * The service said yes, for a token issued to another form's action.
	 */
	case WrongAction = 'wrong_action';

	/**
	 * The service said yes, for a challenge solved longer ago than allowed.
	 */
	case Expired = 'expired';

	/**
	 * reCAPTCHA v3 said yes, with a score under the site's threshold, or
	 * with no score at all.
	 */
	case LowScore = 'low_score';

	/**
	 * The service said yes, for a token made with another site key.
	 */
	case WrongSiteKey = 'wrong_site_key';

	/**
	 * The site key is one of the service's test keys and the secret is not
	 * the test secret: every token its widget makes is refused, so nothing
	 * was asked. The site's keys, not the visitor's token.
	 */
	case MismatchedKeys = 'mismatched_keys';
}
