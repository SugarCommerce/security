<?php
/**
 * What came of checking one bot-check token.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Models\BotCheck;

use DateTimeImmutable;
use Exception;
use SugarCommerce\Dates\Clock;
use SugarCommerce\Security\Models\Turnstile\Verification as TurnstileVerification;

/**
 * The answer to "is this token good?", and when it is not, whose fault.
 *
 * The same three kinds of refusal whichever service was asked:
 *
 *  - **The token.** Made up, spent, too old, or -- reCAPTCHA v3 -- scored
 *    too low. stale() picks out what an honest form can produce.
 *  - **The configuration.** misconfigured(): no secret key, one the
 *    service does not accept, or a test site key with a real secret.
 *  - **The service.** unavailable(): no answer, a server error, an answer
 *    that is not one.
 *
 * Whether a visitor is let through when the service is down is the
 * site's policy (BotCheck's `fail_open`), not this class's.
 *
 * @since 1.1.0
 */
final readonly class Verification {

	/**
	 * An answer.
	 *
	 * @param bool                   $success       Whether the token is good.
	 * @param Reason|null            $reason        Why not. Null when it is.
	 * @param string[]               $codes         The service's `error-codes`.
	 * @param string                 $hostname      The hostname the challenge was served on.
	 * @param string                 $action        The action the token was made for, when the service says.
	 * @param DateTimeImmutable|null $challenged_at When the challenge was solved (`challenge_ts`).
	 * @param float|null             $score         reCAPTCHA v3's score, 0.0 to 1.0. Null when there is none.
	 *
	 * @since 1.1.0
	 */
	private function __construct(
		public bool $success,
		public ?Reason $reason = null,
		public array $codes = array(),
		public string $hostname = '',
		public string $action = '',
		public ?DateTimeImmutable $challenged_at = null,
		public ?float $score = null
	) {
	}

	/**
	 * A refusal the service was never asked about, or did not answer.
	 *
	 * @param Reason $reason Why.
	 *
	 * @return self
	 * @since 1.1.0
	 */
	public static function unanswered( Reason $reason ): self {
		return new self( false, $reason );
	}

	/**
	 * From the JSON a siteverify endpoint answers with.
	 *
	 * `success`, `error-codes`, `hostname`, `action`, `challenge_ts` and
	 * `score`; anything of the wrong type is read as absent.
	 *
	 * @param array<string, mixed> $body The decoded answer.
	 *
	 * @return self
	 * @since 1.1.0
	 */
	public static function from_siteverify( array $body ): self {
		$success = true === ( $body['success'] ?? null );
		$codes   = is_array( $body['error-codes'] ?? null ) ? $body['error-codes'] : array();
		$score   = $body['score'] ?? null;

		return new self(
			$success,
			$success ? null : Reason::Rejected,
			array_values( array_filter( $codes, 'is_string' ) ),
			is_string( $body['hostname'] ?? null ) ? $body['hostname'] : '',
			is_string( $body['action'] ?? null ) ? $body['action'] : '',
			self::moment( is_string( $body['challenge_ts'] ?? null ) ? $body['challenge_ts'] : '' ),
			is_int( $score ) || is_float( $score ) ? (float) $score : null
		);
	}

	/**
	 * Turnstile's own answer, in this shape.
	 *
	 * @param TurnstileVerification $answer What Turnstile's verifier said.
	 *
	 * @return self
	 * @since 1.1.0
	 */
	public static function from_turnstile( TurnstileVerification $answer ): self {
		return new self(
			$answer->success,
			null === $answer->reason ? null : Reason::from( $answer->reason->value ),
			$answer->codes,
			$answer->hostname,
			$answer->action,
			$answer->challenged_at
		);
	}

	/**
	 * This answer, refused for a reason of the verifier's own.
	 *
	 * @param Reason $reason Why.
	 *
	 * @return self
	 * @since 1.1.0
	 */
	public function refused( Reason $reason ): self {
		return new self( false, $reason, $this->codes, $this->hostname, $this->action, $this->challenged_at, $this->score );
	}

	/**
	 * Whether the site's own secret key is what is wrong.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function misconfigured(): bool {
		if ( Reason::NoSecret === $this->reason || Reason::MismatchedKeys === $this->reason ) {
			return true;
		}

		foreach ( $this->errors() as $error ) {
			if ( $error->misconfigured() ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The error codes, named.
	 *
	 * @return ErrorCode[]
	 * @since 1.1.0
	 */
	public function errors(): array {
		return array_map( array( ErrorCode::class, 'from_code' ), $this->codes );
	}

	/**
	 * Whether the service gave an error code.
	 *
	 * @param ErrorCode $code The code.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function has( ErrorCode $code ): bool {
		return in_array( $code, $this->errors(), true );
	}

	/**
	 * Whether the service could not be asked, or could not answer.
	 *
	 * `bad-request` is not counted: a token written to make the service
	 * call the request malformed would otherwise be a way round the check.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function unavailable(): bool {
		return in_array( $this->reason, array( Reason::Unreachable, Reason::HttpError, Reason::Unreadable ), true )
			|| $this->has( ErrorCode::InternalError );
	}

	/**
	 * Whether the token was real once and is now spent or too old.
	 *
	 * @return bool
	 * @since 1.1.0
	 */
	public function stale(): bool {
		if ( Reason::Expired === $this->reason ) {
			return true;
		}

		foreach ( $this->errors() as $error ) {
			if ( $error->stale() ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Seconds since the challenge was solved.
	 *
	 * @param int|null $now Unix time to measure against. Null reads the clock.
	 *
	 * @return int|null Null when the service did not say. Never negative.
	 * @since 1.1.0
	 */
	public function age( ?int $now = null ): ?int {
		return null === $this->challenged_at ? null : max( 0, ( $now ?? Clock::time() ) - $this->challenged_at->getTimestamp() );
	}

	/**
	 * What to write down: the service's codes, or the reason when it gave none.
	 *
	 * @return string[]
	 * @since 1.1.0
	 */
	public function summary(): array {
		if ( array() !== $this->codes ) {
			return $this->codes;
		}

		return null === $this->reason ? array() : array( $this->reason->value );
	}

	/**
	 * An ISO 8601 timestamp, such as `2026-10-22T15:14:30.096Z` or
	 * `2026-10-22T15:14:30+00:00`.
	 *
	 * @param string $value The timestamp.
	 *
	 * @return DateTimeImmutable|null Null when it is not one.
	 * @since 1.1.0
	 */
	private static function moment( string $value ): ?DateTimeImmutable {
		if ( 1 !== preg_match( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})$/D', $value ) ) {
			return null;
		}

		try {
			return new DateTimeImmutable( $value );
		} catch ( Exception ) {
			return null;
		}
	}
}
