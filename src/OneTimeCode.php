<?php
/**
 * A short numeric code sent to somebody to prove they can read it there.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security;

use InvalidArgumentException;
use SugarCommerce\Dates\Clock;
use SugarCommerce\Security\Models\OneTimeCode\Issued;
use SugarCommerce\Security\Models\OneTimeCode\Outcome;
use SugarCommerce\Security\Models\OneTimeCode\Result;
use SugarCommerce\Security\OneTimeCode\Store;
use SugarCommerce\Security\RateLimit\Limiter;
use SensitiveParameter;

/**
 * Class OneTimeCode
 *
 * The six digits emailed to confirm an address, or texted as a second
 * factor: proof that whoever is typing can read what was sent there.
 * Sending it is the caller's job; this makes it, keeps it and checks it.
 *
 *   $codes  = new OneTimeCode( $limiter, new OneTimeCode\Transients( 'myplugin_code_' ) );
 *   $issued = $codes->issue( (string) $user_id, $email );
 *
 *   if ( $issued->ok() ) {
 *       wp_mail( $email, 'Your code', $issued->code );
 *   }
 *
 *   $result = $codes->verify( (string) $user_id, $email, $typed );
 *
 * Six digits is a million codes, which is not many, so what makes one
 * safe is everything around it:
 *
 *   - **Kept only as a keyed hash**, so the store -- a transient, user
 *     meta -- holds nothing a database dump could type in.
 *   - **Bound to a slot and a subject.** The slot is where it is kept (a
 *     basket, a user); the subject is who it was sent to (an address).
 *     Both are in the hash, so a code made for one never checks out for
 *     the other, even where two share a store.
 *   - **A few guesses each**, counted by the rate limiter before the
 *     comparison, so five guesses sent at once are five and the sixth is
 *     refused even when right. The count is per code: a new code starts
 *     again.
 *   - **A few sends each**, per subject, so the form cannot be used to
 *     flood somebody's inbox.
 *   - **A day's worth, per subject, and no more.** The limits step back:
 *     five guesses a code, three codes in ten minutes, then ten codes
 *     and twenty wrong guesses a day for one subject, whatever slot or
 *     code they were at. So asking for code after code buys a guesser
 *     twenty tries a day at an address, not twenty an hour, and the
 *     address's owner is not mailed more than ten codes a day.
 *   - **Ten minutes**, then it is gone. Used, it is gone at once.
 *   - **Compared in constant time.**
 *
 * The limiter is required, and both limits refuse when it cannot count: a
 * code without a tries limit is a million guesses away from anybody's
 * account.
 *
 * **Not saying who is real.** A form that sends a code only to addresses
 * it knows tells a stranger which addresses it knows, unless the answer
 * is the same either way. `issue( …, decoy: true )` does all the same
 * work -- counts the send, makes a code, keeps its hash -- for a subject
 * nothing will be sent to, and that code is `Wrong` whatever is typed.
 *
 * @since 1.0.0
 */
final readonly class OneTimeCode {

	/**
	 * The daily limits' window, in seconds.
	 *
	 * @since 1.0.0
	 */
	private const DAY = 86400;

	/**
	 * A code keeper.
	 *
	 * @since 1.0.0
	 *
	 * @param Limiter     $limiter  Counts sends and guesses.
	 * @param Store       $store    Keeps each slot's record.
	 * @param string|null $secret   What codes are hashed with. Null derives
	 *                              a key from the site's salts for this
	 *                              name ({@see Keys::derive()}); changing
	 *                              it voids the codes waiting.
	 * @param string      $name     What these codes are for: `code`,
	 *                              `login`. Names the limiter's counters
	 *                              (`{name}_send:{subject}`,
	 *                              `{name}_try:{slot}:{issued}`) and the
	 *                              derived key, so two kinds of code on one
	 *                              limiter count apart.
	 * @param int         $lifetime Seconds a code lasts. Also the send
	 *                              limit's window.
	 * @param int         $tries    Guesses one code gets.
	 * @param int         $sends    Codes one subject can be sent in a
	 *                              lifetime.
	 * @param int         $daily    Codes one subject can be sent in a day.
	 * @param int         $misses   Wrong guesses at one subject's codes
	 *                              in a day, whichever code.
	 * @param int         $digits   Code length, 6 to 10.
	 *
	 * @throws InvalidArgumentException When a limit is below one, the
	 *                                  digits are out of range, or the
	 *                                  name is empty.
	 */
	public function __construct(
		private Limiter $limiter,
		private Store $store,
		#[SensitiveParameter]
		private ?string $secret = null,
		private string $name = 'code',
		private int $lifetime = 600,
		private int $tries = 5,
		private int $sends = 3,
		private int $digits = 6,
		private int $daily = 10,
		private int $misses = 20,
	) {
		if ( '' === trim( $name ) ) {
			throw new InvalidArgumentException( 'One-time codes need a name, so their counters are their own.' );
		}

		// Nought is "no limit" to the limiter, which for guesses at six
		// digits is no protection at all.
		if ( $lifetime < 1 || $tries < 1 || $sends < 1 || $daily < 1 || $misses < 1 ) {
			throw new InvalidArgumentException( 'A one-time code needs a lifetime, a tries limit and send and guess limits of at least one.' );
		}

		if ( $digits < 6 || $digits > 10 ) {
			throw new InvalidArgumentException( 'One-time code digits must be between 6 and 10.' );
		}

		if ( null !== $secret && strlen( $secret ) < 32 ) {
			throw new InvalidArgumentException( 'A one-time code secret must be at least 32 bytes.' );
		}
	}

	/**
	 * Keep the secret out of `var_dump()` and `print_r()`.
	 *
	 * @since 1.0.0
	 *
	 * @return array<string, mixed>
	 */
	public function __debugInfo(): array {
		return array(
			'store'    => $this->store,
			'secret'   => null === $this->secret ? null : '[redacted]',
			'name'     => $this->name,
			'lifetime' => $this->lifetime,
			'tries'    => $this->tries,
			'sends'    => $this->sends,
			'digits'   => $this->digits,
			'daily'    => $this->daily,
			'misses'   => $this->misses,
		);
	}

	/**
	 * Make a code for a slot, replacing any waiting there.
	 *
	 * The send is counted first, against the subject, whoever the subject
	 * is. A new code starts its guesses again, since they are counted
	 * under the moment it was made.
	 *
	 * @since 1.0.0
	 *
	 * @param string               $slot    Where it is kept: a basket's id,
	 *                                      a user's. Short.
	 * @param string               $subject Who it is sent to: an address,
	 *                                      normalised the way the caller
	 *                                      compares addresses.
	 * @param array<string, mixed> $data    Kept with it and handed back
	 *                                      when it is accepted: a customer
	 *                                      id, say.
	 * @param bool                 $decoy   Do the same work for a subject
	 *                                      nothing will be sent to; the
	 *                                      code is never accepted.
	 *
	 * @return Issued The code to send (not for a decoy), or why none was
	 *                made.
	 *
	 * @throws InvalidArgumentException When the slot or subject is empty.
	 * @throws \Random\RandomException  When the CSPRNG is unavailable.
	 */
	public function issue( string $slot, string $subject, array $data = array(), bool $decoy = false ): Issued {
		self::named( $slot, $subject );

		$limit = $this->limiter->hit( $this->name . '_send:' . $subject, $this->sends, $this->lifetime, fail_open: false );

		if ( $limit->denied() ) {
			return new Issued( '', 0, $this->lifetime, $limit );
		}

		// The day's, counted only for a send the short window let through,
		// so a burst refused there does not use up tomorrow's patience.
		$day = $this->limiter->hit( $this->name . '_day:' . $subject, $this->daily, self::DAY, fail_open: false );

		if ( $day->denied() ) {
			return new Issued( '', 0, $this->lifetime, $day );
		}

		$code   = str_pad( (string) random_int( 0, ( 10 ** $this->digits ) - 1 ), $this->digits, '0', STR_PAD_LEFT );
		$issued = Clock::time();
		$record = array(
			'hash'    => $this->hash( $code, $slot, $subject ),
			'issued'  => $issued,
			'expires' => $issued + $this->lifetime,
			'decoy'   => $decoy,
			'data'    => $data,
		);

		if ( ! $this->store->put( $slot, $record, $this->lifetime ) ) {
			return new Issued( '', 0, $this->lifetime, $limit );
		}

		return new Issued( $code, $issued + $this->lifetime, $this->lifetime, $limit );
	}

	/**
	 * Check a code somebody typed.
	 *
	 * Anything that is not a digit is ignored, so `123 456` and `123-456`
	 * are `123456`. The guess is counted before it is compared; a right
	 * code is used up.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slot    Where it was kept.
	 * @param string $subject Who it was sent to, as at issue().
	 * @param string $code    What was typed.
	 *
	 * @return Result
	 *
	 * @throws InvalidArgumentException When the slot or subject is empty.
	 */
	#[\NoDiscard( 'An unchecked code checks nothing.' )]
	public function verify( string $slot, string $subject, #[SensitiveParameter] string $code ): Result {
		self::named( $slot, $subject );

		$record = $this->store->get( $slot );

		if ( null === $record || ! is_string( $record['hash'] ?? null ) || (int) ( $record['expires'] ?? 0 ) < Clock::time() ) {
			return new Result( Outcome::Expired );
		}

		$issued = (int) ( $record['issued'] ?? 0 );

		if ( $this->limiter->hit( $this->name . '_try:' . $slot . ':' . $issued, $this->tries, $this->lifetime * 2, fail_open: false )->denied() ) {
			return new Result( Outcome::Spent );
		}

		// The subject's wrong guesses today, at any of its codes: a new code
		// starts its own five again, but not these.
		$missed = $this->name . '_miss:' . $subject;

		if ( $this->limiter->check( $missed, $this->misses, self::DAY )->denied() ) {
			return new Result( Outcome::Spent );
		}

		// Hashed and compared whatever was typed, so a guess of the wrong
		// length takes as long as any other.
		$code  = (string) preg_replace( '/\D+/', '', $code );
		$right = hash_equals( $record['hash'], $this->hash( $code, $slot, $subject ) );

		if ( ! $right || strlen( $code ) !== $this->digits || ! empty( $record['decoy'] ) ) {
			$this->limiter->hit( $missed, $this->misses, self::DAY, fail_open: false );

			return new Result( Outcome::Wrong );
		}

		$this->store->forget( $slot );

		return new Result( Outcome::Accepted, is_array( $record['data'] ?? null ) ? $record['data'] : array(), $issued );
	}

	/**
	 * Drop a slot's code, unused.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slot Where it was kept.
	 *
	 * @return void
	 */
	public function forget( string $slot ): void {
		$this->store->forget( $slot );
	}

	/**
	 * A code as it is kept: keyed, and bound to its slot and subject.
	 *
	 * The name goes in too, so a caller's own secret shared by two kinds
	 * of code still keeps them apart.
	 *
	 * @since 1.0.0
	 *
	 * @param string $code    The digits.
	 * @param string $slot    Where it is kept.
	 * @param string $subject Who it was sent to.
	 *
	 * @return string 64 hexadecimal characters.
	 *
	 * @throws \RuntimeException When there is no secret and the site has no
	 *                           usable salt.
	 */
	private function hash( #[SensitiveParameter] string $code, string $slot, string $subject ): string {
		$key  = $this->secret ?? Keys::derive( 'one-time-code/' . $this->name );
		$data = implode( "\0", array( $this->name, $slot, $subject, $code ) );

		return hash_hmac( 'sha256', $data, $key );
	}

	/**
	 * Refuse an empty slot or subject.
	 *
	 * An empty subject would put every sender on one send counter, and an
	 * empty slot every code in one place.
	 *
	 * @since 1.0.0
	 *
	 * @param string $slot    Where it is kept.
	 * @param string $subject Who it was sent to.
	 *
	 * @return void
	 *
	 * @throws InvalidArgumentException When either is empty.
	 */
	private static function named( string $slot, string $subject ): void {
		if ( '' === trim( $slot ) || '' === trim( $subject ) ) {
			throw new InvalidArgumentException( 'A one-time code needs a slot to be kept in and a subject it is sent to.' );
		}
	}
}
