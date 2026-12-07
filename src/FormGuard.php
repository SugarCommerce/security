<?php
/**
 * Bot resistance for a public form, without a captcha.
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security;

use SugarCommerce\Dates\Clock;
use SugarCommerce\Security\Models\Tokens\Token;
use SugarCommerce\Security\Tokens\Signer;

/**
 * For the form anybody can submit — a contact form, an abuse report — where
 * a third-party captcha would send every visitor's address to somebody
 * else, and lock out the people a screen reader or a strict browser leaves
 * unable to solve one. Two cheap checks catch most of what a captcha does:
 *
 * - **A trap.** A field people never see, hidden from screen readers too,
 *   which form-filling bots complete because it is there.
 * - **A signed stamp of when the form was drawn.** A submission seconds
 *   after the page loaded is a script, not somebody typing; one a day later
 *   is a replayed page. The stamp is signed, so it cannot be backdated, and
 *   namespaced per form, so a stamp from one form is no use on another.
 *   It is kept to the millisecond, so a minimum of a second means one.
 *
 * A stamp can also be **bound** to something of the visitor's -- a basket,
 * a session -- so one collected once is no use for every request: what is
 * signed is a digest of the value, never the value, which may well be a
 * credential that has no business travelling a second time.
 *
 * Neither is a rate limit, and neither stops a person. Put the form behind
 * one as well.
 *
 * The stamp is a signed token rather than a bare HMAC: the signature is
 * checked before anything is read from it, and what is signed is
 * namespaced.
 *
 * @since 1.0.0
 */
final readonly class FormGuard {

	/**
	 * Field that carries the stamp.
	 */
	public const string STAMP = '_started';

	/**
	 * Field people never see.
	 */
	public const string TRAP = 'website';

	/**
	 * Seconds a person needs, at least, between opening a form and sending it.
	 */
	public const int MIN = 3;

	/**
	 * The claim the stamp's moment is kept in, in milliseconds.
	 */
	private const string MOMENT = 'ms';

	/**
	 * The claim a bound stamp keeps its binding's digest in.
	 */
	private const string BINDING = 'b';

	/**
	 * Seconds after which a drawn form is stale.
	 */
	public const int MAX = 86400;

	/**
	 * A guard for one form: how fast a person can fill it in, and how long
	 * it stays fresh.
	 *
	 * @since 1.0.0
	 *
	 * @param Signer      $signer Signs the stamp. `Signer::site( 'forms' )`
	 *                            needs no secret of your own.
	 * @param string      $form   Which form: letters, digits, `-`, `_`, `.`.
	 *                            A stamp drawn for one form fails on another.
	 * @param int|float   $min    Seconds a person needs at least; a fraction
	 *                            is kept to the millisecond. 0 checks only
	 *                            that the stamp is ours and not stale.
	 * @param int         $max    Seconds after which the form is stale, and
	 *                            the stamp's lifetime.
	 * @param int|null    $now    Fixed clock, for tests. Null reads the clock
	 *                            (sugarcommerce/dates' Clock, when frozen).
	 */
	public function __construct(
		private Signer $signer,
		private string $form,
		private int|float $min = self::MIN,
		private int $max = self::MAX,
		private ?int $now = null,
	) {}

	/**
	 * A stamp for a form being drawn now. Put it in a hidden field.
	 *
	 * @since 1.0.0
	 *
	 * @param string $bind What the stamp is for -- a basket's token, a
	 *                     session -- or '' for anybody. human() is handed
	 *                     the same, or it fails.
	 *
	 * @return string
	 */
	public function stamp( string $bind = '' ): string {
		$claims = array( self::MOMENT => $this->moment() );

		if ( '' !== $bind ) {
			$claims[ self::BINDING ] = $this->digest( $bind );
		}

		return $this->signer->sign( $this->ns(), $claims, max( 1, $this->max ) );
	}

	/**
	 * Whether a stamp is ours, for this form, and old enough that a person
	 * could have filled it in — but not so old the page was replayed.
	 *
	 * @since 1.0.0
	 *
	 * @param string $stamp The submitted stamp.
	 * @param string $bind  What it must have been drawn for, as given to
	 *                      stamp(): a bound stamp fails without it, and an
	 *                      unbound one fails with it.
	 *
	 * @return bool
	 */
	#[\NoDiscard( 'False means the form was sent too fast, too late, for something else, or not drawn by us.' )]
	public function human( string $stamp, string $bind = '' ): bool {
		$token = '' === $stamp ? null : $this->signer->inspect( $this->ns(), $stamp );

		if ( ! $token instanceof Token ) {
			return false;
		}

		// A stamp drawn before the moment was kept to the millisecond says
		// it in seconds.
		$drawn = match ( true ) {
			$token->has( self::MOMENT ) => $token->int( self::MOMENT ),
			$token->has( 't' )          => $token->int( 't' ) * 1000,
			default                     => null,
		};

		if ( null === $drawn || ! hash_equals( '' === $bind ? '' : $this->digest( $bind ), (string) $token->get( self::BINDING, '' ) ) ) {
			return false;
		}

		// Never less than nothing: rounding to the millisecond can put the
		// stamp a fraction ahead of now.
		$age = max( 0, $this->moment() - $drawn ) / 1000;

		return $age >= $this->min && $age < $this->max;
	}

	/**
	 * Whether the trap was filled in.
	 *
	 * Answer a trapped submission as if it worked: a bot told it failed
	 * learns which field gave it away.
	 *
	 * @since 1.0.0
	 *
	 * @param string $value The trap field's value.
	 *
	 * @return bool
	 */
	#[\NoDiscard( 'True means a bot sent this.' )]
	public static function trapped( string $value ): bool {
		return '' !== trim( $value );
	}

	/**
	 * The namespace this form's stamps are signed under.
	 *
	 * @since 1.0.0
	 *
	 * @return string
	 */
	private function ns(): string {
		return 'form-guard.' . $this->form;
	}

	/**
	 * What a stamp keeps of what it is bound to.
	 *
	 * @since 1.0.0
	 *
	 * @param string $bind The value.
	 *
	 * @return string 32 hex characters.
	 */
	private function digest( string $bind ): string {
		return substr( hash( 'sha256', $this->ns() . '|' . $bind ), 0, 32 );
	}

	/**
	 * Now, in milliseconds.
	 *
	 * The fixed clock or a frozen Clock is whole seconds; otherwise the
	 * real time, to the millisecond, which is what a minimum of a second
	 * needs.
	 *
	 * @since 1.0.0
	 *
	 * @return int
	 */
	private function moment(): int {
		if ( null !== $this->now ) {
			return $this->now * 1000;
		}

		return ( new Clock() )->is_frozen() ? Clock::time() * 1000 : (int) round( microtime( true ) * 1000 );
	}
}
