<?php
/**
 * What a good answer has to show.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

use SugarCommerce\Security\Models\BotCheck\Reason;
use SugarCommerce\Security\Models\BotCheck\Verification;

/**
 * The things a siteverify endpoint reports and does not enforce.
 *
 * Every one of the three services will say yes to a good token made on
 * any page that carries the site key, for any form, at any score. Which
 * hostnames, which action, how recent and -- for reCAPTCHA v3 -- what
 * score are the site's to check, and this is what it checks them against:
 *
 *  - **hostnames**: given, a token made anywhere else is refused, and so
 *    is an answer that leaves the hostname out.
 *  - **action**: given, a token made for another form is refused, and so
 *    is one whose answer has no action (a widget drawn without one).
 *  - **min_score**: given, a reCAPTCHA v3 score under it is refused, and
 *    so is an answer with no score (a v2 token sent to a v3 form).
 *  - **max_age**: given, a challenge solved longer ago is refused.
 *
 * `site_key` is sent to hCaptcha, which refuses a token from another
 * site key itself. `timeout` is how long the service is waited for.
 *
 *     $expect = new Expect( array( 'shop.example.com' ), 'checkout', 0.5 );
 *
 * @since 1.1.0
 */
final readonly class Expect {

	/**
	 * Lower-cased hostnames a token may come from. Empty for any.
	 *
	 * @var string[]
	 */
	public array $hostnames;

	/**
	 * What a good answer has to show.
	 *
	 * @param string[]   $hostnames Hostnames a token may come from. Empty for any.
	 * @param string     $action    The action a token must carry. '' for none.
	 * @param float|null $min_score The lowest reCAPTCHA v3 score let through. Null for no score.
	 * @param string     $site_key  The site key the token must be for, where the service checks it.
	 * @param int        $timeout   Seconds to wait for the service. At least one.
	 * @param int        $max_age   Seconds since the challenge was solved. 0 for the service's own limit.
	 * @param int|null   $now       A fixed clock, for tests.
	 *
	 * @since 1.1.0
	 */
	public function __construct(
		array $hostnames = array(),
		public string $action = '',
		public ?float $min_score = null,
		public string $site_key = '',
		public int $timeout = Siteverify::TIMEOUT,
		public int $max_age = 0,
		public ?int $now = null
	) {
		$this->hostnames = array_values(
			array_unique(
				array_filter(
					array_map( static fn( $host ): string => strtolower( trim( (string) $host ) ), $hostnames ),
					static fn( string $host ): bool => '' !== $host
				)
			)
		);
	}

	/**
	 * Refuse an accepted token that is not for this site, form, moment or score.
	 *
	 * @param Verification $answer         What the service said.
	 * @param bool         $check_hostname False to leave the hostname to the service.
	 *
	 * @return Verification
	 * @since 1.1.0
	 */
	public function hold( Verification $answer, bool $check_hostname = true ): Verification {
		if ( ! $answer->success ) {
			return $answer;
		}

		if ( $check_hostname && array() !== $this->hostnames && ! in_array( strtolower( $answer->hostname ), $this->hostnames, true ) ) {
			return $answer->refused( Reason::WrongHostname );
		}

		if ( '' !== $this->action && $answer->action !== $this->action ) {
			return $answer->refused( Reason::WrongAction );
		}

		if ( null !== $this->min_score && ( null === $answer->score || $answer->score < $this->min_score ) ) {
			return $answer->refused( Reason::LowScore );
		}

		if ( $this->max_age > 0 && ( $answer->age( $this->now ) ?? PHP_INT_MAX ) > $this->max_age ) {
			return $answer->refused( Reason::Expired );
		}

		return $answer;
	}
}
