<?php
/**
 * hCaptcha: asking hCaptcha, and holding its answer to the site.
 *
 * @package SugarCommerce\Security
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests\BotCheck;

use PHPUnit\Framework\TestCase;
use SugarCommerce\Security\BotCheck\BotCheck;
use SugarCommerce\Security\BotCheck\Expect;
use SugarCommerce\Security\BotCheck\PrivacyText;
use SugarCommerce\Security\BotCheck\Providers\Hcaptcha;
use SugarCommerce\Security\Models\BotCheck\ErrorCode;
use SugarCommerce\Security\Models\BotCheck\Reason;
use WP_Error;

final class HcaptchaTest extends TestCase {

	private const SECRET = '0x1234567890abcdef1234567890abcdef12345678';

	private const SITE = '2b3c4d5e-1111-2222-3333-444455556666';

	private const HOST = 'shop.example.com';

	protected function setUp(): void {
		ts_reset();
	}

	private function verify( string $token = 'tok', string $secret = self::SECRET ) {
		return ( new Hcaptcha() )->verify( $secret, $token, '2001:db8::1', new Expect( array( self::HOST ), '', null, self::SITE ) );
	}

	private function check( array $config = array() ): BotCheck {
		return new BotCheck(
			array_merge(
				array(
					'id'         => 'demo',
					'provider'   => 'hcaptcha',
					'site_key'   => self::SITE,
					'secret_key' => self::SECRET,
					'places'     => array( 'signup' => 'Sign-up' ),
				),
				$config
			)
		);
	}

	public function test_it_posts_the_site_key_with_the_token_to_hcaptchas_siteverify(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => self::HOST,
		) );

		$this->verify();

		[ $url, $args ] = $GLOBALS['ts_requests'][0];

		$this->assertSame( 'https://api.hcaptcha.com/siteverify', $url );
		$this->assertSame(
			array(
				'secret'   => self::SECRET,
				'response' => 'tok',
				'remoteip' => '2001:db8::1',
				'sitekey'  => self::SITE,
			),
			$args['body']
		);
		$this->assertSame( 0, $args['redirection'] );
		$this->assertGreaterThanOrEqual( 1, $args['timeout'] );
	}

	public function test_a_good_token_passes_and_one_from_another_hostname_does_not(): void {
		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => true,
				'hostname' => self::HOST,
				'challenge_ts' => '2026-12-01T10:00:00.000000Z',
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => 'evil.example',
			) ),
			ts_answer( array( 'success' => true ) ),
		);

		$this->assertTrue( $this->verify()->success );
		$this->assertSame( Reason::WrongHostname, $this->verify()->reason );
		$this->assertSame( Reason::WrongHostname, $this->verify()->reason, 'No hostname at all is refused.' );
	}

	public function test_a_hostname_hcaptcha_did_not_have_is_left_to_the_site_key(): void {
		// "not-provided" under high traffic; hCaptcha has already held the
		// token to the site key it was sent.
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => 'not-provided',
		) );

		$this->assertTrue( $this->verify()->success );
	}

	public function test_failure_codes_are_read_for_whose_fault_they_are(): void {
		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'invalid-input-response' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'expired-input-response' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'already-seen-response' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'invalid-input-secret' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'sitekey-secret-mismatch' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'not-using-dummy-passcode' ),
			) ),
		);

		$fake     = $this->verify();
		$expired  = $this->verify();
		$seen     = $this->verify();
		$secret   = $this->verify();
		$mismatch = $this->verify();
		$dummy    = $this->verify();

		$this->assertFalse( $fake->misconfigured() || $fake->stale() || $fake->unavailable() );
		$this->assertTrue( $expired->stale() );
		$this->assertTrue( $seen->stale() );
		$this->assertTrue( $secret->misconfigured() );

		// A token made on another site key is the visitor's choice: were it
		// the site's fault, a site that fails open would let it through.
		$this->assertFalse( $mismatch->misconfigured() );
		$this->assertTrue( $mismatch->has( ErrorCode::SitekeySecretMismatch ) );
		$this->assertFalse( $dummy->misconfigured() );
	}

	/**
	 * hCaptcha's docs name `not-using-dummy-passcode`; its siteverify
	 * answers `not-using-dummy-secret`. Either is a test token sent to a
	 * site with real keys -- a visitor can send one -- so neither is the
	 * site's fault.
	 */
	public function test_both_spellings_of_a_test_token_with_a_real_secret_are_the_tokens_fault(): void {
		foreach ( array( 'not-using-dummy-passcode', 'not-using-dummy-secret' ) as $code ) {
			$GLOBALS['ts_responses'][] = ts_answer( array(
				'success' => false,
				'hostname' => 'dummy-key-pass',
				'error-codes' => array( $code ),
			) );

			$answer = $this->verify( '10000000-aaaa-bbbb-cccc-000000000001' );

			$this->assertNotSame( ErrorCode::Unknown, $answer->errors()[0], $code );
			$this->assertSame( Reason::Rejected, $answer->reason, $code );
			$this->assertFalse( $answer->misconfigured() || $answer->stale() || $answer->unavailable(), $code );
		}

		$this->assertSame( ErrorCode::NotUsingDummySecret, ErrorCode::from_code( 'not-using-dummy-secret' ) );
	}

	/**
	 * A test site key saved with a real secret can only ever be refused
	 * ("You have used a testing sitekey but have not used its matching
	 * secret"): the site's keys, reported as such, and nothing is asked.
	 * Every one of hCaptcha's three test site keys counts; with the test
	 * secret, the test site keys are asked about as usual.
	 */
	public function test_a_test_site_key_with_a_real_secret_is_the_sites_keys(): void {
		foreach ( Hcaptcha::TEST_SITE_KEYS as $site ) {
			$answer = ( new Hcaptcha() )->verify( self::SECRET, 'tok', '', new Expect( array( self::HOST ), '', null, $site ) );

			$this->assertSame( Reason::MismatchedKeys, $answer->reason, $site );
			$this->assertTrue( $answer->misconfigured(), $site );
			$this->assertTrue( Hcaptcha::is_test_site_key( $site ) );
		}

		$this->assertSame( array(), $GLOBALS['ts_requests'] );
		$this->assertFalse( Hcaptcha::is_test_site_key( self::SITE ) );

		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => 'dummy-key-pass',
		) );

		$this->assertTrue( ( new Hcaptcha() )->verify( Hcaptcha::TEST_SECRET, '10000000-aaaa-bbbb-cccc-000000000001', '', new Expect( array( self::HOST ), '', null, Hcaptcha::TEST_SITE_KEY ) )->success );
	}

	public function test_no_answer_and_a_server_error_are_hcaptcha_unavailable_and_a_4xx_is_not(): void {
		$GLOBALS['ts_responses'] = array(
			new WP_Error( 'http_request_failed', 'Could not resolve host' ),
			array(
				'response' => array( 'code' => 500 ),
				'body' => '',
			),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'bad-request' ),
			), 400 ),
		);

		$this->assertSame( Reason::Unreachable, $this->verify()->reason );
		$this->assertTrue( $this->verify()->unavailable() );

		$refused = $this->verify();

		$this->assertSame( Reason::Rejected, $refused->reason );
		$this->assertFalse( $refused->unavailable() );
		$this->assertSame( array( 'bad-request' ), $refused->codes );
	}

	public function test_the_test_secret_is_not_held_to_anything(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => 'dummy-key-pass',
		) );

		$this->assertTrue( $this->verify( 'tok', Hcaptcha::TEST_SECRET )->success );
	}

	public function test_the_widget_is_a_box_drawn_explicitly(): void {
		$check  = $this->check( array( 'theme' => 'purple' ) );
		$config = $check->widget()->config( 'signup' );

		$this->assertSame( array( 'hcaptcha', 'checkbox' ), array( $config['provider'], $config['mode'] ) );
		$this->assertSame( array(
			'sitekey' => self::SITE,
			'theme' => 'auto',
			'size' => 'normal',
		), $config['params'] );
		$this->assertSame( 'invisible', $this->check( array( 'widget' => array( 'size' => 'invisible' ) ) )->widget()->config( 'signup' )['mode'] );

		$check->widget()->slot( 'signup' );

		$this->assertSame( 'https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off', $GLOBALS['ts_enqueued']['scripts']['demo-bot-check-api'][0] );
	}

	public function test_a_site_key_is_a_uuid(): void {
		$this->assertTrue( ( new Hcaptcha() )->site_key_looks_right( self::SITE ) );
		$this->assertTrue( ( new Hcaptcha() )->site_key_looks_right( Hcaptcha::TEST_SITE_KEY ) );
		$this->assertFalse( ( new Hcaptcha() )->site_key_looks_right( '0x4AAAAAAAsitekey' ) );
	}

	public function test_it_speaks_of_hcaptcha_and_offers_its_policy_and_terms(): void {
		$check   = $this->check();
		$privacy = ( new PrivacyText( $check ) )->content();

		$this->assertSame( 'hCaptcha', $check->message( 'health_title' ) );
		$this->assertStringContainsString( 'your hCaptcha dashboard', $check->message( 'test_refused' ) );
		$this->assertStringContainsString( 'href="https://www.hcaptcha.com/privacy"', $privacy );
		$this->assertStringContainsString( 'href="https://www.hcaptcha.com/terms"', $privacy );
	}
}
