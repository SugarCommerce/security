<?php
/**
 * Google reCAPTCHA: asking Google, and holding its answer to the site.
 *
 * @package SugarCommerce\Security
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests\BotCheck;

use PHPUnit\Framework\TestCase;
use SugarCommerce\Security\BotCheck\BotCheck;
use SugarCommerce\Security\BotCheck\Expect;
use SugarCommerce\Security\BotCheck\Providers\Recaptcha;
use SugarCommerce\Security\Models\BotCheck\Reason;
use WP_Error;

final class RecaptchaTest extends TestCase {

	private const SECRET = '6Lc_real_secret_key_000000000000000000000';

	private const HOST = 'shop.example.com';

	protected function setUp(): void {
		ts_reset();
	}

	private function verify( string $token = 'tok', ?Expect $expect = null, string $secret = self::SECRET ) {
		return ( new Recaptcha() )->verify( $secret, $token, '203.0.113.9', $expect ?? new Expect( array( self::HOST ) ) );
	}

	private function check( array $config = array() ): BotCheck {
		return new BotCheck(
			array_merge(
				array(
					'id'         => 'demo',
					'provider'   => 'recaptcha',
					'site_key'   => '6Lc_real_site_key_00000000000000000000000',
					'secret_key' => self::SECRET,
					'places'     => array( 'sign-up' => 'Sign-up' ),
				),
				$config
			)
		);
	}

	/* ─── The request ─────────────────────────────────────────────── */

	public function test_it_posts_secret_response_and_remoteip_to_googles_siteverify(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => self::HOST,
		) );

		$this->verify( 'tok', new Expect( array( self::HOST ), '', null, 'site', 7 ) );

		[ $url, $args ] = $GLOBALS['ts_requests'][0];

		$this->assertSame( 'https://www.google.com/recaptcha/api/siteverify', $url );
		$this->assertSame( Recaptcha::ENDPOINT, $url );
		$this->assertSame(
			array(
				'secret'   => self::SECRET,
				'response' => 'tok',
				'remoteip' => '203.0.113.9',
			),
			$args['body'],
			'Google takes three parameters; the site key is not one of them.'
		);
		$this->assertSame( 7, $args['timeout'] );
		$this->assertSame( 0, $args['redirection'] );
	}

	public function test_nothing_is_sent_without_a_secret_or_a_token(): void {
		$this->assertSame( Reason::NoSecret, $this->verify( 'tok', null, '' )->reason );
		$this->assertSame( Reason::NoToken, $this->verify( '' )->reason );
		$this->assertSame( Reason::TokenTooLong, $this->verify( str_repeat( 'a', 16385 ) )->reason );
		$this->assertSame( array(), $GLOBALS['ts_requests'] );
	}

	/* ─── v2 ──────────────────────────────────────────────────────── */

	public function test_a_good_v2_token_from_the_sites_hostname_passes(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => 'Shop.Example.com',
			'challenge_ts' => '2026-12-01T10:00:00Z',
		) );

		$answer = $this->verify();

		$this->assertTrue( $answer->success );
		$this->assertNull( $answer->reason );
	}

	public function test_a_token_from_another_hostname_or_none_is_refused(): void {
		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => true,
				'hostname' => 'evil.example',
			) ),
			ts_answer( array( 'success' => true ) ),
		);

		$this->assertSame( Reason::WrongHostname, $this->verify()->reason );
		$this->assertSame( Reason::WrongHostname, $this->verify()->reason, 'An answer without a hostname cannot be shown to be ours.' );
	}

	public function test_failure_codes_are_read_for_whose_fault_they_are(): void {
		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'invalid-input-response' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'invalid-input-secret' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'timeout-or-duplicate' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'bad-request' ),
			) ),
		);

		$fake   = $this->verify();
		$secret = $this->verify();
		$spent  = $this->verify();
		$bad    = $this->verify();

		$this->assertSame( Reason::Rejected, $fake->reason );
		$this->assertFalse( $fake->misconfigured() || $fake->unavailable() || $fake->stale() );
		$this->assertTrue( $secret->misconfigured() );
		$this->assertTrue( $spent->stale() );
		$this->assertFalse( $bad->unavailable(), 'A request a visitor can make malformed is not Google being down.' );
		$this->assertSame( array( 'bad-request' ), $bad->summary() );
	}

	public function test_no_answer_and_a_server_error_are_google_unavailable_and_a_4xx_is_not(): void {
		$GLOBALS['ts_responses'] = array(
			new WP_Error( 'http_request_failed', 'cURL error 28: timed out' ),
			array(
				'response' => array( 'code' => 503 ),
				'body' => '',
			),
			array(
				'response' => array( 'code' => 200 ),
				'body' => '<html>',
			),
			array(
				'response' => array( 'code' => 429 ),
				'body' => '',
			),
		);

		$this->assertSame( Reason::Unreachable, $this->verify()->reason );
		$this->assertSame( Reason::HttpError, $this->verify()->reason );
		$this->assertTrue( $this->verify()->unavailable() );

		$busy = $this->verify();

		$this->assertSame( Reason::Rejected, $busy->reason );
		$this->assertFalse( $busy->unavailable() );
	}

	public function test_googles_test_secret_is_not_held_to_anything(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => 'testkey.google.com',
		) );

		$this->assertTrue( $this->verify( 'tok', null, Recaptcha::TEST_SECRET )->success );
		$this->assertTrue( ( new Recaptcha() )->is_test_secret( Recaptcha::TEST_SECRET ) );
		$this->assertFalse( ( new Recaptcha() )->is_test_secret( self::SECRET ) );
	}

	/* ─── v3 ──────────────────────────────────────────────────────── */

	public function test_v3_holds_the_action_and_the_score(): void {
		$v3 = new Expect( array( self::HOST ), 'sign_up', 0.5 );

		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => true,
				'hostname' => self::HOST,
				'action' => 'sign_up',
				'score' => 0.9,
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => self::HOST,
				'action' => 'sign_up',
				'score' => 0.5,
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => self::HOST,
				'action' => 'sign_up',
				'score' => 0.3,
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => self::HOST,
				'action' => 'login',
				'score' => 0.9,
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => self::HOST,
				'action' => 'sign_up',
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => self::HOST,
				'score' => 0.9,
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => 'evil.example',
				'action' => 'sign_up',
				'score' => 0.9,
			) ),
		);

		$this->assertTrue( $this->verify( 'tok', $v3 )->success );
		$this->assertTrue( $this->verify( 'tok', $v3 )->success, 'The threshold itself passes.' );
		$this->assertSame( Reason::LowScore, $this->verify( 'tok', $v3 )->reason );
		$this->assertSame( Reason::WrongAction, $this->verify( 'tok', $v3 )->reason );
		$this->assertSame( Reason::LowScore, $this->verify( 'tok', $v3 )->reason, 'No score is a v2 token: refused on a v3 form.' );
		$this->assertSame( Reason::WrongAction, $this->verify( 'tok', $v3 )->reason, 'No action cannot be shown to be this form.' );
		$this->assertSame( Reason::WrongHostname, $this->verify( 'tok', $v3 )->reason );
	}

	public function test_a_low_score_is_neither_googles_fault_nor_the_sites(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => self::HOST,
			'action' => 'a',
			'score' => 0.1,
		) );

		$answer = $this->verify( 'tok', new Expect( array( self::HOST ), 'a', 0.5 ) );

		$this->assertFalse( $answer->success );
		$this->assertFalse( $answer->misconfigured() );
		$this->assertFalse( $answer->unavailable(), 'A fail-open site must not let a bot through on its score.' );
		$this->assertSame( 0.1, $answer->score );
		$this->assertSame( array( 'low_score' ), $answer->summary() );
	}

	public function test_what_a_bot_check_expects_follows_the_version(): void {
		$recaptcha = new Recaptcha();

		$this->assertSame( array(
			'action' => '',
			'min_score' => null,
		), $recaptcha->expects( $this->check(), 'sign-up' ) );
		$this->assertSame( array(
			'action' => '',
			'min_score' => null,
		), $recaptcha->expects( $this->check( array( 'recaptcha_version' => 'v2_invisible' ) ), 'sign-up' ) );
		$this->assertSame(
			array(
				'action' => 'sign_up',
				'min_score' => 0.7,
			),
			$recaptcha->expects( $this->check( array(
				'recaptcha_version' => 'v3',
				'recaptcha_threshold' => static fn(): string => '0.7',
			) ), 'Sign-Up' ),
			'A v3 action is letters, digits, slashes and underscores.'
		);
		$this->assertSame( 1.0, Recaptcha::threshold( $this->check( array( 'recaptcha_threshold' => 4 ) ) ) );
		$this->assertSame( 0.0, Recaptcha::threshold( $this->check( array( 'recaptcha_threshold' => -1 ) ) ) );
		$this->assertSame( 0.5, Recaptcha::threshold( $this->check( array( 'recaptcha_threshold' => 'high' ) ) ) );
		$this->assertSame( 'v2_checkbox', Recaptcha::version( $this->check( array( 'recaptcha_version' => 'v4' ) ) ) );
	}

	/* ─── The widget ──────────────────────────────────────────────── */

	public function test_the_script_and_widget_follow_the_version(): void {
		$checkbox  = $this->check( array( 'theme' => 'dark' ) )->widget()->config( 'sign-up' );
		$invisible = $this->check( array( 'recaptcha_version' => 'v2_invisible' ) )->widget()->config( 'sign-up' );
		$score     = $this->check( array( 'recaptcha_version' => 'v3' ) );

		$this->assertSame( array( 'recaptcha', 'checkbox' ), array( $checkbox['provider'], $checkbox['mode'] ) );
		$this->assertSame( array(
			'sitekey' => '6Lc_real_site_key_00000000000000000000000',
			'size' => 'normal',
			'theme' => 'dark',
		), $checkbox['params'] );
		$this->assertSame( 'invisible', $invisible['mode'] );
		$this->assertSame( 'invisible', $invisible['params']['size'] );
		$this->assertSame( 'score', $score->widget()->config( 'sign-up' )['mode'] );
		$this->assertSame( array(
			'sitekey' => '6Lc_real_site_key_00000000000000000000000',
			'action' => 'sign_up',
		), $score->widget()->config( 'sign-up' )['params'] );
		$this->assertSame( '', $score->theme(), 'v3 draws nothing to colour.' );

		$this->check()->widget()->slot( 'sign-up' );
		$this->assertSame( 'https://www.google.com/recaptcha/api.js?render=explicit', $GLOBALS['ts_enqueued']['scripts']['demo-bot-check-api'][0] );

		$score->widget()->slot( 'sign-up' );
		$this->assertSame( 'https://www.google.com/recaptcha/api.js?render=6Lc_real_site_key_00000000000000000000000', $GLOBALS['ts_enqueued']['scripts']['demo-bot-check-api'][0] );
	}

	/* ─── Its words ───────────────────────────────────────────────── */

	public function test_it_speaks_of_google_and_offers_googles_policy_and_terms(): void {
		$check = $this->check();

		$this->assertSame( 'Google reCAPTCHA', $check->message( 'health_title' ) );
		$this->assertSame( 'Google could not be reached', $check->message( 'health_problem_down' ) );
		$this->assertStringContainsString( 'the reCAPTCHA admin console', $check->message( 'refused_open' ) );

		$privacy = ( new \SugarCommerce\Security\BotCheck\PrivacyText( $check ) )->content();

		$this->assertStringStartsWith( '<h2>Bot protection (Google reCAPTCHA)</h2>', $privacy );
		$this->assertStringContainsString( 'href="https://policies.google.com/privacy"', $privacy );
		$this->assertStringContainsString( 'href="https://policies.google.com/terms"', $privacy );
		$this->assertStringNotContainsString( 'Cloudflare', $privacy );
	}
}
