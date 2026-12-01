<?php
/**
 * BotCheck: the owner's choice of service, and the policy that is the same for all.
 *
 * @package SugarCommerce\Security
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests\BotCheck;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SugarCommerce\Security\BotCheck\BotCheck;
use SugarCommerce\Security\BotCheck\Messages;
use SugarCommerce\Security\BotCheck\PrivacyText;
use SugarCommerce\Security\BotCheck\Providers;
use SugarCommerce\Security\BotCheck\Providers\Hcaptcha;
use SugarCommerce\Security\BotCheck\Providers\Recaptcha;
use SugarCommerce\Security\BotCheck\Providers\Turnstile;
use SugarCommerce\Security\BotCheck\SiteHealth;
use WP_Error;

final class BotCheckTest extends TestCase {

	/**
	 * Keys shaped like each service's, and its endpoint.
	 */
	private const KEYS = array(
		'turnstile' => array( '0x4AAAAAAAsitekey', '0x4AAAAAAAsecret', 'https://challenges.cloudflare.com/turnstile/v0/siteverify' ),
		'recaptcha' => array( '6Lc_real_site_key_00000000000000000000000', '6Lc_real_secret_key_000000000000000000000', Recaptcha::ENDPOINT ),
		'hcaptcha'  => array( '2b3c4d5e-1111-2222-3333-444455556666', '0x1234567890abcdef1234567890abcdef12345678', Hcaptcha::ENDPOINT ),
	);

	protected function setUp(): void {
		ts_reset();
	}

	/**
	 * One service chosen, with keys and one place.
	 *
	 * @param string               $provider The service.
	 * @param array<string, mixed> $config   Changes.
	 */
	private function check( string $provider, array $config = array() ): BotCheck {
		return new BotCheck(
			array_merge(
				array(
					'id'         => 'demo',
					'provider'   => $provider,
					'site_key'   => self::KEYS[ $provider ][0] ?? 'site',
					'secret_key' => self::KEYS[ $provider ][1] ?? 'secret',
					'places'     => array( 'signup' => 'Sign-up' ),
				),
				$config
			)
		);
	}

	/**
	 * A good answer from a service, for this site's form.
	 */
	private static function good( string $provider ): array {
		return ts_answer(
			array(
				'success'  => true,
				'hostname' => 'www.example.com',
				'action'   => 'signup',
				'score'    => 0.9,
			)
		);
	}

	public static function providers(): array {
		return array(
			'turnstile' => array( 'turnstile' ),
			'recaptcha' => array( 'recaptcha' ),
			'hcaptcha'  => array( 'hcaptcha' ),
		);
	}

	/* ─── The choice ──────────────────────────────────────────────── */

	public function test_off_until_a_service_is_chosen_with_both_keys(): void {
		$this->assertFalse( $this->check( '' )->switched_on() );
		$this->assertFalse( $this->check( 'nonsense' )->switched_on() );
		$this->assertNull( $this->check( '' )->provider() );
		$this->assertFalse( $this->check( 'recaptcha', array( 'secret_key' => '' ) )->enabled() );
		$this->assertTrue( $this->check( 'recaptcha' )->switched_on() );
		$this->assertTrue( $this->check( 'recaptcha' )->enabled( 'signup' ) );
		$this->assertFalse( $this->check( 'recaptcha', array( 'enabled' => false ) )->enabled(), 'The switch still has a say.' );
		$this->assertSame( true, $this->check( '' )->verify( 'tok', 'signup' ), 'Nothing to pass while off.' );
		$this->assertSame( array(), $GLOBALS['ts_requests'] );
	}

	public function test_the_choice_is_read_each_time_it_is_asked(): void {
		$chosen = 'turnstile';
		$check  = $this->check( '', array(
			'provider' => static function () use ( &$chosen ): string {
			return $chosen;
			},
		) );

		$this->assertSame( 'turnstile', $check->provider()?->id() );

		$chosen = 'hcaptcha';

		$this->assertSame( 'hcaptcha', $check->provider()?->id() );
		$this->assertSame( array( 'turnstile', 'recaptcha', 'hcaptcha' ), Providers::ids() );
		$this->assertSame( array(
			'turnstile' => 'Cloudflare Turnstile',
			'recaptcha' => 'Google reCAPTCHA',
			'hcaptcha' => 'hCaptcha',
		), Providers::names() );
	}

	public function test_names_follow_the_id(): void {
		$check = $this->check( 'hcaptcha' );

		$this->assertSame( 'demo_bot_check_places', $check->hook( 'places' ) );
		$this->assertSame( 'demo_bot_check_record', $check->record()->option() );
		$this->assertSame( 'demo-bot-check', $check->option( 'module_id' ) );
		$this->assertSame( 'demo_bot_check_incomplete', $check->incomplete()->get_error_code() );
		$this->assertSame( 'bot_check', $check->incomplete()->get_error_data()['field'] );
	}

	/* ─── Asking whichever is chosen ──────────────────────────────── */

	#[DataProvider( 'providers' )]
	public function test_a_good_token_is_asked_of_the_chosen_service_and_passes( string $provider ): void {
		$GLOBALS['ts_responses'][] = self::good( $provider );

		$this->assertTrue( $this->check( $provider, array( 'recaptcha_version' => 'v3' ) )->verify( 'tok', 'signup' ) );
		$this->assertSame( self::KEYS[ $provider ][2], $GLOBALS['ts_requests'][0][0] );
		$this->assertSame( self::KEYS[ $provider ][1], $GLOBALS['ts_requests'][0][1]['body']['secret'] );
		$this->assertGreaterThan( 0, $this->check( $provider )->record()->last_answered() );
	}

	#[DataProvider( 'providers' )]
	public function test_a_token_from_another_site_fails_with_403( string $provider ): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => 'evil.example',
			'action' => 'signup',
			'score' => 0.9,
		) );

		$result = $this->check( $provider, array( 'fail_open' => true ) )->verify( 'tok', 'signup' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'demo_bot_check_failed', $result->get_error_code() );
		$this->assertSame( 403, $result->get_error_data()['status'] );
	}

	#[DataProvider( 'providers' )]
	public function test_fails_closed_by_default_when_the_service_is_down( string $provider ): void {
		$GLOBALS['ts_responses'][] = new WP_Error( 'http_request_failed', 'down' );

		$check  = $this->check( $provider );
		$result = $check->verify( 'tok', 'signup' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'unavailable', $check->record()->last_problem()['kind'] );
	}

	#[DataProvider( 'providers' )]
	public function test_fail_open_lets_the_visitor_through_and_still_says_so( string $provider ): void {
		$GLOBALS['ts_responses'][] = array(
			'response' => array( 'code' => 502 ),
			'body' => '',
		);

		$check = $this->check( $provider, array( 'fail_open' => true ) );

		$this->assertTrue( $check->verify( 'tok', 'signup' ) );
		$this->assertSame( 'unavailable', $check->record()->last_problem()['kind'] );
		$this->assertTrue( end( $GLOBALS['ts_fired'] )[1][3] ?? false, 'The failed action says they were let through.' );
	}

	public function test_a_low_score_is_never_let_through_by_fail_open(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => true,
			'hostname' => 'www.example.com',
			'action' => 'signup',
			'score' => 0.2,
		) );

		$result = $this->check( 'recaptcha', array(
			'recaptcha_version' => 'v3',
			'fail_open' => true,
		) )->verify( 'tok', 'signup' );

		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'demo_bot_check_failed', $result->get_error_code() );
	}

	public function test_a_v3_threshold_of_the_sites_own_is_used(): void {
		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => true,
				'hostname' => 'example.com',
				'action' => 'signup',
				'score' => 0.6,
			) ),
			ts_answer( array(
				'success' => true,
				'hostname' => 'example.com',
				'action' => 'signup',
				'score' => 0.6,
			) ),
		);

		$this->assertTrue( $this->check( 'recaptcha', array( 'recaptcha_version' => 'v3' ) )->verify( 'a', 'signup' ) );
		$this->assertInstanceOf( WP_Error::class, $this->check( 'recaptcha', array(
			'recaptcha_version' => 'v3',
			'recaptcha_threshold' => 0.7,
		) )->verify( 'b', 'signup' ) );
	}

	public function test_a_spent_token_is_incomplete_with_every_service(): void {
		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'timeout-or-duplicate' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'already-seen-response' ),
			) ),
		);

		$this->assertSame( 'demo_bot_check_incomplete', $this->check( 'recaptcha' )->verify( 'a', 'signup' )->get_error_code() );
		$this->assertSame( 'demo_bot_check_incomplete', $this->check( 'hcaptcha' )->verify( 'b', 'signup' )->get_error_code() );
	}

	public function test_a_token_is_asked_about_once_a_request_and_per_service(): void {
		$GLOBALS['ts_responses'] = array( self::good( 'hcaptcha' ), self::good( 'turnstile' ) );

		$chosen = 'hcaptcha';
		$check  = $this->check( 'hcaptcha', array(
			'provider' => static function () use ( &$chosen ): string {
			return $chosen;
			},
		) );

		$check->verify( 'tok', 'signup' );
		$check->verify( 'tok', 'signup' );

		$this->assertCount( 1, $GLOBALS['ts_requests'] );

		$chosen = 'turnstile';
		$check->verify( 'tok', 'signup' );

		$this->assertCount( 2, $GLOBALS['ts_requests'], 'Another service has not been asked about it.' );
		$this->assertSame( self::KEYS['turnstile'][2], $GLOBALS['ts_requests'][1][0] );
	}

	public function test_a_secret_refused_is_misconfigured_and_fail_open_by_kind_applies(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => false,
			'error-codes' => array( 'invalid-input-secret' ),
		) );

		$check = $this->check(
			'recaptcha',
			array(
				'fail_open' => array(
					'misconfigured' => true,
					'unavailable'   => false,
				),
			)
		);

		$this->assertTrue( $check->verify( 'tok', 'signup' ) );
		$this->assertTrue( $check->record()->secret_refused( self::KEYS['recaptcha'][1] ) );
		$this->assertSame( 'Key not accepted', $check->status()['label'] );
	}

	/* ─── The owner ───────────────────────────────────────────────── */

	public function test_status_knows_each_services_test_keys(): void {
		$this->assertSame( 'Off', $this->check( '' )->status()['label'] );
		$this->assertSame( 'On', $this->check( 'hcaptcha' )->status()['label'] );
		$this->assertSame( 'On with test keys', $this->check( 'hcaptcha', array( 'secret_key' => Hcaptcha::TEST_SECRET ) )->status()['label'] );
		$this->assertSame( 'On with test keys', $this->check( 'recaptcha', array( 'secret_key' => Recaptcha::TEST_SECRET ) )->status()['label'] );
		$this->assertSame( 'On with test keys', $this->check( 'turnstile', array( 'secret_key' => '1x0000000000000000000000000000000AA' ) )->status()['label'] );
	}

	#[DataProvider( 'providers' )]
	public function test_the_key_test_asks_the_chosen_service( string $provider ): void {
		$GLOBALS['ts_responses'] = array(
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'invalid-input-response' ),
			) ),
			ts_answer( array(
				'success' => false,
				'error-codes' => array( 'invalid-input-secret' ),
			) ),
			new WP_Error( 'http_request_failed', 'down' ),
		);

		$check = $this->check( $provider );

		// Only Cloudflare judges the secret before the token, so only its
		// answer about a made-up token vouches for the secret.
		$this->assertSame( array(
			'success' => true,
			'message' => $check->message( 'turnstile' === $provider ? 'test_accepted' : 'test_answered' ),
		), $check->key_test()->run() );
		$this->assertSame( self::KEYS[ $provider ][2], $GLOBALS['ts_requests'][0][0] );
		$this->assertSame( 'demo-key-test', $GLOBALS['ts_requests'][0][1]['body']['response'] );
		$this->assertSame( array(
			'success' => false,
			'message' => $check->message( 'test_refused' ),
		), $check->key_test()->run() );
		$this->assertSame( array(
			'success' => false,
			'message' => $check->message( 'test_unreachable' ),
		), $check->key_test()->run() );
	}

	/**
	 * Google and hCaptcha answer a made-up token `invalid-input-response`
	 * whether the secret is right, wrong or missing; Cloudflare answers
	 * `invalid-input-secret` (with a 400) for a wrong one. So only
	 * Cloudflare's answer takes down a "secret refused" problem that a
	 * real visitor's check found.
	 */
	#[DataProvider( 'providers' )]
	public function test_the_key_test_vouches_for_the_secret_only_where_the_service_can_tell( string $provider ): void {
		$check  = $this->check( $provider );
		$secret = self::KEYS[ $provider ][1];

		$check->record()->problem( 'misconfigured', 'signup', array( 'invalid-input-secret' ), $secret );

		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => false,
			'error-codes' => array( 'invalid-input-response' ),
		) );

		$result = $check->key_test()->run();

		$this->assertTrue( $result['success'] );
		$this->assertSame( 'turnstile' !== $provider, $check->record()->secret_refused( $secret ), $provider );
		$this->assertSame( 'turnstile' === $provider, Providers::get( $provider )->judges_secret_first() );
	}

	public function test_a_secret_cloudflare_answers_400_for_is_misconfigured(): void {
		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => false,
			'error-codes' => array( 'invalid-input-secret' ),
			'messages' => array(),
		), 400 );

		$check = $this->check( 'turnstile' );

		$this->assertSame( array(
			'success' => false,
			'message' => $check->message( 'test_refused' ),
		), $check->key_test()->run() );
	}

	public function test_the_key_test_looks_at_each_services_site_key_and_hcaptchas_pair(): void {
		$this->assertSame( Messages::get( 'test_save_first' ), $this->check( '' )->key_test()->run()['message'] );
		$this->assertFalse( $this->check( 'hcaptcha', array( 'site_key' => '0x4AAAAAAAsitekey' ) )->key_test()->run()['success'] );
		$this->assertFalse( $this->check( 'recaptcha', array( 'site_key' => 'short' ) )->key_test()->run()['success'] );
		$this->assertSame( array(), $GLOBALS['ts_requests'] );

		$GLOBALS['ts_responses'][] = ts_answer( array(
			'success' => false,
			'error-codes' => array( 'sitekey-secret-mismatch' ),
		) );

		$check  = $this->check( 'hcaptcha' );
		$result = $check->key_test()->run();

		$this->assertSame( self::KEYS['hcaptcha'][0], $GLOBALS['ts_requests'][0][1]['body']['sitekey'] );
		$this->assertSame( array(
			'success' => false,
			'message' => $check->message( 'test_mismatch' ),
		), $result );
		$this->assertStringContainsString( 'hCaptcha dashboard', $result['message'] );

		// One of hCaptcha's test site keys with a real secret: the pair is
		// wrong, and nothing needs asking to know it.
		ts_reset();

		$check = $this->check( 'hcaptcha', array( 'site_key' => Hcaptcha::TEST_SITE_KEY ) );

		$this->assertSame( array(
			'success' => false,
			'message' => $check->message( 'test_mismatch' ),
		), $check->key_test()->run() );
		$this->assertSame( array(), $GLOBALS['ts_requests'] );
	}

	public function test_every_message_has_words_for_every_service_and_none_is_about_a_shop(): void {
		foreach ( array_merge( Providers::all(), array( null ) ) as $provider ) {
			foreach ( Messages::keys() as $key ) {
				$text = Messages::get( $key, 'Demo', $provider );

				if ( null === $provider && str_starts_with( $key, 'privacy_' ) && 'privacy_title' !== $key && 'privacy_suggested' !== $key ) {
					continue;
				}

				$this->assertNotSame( '', $text, $key );
				$this->assertDoesNotMatchRegularExpression( '/\b(shop|buyer|checkout|cart|sugarcart)\b/i', $text, $key );
			}
		}
	}

	public function test_a_closure_message_is_told_the_service(): void {
		$check = $this->check( 'recaptcha', array( 'messages' => array( 'refused' => static fn( $provider ): string => $provider->message( 'short' ) . ' says no' ) ) );

		$this->assertSame( 'reCAPTCHA says no', $check->message( 'refused' ) );
	}

	public function test_site_health_names_the_service_under_the_plugins_key(): void {
		$fields = ( new SiteHealth( $this->check( 'recaptcha', array( 'info_key' => 'shop_check' ) ) ) )->info( array() );

		$this->assertSame( 'Google reCAPTCHA', $fields['shop_check']['label'] );
		$this->assertSame( 'on: signup', $fields['shop_check']['debug'] );
		$this->assertArrayHasKey( 'shop_check_checked', $fields );

		$check = ( new SiteHealth( $this->check( 'hcaptcha', array( 'secret_key' => '' ) ) ) )->check();

		$this->assertSame( 'hCaptcha is switched on but has no keys', $check['label'] );
	}

	public function test_the_privacy_guide_has_the_chosen_services_paragraph_or_each_offered_one(): void {
		$chosen = ( new PrivacyText( $this->check( 'hcaptcha' ) ) )->content();

		$this->assertSame( 1, substr_count( $chosen, '<h2>' ) );
		$this->assertStringContainsString( 'hCaptcha', $chosen );

		$none = ( new PrivacyText( $this->check( '' ) ) )->content();

		$this->assertSame( 3, substr_count( $none, '<h2>' ) );
		$this->assertStringContainsString( Turnstile::ADDENDUM, $none );

		$two = ( new PrivacyText( $this->check( '', array( 'providers' => array( 'recaptcha', 'hcaptcha' ) ) ) ) )->content();

		$this->assertSame( 2, substr_count( $two, '<h2>' ) );
		$this->assertStringNotContainsString( 'Cloudflare', $two );
	}

	/* ─── The widget ──────────────────────────────────────────────── */

	public function test_nothing_is_drawn_or_loaded_while_off(): void {
		$this->assertSame( '', $this->check( '' )->widget()->slot( 'signup' ) );
		$this->assertNull( $this->check( '' )->widget()->config( 'signup' ) );
		$this->assertSame( array(), $GLOBALS['ts_enqueued'] );
	}

	public function test_the_slot_and_module_are_the_bot_checks_own(): void {
		$html = $this->check( 'turnstile', array( 'module_url' => 'https://example.com/bot-check.js' ) )->widget()->slot( 'signup' );

		$this->assertSame( '<div class="demo-bot-check" role="group" aria-label="Security check" data-place="signup" data-bot-check-slot><div class="demo-bot-check__widget" data-bot-check-widget></div></div>', $html );
		$this->assertSame( Turnstile::SCRIPT, $GLOBALS['ts_enqueued']['scripts']['demo-bot-check-api'][0] );
		$this->assertSame( array( 'https://example.com/bot-check.js', BotCheck::VERSION ), $GLOBALS['ts_enqueued']['modules']['demo-bot-check'] );
		$this->assertStringContainsString( '[data-bot-check-slot].is-visible', $GLOBALS['ts_enqueued']['styles']['demo-bot-check']['inline'] );
		$this->assertSame( 'https://example.com/wp-content/security/assets/js/bot-check.js', $this->check( 'turnstile' )->widget()->module_url() );
	}

	public function test_the_widget_filter_is_told_the_service(): void {
		add_filter( 'demo_bot_check_widget', static fn( array $params, string $place, string $provider ): array => array( 'hl' => $provider ) + $params );

		$this->assertSame( 'hcaptcha', $this->check( 'hcaptcha' )->widget()->config( 'signup' )['params']['hl'] );
	}
}
