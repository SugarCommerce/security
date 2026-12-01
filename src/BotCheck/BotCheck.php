<?php
/**
 * A check that a person, and not a script, is at a plugin's forms.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

use InvalidArgumentException;
use SugarCommerce\Security\Traits\BotCheck\Policy;
use SugarCommerce\Security\Traits\BotCheck\Verifying;
use WP_Error;

/**
 * Which service, where it is in use, who has to pass it, and what a
 * failure means.
 *
 * The service is the owner's choice -- Cloudflare Turnstile, Google
 * reCAPTCHA or hCaptcha (Providers) -- and is read from the `provider`
 * option each time it is needed, so a settings field that stores the id
 * is all it takes. Nothing of any of them is loaded, and none of them is
 * asked anything, until one is chosen and both its keys are saved.
 *
 * Everything else is the same whichever is chosen, and is the plugin's to
 * decide:
 *
 * **Where.** A place is a form (`checkout`, `login`, `signup`…). The owner
 * ticks the ones to protect; another plugin adds its own with the
 * `{prefix}_places` filter.
 *
 * **Who.** required() -- by default whoever is not signed in.
 *
 * **What a failure means.** verify() answers true, or one of two errors:
 * `{prefix}_incomplete` (400, against the `field`: no token, or a stale
 * one -- the visitor's to put right) or `{prefix}_failed` (403: the
 * service said the token is not real, or it was made for another site,
 * another form, or -- reCAPTCHA v3 -- scored under the threshold).
 *
 * **When the service cannot be asked**, or does not accept the secret
 * key, is the plugin's policy (`fail_open`). Closed by default. Either way
 * it is written down (Record) and the owner is told (Notice, SiteHealth).
 *
 *     $check = BotCheck::register( [
 *         'id'         => 'my_plugin',
 *         'label'      => 'My Plugin',
 *         'provider'   => fn() => get_option( 'my_plugin_bot_check' ),  // '', turnstile, recaptcha, hcaptcha
 *         'site_key'   => fn() => get_option( 'my_plugin_site_key' ),
 *         'secret_key' => fn() => get_option( 'my_plugin_secret_key' ),
 *         'places'     => [ 'signup' => __( 'Sign-up form', 'my-plugin' ) ],
 *     ] );
 *
 * The policy is in {@see Policy} and the checking in {@see Verifying}; this
 * class is the configuration they both read. Not final: Turnstile\Turnstile
 * is this with Cloudflare fixed, for code written before there was a
 * choice.
 *
 * @since 1.1.0
 */
class BotCheck {

	use Policy;
	use Verifying;

	/**
	 * The library's version, for its script module.
	 *
	 * @since 1.1.0
	 */
	public const string VERSION = '1.1.0';

	/**
	 * Every instance registered, by id.
	 *
	 * @var array<string, BotCheck>
	 */
	private static array $registered = array();

	/**
	 * The configuration, with every default filled in.
	 *
	 * @var array<string, mixed>
	 */
	private array $config;

	/**
	 * What each token came to, for the length of this request.
	 *
	 * A token is single use with all three services: asking about one
	 * twice is refused the second time, and a visitor who passed would be
	 * refused by the site asking again. Gone with the request.
	 *
	 * @var array<string, true|WP_Error>
	 */
	private array $asked = array();

	/**
	 * The record of the last success and the last problem.
	 *
	 * @var Record|null
	 */
	private ?Record $record = null;

	/**
	 * The widget.
	 *
	 * @var Widget|null
	 */
	private ?Widget $widget = null;

	/**
	 * A bot check for one plugin.
	 *
	 * @param array<string, mixed> $config See the README. `id` is required.
	 *
	 * @throws InvalidArgumentException Without an id.
	 * @since 1.1.0
	 */
	public function __construct( array $config ) {
		$id = self::slug( $config['id'] ?? '' );

		if ( '' === $id ) {
			throw new InvalidArgumentException( 'A bot check needs an id: the plugin it belongs to, such as "my_plugin".' );
		}

		$this->config = self::defaults( $id, $config );
	}

	/**
	 * Configure a bot check for a plugin and hook up the parts that listen.
	 *
	 * @param array<string, mixed> $config See the README.
	 *
	 * @return static
	 * @since 1.1.0
	 */
	public static function register( array $config ): static {
		$check = new static( $config );

		self::$registered[ $check->id() ] = $check;

		$check->init();

		return $check;
	}

	/**
	 * A registered instance.
	 *
	 * @param string $id The plugin's id.
	 *
	 * @return BotCheck|null
	 * @since 1.1.0
	 */
	public static function get( string $id ): ?BotCheck {
		return self::$registered[ strtolower( $id ) ] ?? null;
	}

	/**
	 * Hook up the notice, Site Health and the privacy guide's paragraph.
	 *
	 * Each only when its option is on.
	 *
	 * @return void
	 * @since 1.1.0
	 */
	public function init(): void {
		if ( $this->config['notice'] ) {
			( new Notice( $this ) )->init();
		}

		if ( $this->config['site_health'] ) {
			( new SiteHealth( $this ) )->init();
		}

		if ( $this->config['privacy'] ) {
			( new PrivacyText( $this ) )->init();
		}
	}

	/* ─── Configuration ───────────────────────────────────────────── */

	/**
	 * The plugin's id.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function id(): string {
		return $this->config['id'];
	}

	/**
	 * A configuration value, as given.
	 *
	 * @param string $key The option.
	 *
	 * @return mixed
	 * @since 1.1.0
	 */
	public function option( string $key ): mixed {
		return $this->config[ $key ] ?? null;
	}

	/**
	 * The name of one of this instance's hooks: `{prefix}_{name}`.
	 *
	 * @param string $name `places`, `enabled`, `required`, `failed`,
	 *                     `fail_open`, `hostnames`, `shown` or `widget`.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function hook( string $name ): string {
		return $this->config['prefix'] . '_' . $name;
	}

	/**
	 * Words, from the configuration, the provider or the library's own.
	 *
	 * A configured value may be a string or a callable returning one; a
	 * closure is handed the provider (or null), so one sentence can name
	 * whichever service is chosen.
	 *
	 * @param string        $key      The message.
	 * @param Provider|null $provider The service it is about. Null for the chosen one.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public function message( string $key, ?Provider $provider = null ): string {
		$provider ??= $this->provider();
		$given      = $this->config['messages'][ $key ] ?? null;

		if ( $given instanceof \Closure ) {
			return (string) $given( $provider );
		}

		if ( is_callable( $given ) ) {
			return (string) $given();
		}

		if ( is_string( $given ) ) {
			return $given;
		}

		return Messages::get( $key, (string) $this->config['label'], $provider );
	}

	/**
	 * The record of the last success and the last problem.
	 *
	 * @return Record
	 * @since 1.1.0
	 */
	public function record(): Record {
		$this->record ??= new Record( $this->config['record_option'] );

		return $this->record;
	}

	/**
	 * The widget.
	 *
	 * @return Widget
	 * @since 1.1.0
	 */
	public function widget(): Widget {
		$this->widget ??= new Widget( $this );

		return $this->widget;
	}

	/**
	 * The Test Keys check.
	 *
	 * @return KeyTest
	 * @since 1.1.0
	 */
	public function key_test(): KeyTest {
		return new KeyTest( $this );
	}

	/**
	 * A place's key, as it is stored and as a widget is given its action.
	 *
	 * Lower-case letters, digits, `_` and `-`, at most 32 characters:
	 * what Cloudflare takes as an action. reCAPTCHA's are made from it.
	 *
	 * @param string $place What was given.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public static function place( string $place ): string {
		return substr( (string) preg_replace( '/[^a-z0-9_-]/', '', strtolower( $place ) ), 0, 32 );
	}

	/**
	 * A key as pasted, without the space that came with it.
	 *
	 * All three services' keys are letters, digits, `_` and `-`. Anything
	 * else was not part of one, and the site key is printed into the page.
	 * For a settings field's sanitize callback.
	 *
	 * @param mixed $key What was pasted.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	public static function clean_key( mixed $key ): string {
		return substr( (string) preg_replace( '/[^A-Za-z0-9_-]/', '', is_scalar( $key ) ? (string) $key : '' ), 0, 100 );
	}

	/**
	 * Forget what this request has asked. Tests.
	 *
	 * @return void
	 * @since 1.1.0
	 */
	public function reset(): void {
		$this->asked = array();
	}

	/**
	 * A value that may be given as a callable.
	 *
	 * A closure, an array callable or a `Class::method` string is called;
	 * anything else, a plain string included, is the value itself -- a key
	 * is never mistaken for the name of a function.
	 *
	 * @param mixed $value The value, or a callable returning it.
	 *
	 * @return mixed
	 * @since 1.1.0
	 */
	public static function resolve( mixed $value ): mixed {
		return $value instanceof \Closure || ( is_array( $value ) && is_callable( $value ) ) || ( is_string( $value ) && str_contains( $value, '::' ) && is_callable( $value ) )
			? $value()
			: $value;
	}

	/**
	 * An id as given, made safe.
	 *
	 * @param mixed $id What was given.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	protected static function slug( mixed $id ): string {
		return strtolower( (string) preg_replace( '/[^A-Za-z0-9_-]/', '', is_scalar( $id ) ? (string) $id : '' ) );
	}

	/**
	 * The configuration, with every default filled in.
	 *
	 * @param string               $id     The plugin's id.
	 * @param array<string, mixed> $config As given.
	 *
	 * @return array<string, mixed>
	 * @since 1.1.0
	 */
	private static function defaults( string $id, array $config ): array {
		$snake  = str_replace( '-', '_', $id );
		$kebab  = str_replace( '_', '-', $id );
		$prefix = (string) ( $config['prefix'] ?? $snake . '_bot_check' );

		$defaults = array(
			'id'                  => $id,
			'prefix'              => $prefix,
			'label'               => $id,
			'provider'            => '',
			'enabled'             => true,
			'site_key'            => '',
			'secret_key'          => '',
			'recaptcha_version'   => 'v2_checkbox',
			'recaptcha_threshold' => 0.5,
			'providers'           => null,
			'places'              => array(),
			'chosen'              => null,
			'default_places'      => null,
			'theme'               => 'auto',
			'required'            => null,
			'shown'               => null,
			'fail_open'           => false,
			'hostnames'           => null,
			'max_age'             => 0,
			'timeout'             => Siteverify::TIMEOUT,
			'visitor_ip'          => null,
			'record_option'       => $prefix . '_record',
			'codes'               => array(),
			'field'               => 'bot_check',
			'info_key'            => 'bot_check',
			'script_handle'       => $kebab . '-bot-check-api',
			'module_id'           => $kebab . '-bot-check',
			'module_url'          => null,
			'module_version'      => self::VERSION,
			'class'               => $kebab . '-bot-check',
			'styles'              => true,
			'template'            => null,
			'widget'              => array(),
			'settings_url'        => '',
			'capability'          => 'manage_options',
			'notice'              => true,
			'notice_screen'       => null,
			'settings_page'       => '',
			'site_health'         => true,
			'info_filter'         => null,
			'health_test'         => $prefix,
			'privacy'             => true,
			'key_test_token'      => $kebab . '-key-test',
			'messages'            => array(),
		);

		$config          = array_merge( $defaults, array_intersect_key( $config, $defaults ) );
		$config['id']    = $id;
		$config['codes'] = array_merge(
			array(
				'incomplete' => $prefix . '_incomplete',
				'failed'     => $prefix . '_failed',
			),
			(array) $config['codes']
		);

		return $config;
	}
}
