# Security

Signed links that expire, secrets kept encrypted, licence and API keys, rate
limits that hold under a burst, a bot check on forms (Cloudflare Turnstile, Google
reCAPTCHA or hCaptcha), and two-factor codes — for a WordPress plugin.

## What it does

A shop or a membership plugin needs the same handful of security pieces every
time: a download link that stops working after an hour, a Stripe key that is
not sitting in `wp_options` in plain text, a licence key a customer can read
down the phone, a sign-in form that refuses the twentieth try in a second, a
check that a person and not a script sent the form, and a code from an
authenticator app.

Each is easy to write and easy to get subtly wrong. This is all of them done
once, keyed from the site's own salts so nothing has to be configured, and
read against one clock a test can stop.

## Features

* Email a link that expires and cannot be edited or used for another purpose — with no database row
* Keep an API key encrypted in the database, overridable from `wp-config.php` or the environment
* Issue licence keys, discount codes and API keys, and check one back however it was typed
* Limit attempts per caller atomically — even twenty requests at once count as twenty
* Put Cloudflare Turnstile, Google reCAPTCHA or hCaptcha on a form -- the owner's choice -- and tell the owner when it stops working
* Add two-factor sign-in with any authenticator app, with recovery codes
* Email a six-digit code to confirm an address or as a second factor, kept only as a hash and limited in sends and guesses
* Stop form bots without a captcha, and count visitors without keeping their addresses
* Print an SVG somebody else wrote -- an icon, a logo -- with nothing in it that runs
* Weigh a country in a fraud rule: elevated payment-fraud rates, comprehensive sanctions

## Installation

```bash
composer require sugarcommerce/security
```

## Quick start

A download link that works for an hour:

```php
use SugarCommerce\Security\Tokens\Signer;
use SugarCommerce\Security\Tokens\Ttl;

$token = Signer::site( 'downloads' )->sign( 'file', [ 'order' => 42, 'file' => 3 ], Ttl::HOUR );
$url   = add_query_arg( 'download', $token, home_url( '/' ) );

// When it comes back:
$link = Signer::site( 'downloads' )->inspect( 'file', $_GET['download'] ?? '' );

if ( $link instanceof \SugarCommerce\Security\Models\Tokens\Token ) {
	serve_file( $link->int( 'order' ), $link->int( 'file' ) );
} else {
	wp_die( esc_html( $link->public_message() ) ); // "This link has expired. Please request a new one."
}
```

The key comes from the site's salts, one per purpose. `new Signer( $secret, $retired )`
takes a secret of your own and rotates it without breaking links already sent;
`Signer::derived( $secret, 'shop/links/v1' )` gives each purpose its own key from
one shared secret. A forged token is always `InvalidSignature`, never `Expired`.

## Secrets at rest

```php
use SugarCommerce\Security\Encryption\Secrets;

$secrets = new Secrets( 'myplugin' );

$secrets->update_option( 'stripe_secret_key', $key ); // ciphertext in wp_options
$key = $secrets->get_option( 'stripe_secret_key' );   // the key
```

A constant `MYPLUGIN_STRIPE_SECRET_KEY` in `wp-config.php` wins, then an
environment variable of that name, then the encrypted option — and while either
supplies it, saving is refused. `get_setting_description()` and
`get_option_info()` tell a settings screen which. Transients and user and post
meta work the same way. AES-256-GCM, so a value altered in the database fails to
decrypt instead of decrypting to something else.

`Encryption\Cipher` is the cipher on its own, for a column of your own.
`$new->reencrypt( $stored, $old )` moves a value to a new key and is safe to
run twice.

Each purpose has its own key: the one a value is written under is derived from
the site's (or yours) with HKDF-SHA256 and a purpose label — the prefix, or the
third argument — so a value one plugin encrypted does not open under another
plugin's `Cipher`, though both start from the same salts:

```php
$keys  = new Cipher( 'myplugin', null, 'myplugin/api-keys' );
$hooks = new Cipher( 'myplugin', null, 'myplugin/webhooks' ); // cannot read $keys' values
```

Values are written as `__PREFIX_ENCRYPTED__v3:`. The `v2:` values written
before, under the key every purpose shared, still decrypt; `is_legacy_format()`
says so and saving them again moves them. A key of your own must be at least 32
bytes (`Cipher::MIN_KEY_BYTES`) — a shorter one throws rather than being
stretched into a guessable key; pass an old short key to `also_open()` to read
what it wrote.

This is the family's one copy of encryption: other packages call it rather than
carry their own (`sugarcommerce/fields` encrypts its `encrypted` fields here).
Code whose stored values already carry a marker of its own keeps the marker and
uses the unmarked payload, the same AES-256-GCM nonce, tag and ciphertext that
follows the marker:

```php
$cipher = ( new Cipher( 'myplugin', null, 'myplugin/columns' ) )->also_open( $material_of_the_old_key );

$stored = 'mine:' . $cipher->seal( $value );           // under the purpose's key
$value  = $cipher->open( substr( $stored, 5 ) );        // or a WP_Error
```

A payload carries no version, so without a named purpose `seal()` stays on the
shared site key that payloads sealed before purposes are under; name one for new
code. `open()` with a purpose tries the purpose's key, then the shared one.
`also_open()` takes the key material an older copy hashed into its key, so its
values still read; nothing is written under it.

This protects a leaked dump or backup, not a server whose files are taken: the
key comes from `wp-config.php` (or `WP_ENCRYPTION_KEY`).

Where the key comes from, in order: a key passed to the `Cipher`, then
`WP_ENCRYPTION_KEY`, then the four `*_KEY` constants of `wp-config.php`. Those
are used only when they are secret. A site still on the "put your unique phrase
here" placeholders, with an empty one, or with one value pasted into two keys or
salts would get a key anyone can work out, so it uses `wp_salt( 'auth' )` and
`wp_salt( 'secure_auth' )` instead: core swaps such values for a random secret it
keeps in the database. A site with real keys keeps the key it has always had.
Values a placeholder site encrypted before still decrypt (under the old, public
key), and `$cipher->reencrypt( $stored )` or saving them again moves them to the
new one.

## Keys and codes

```php
use SugarCommerce\Security\{ApiKey, Code, Random, Uuid};

$licence = Code::license( 'ACME' );   // ACME-83FMD-Z7QHQ-G03P2-H061J
$coupon  = Code::discount( 'SPRING' ); // SPRING-A3K9M2
Code::matches( 'acme 83fmd-z7qhq-go3p2-ho61j', $licence ); // true: case, spaces, O for 0

[ 'key' => $key, 'prefix' => $prefix, 'hash' => $hash ] = ApiKey::make( 'sk' );
// Show $key once. Store $prefix and $hash. ApiKey::matches( $submitted, $hash ).

$cart  = Random::hex();                                   // 64 hex characters
$cart  = Random::sanitize_hex( $_COOKIE['cart'] ?? '' );  // the token, or ''
$event = Random::id( 'evt' );                             // evt_9f2c41d0a7b3e655, for a log
$id    = Uuid::v7();                                      // sorts by time
```

Slugs are text handling, and live in `sugarcommerce/text` (`Slug`).

## Rate limits

```php
use SugarCommerce\Security\RateLimit\Limiter;

global $wpdb;

$limiter  = Limiter::auto( $wpdb->prefix . 'myplugin_rate_limits' );
$decision = $limiter->for( 'sign_in', $ip )->hit( 5, 10 * MINUTE_IN_SECONDS );

if ( $decision->denied() ) {
	return new WP_Error( 'too_many', 'Too many tries.', [ 'status' => 429, 'retry_after' => $decision->retry_after() ] );
}
```

One atomic step per attempt: the object cache's own increment where there is a
persistent cache, `INSERT … ON DUPLICATE KEY UPDATE` on your table otherwise
(`Table::schema()` writes it), or `Stores\Apcu`. Windows are fixed, so a client
is told exactly when to come back (`$decision->headers()`); an IPv6 caller
counts as its /64; counters hold a salted hash, never an address.

Nothing to count against is the visitor's address, never no limit:
`for( 'reset_mail', '' )` counts against the address the request came from
(`REMOTE_ADDR`, as `sugarcommerce/network`'s `ClientIp::resolve()` gives it with
no proxy trusted). A site behind a proxy says who the visitor is with
`$limiter->client( fn() => ClientIp::resolve( null, $its_trusted_proxies ) )`. An
empty action, or no identity and no address (a command line), throws.

A store that cannot count — the table not installed, the database refusing —
refuses the attempt by default.
`$limit->hit( 5, 600, fail_open: true )` lets it through for one call, and
`$limiter->fail_open()` for every call, where an outage of the counter must not
be an outage of what it protects. Either way it is reported (`error_log()`, or
your own `$limiter->on_failure( fn( $key, $allowed ) => … )`) and
`$decision->failed` is true.

`Rules` keeps every limit in one table, so a call site names the action:

```php
use SugarCommerce\Security\RateLimit\Rules;

$rules = new Rules( $limiter, [ 'sign_in' => [ 5, 600 ], 'reset_mail' => [ 3, 3600 ] ] );
$rules->hit( 'sign_in', $ip );   // counts
$rules->allows( 'reset_mail', $email ); // looks
$rules->hit( 'sign_in', $ip, fail_open: true ); // let through if the store is down
```

## Bot check: Turnstile, reCAPTCHA or hCaptcha

```php
use SugarCommerce\Security\BotCheck\BotCheck;
use SugarCommerce\Security\BotCheck\Providers;

$check = BotCheck::register( [
	'id'                  => 'members',
	'label'               => 'Members',
	'provider'            => fn() => (string) get_option( 'members_bot_check' ), // '', turnstile, recaptcha, hcaptcha
	'site_key'            => fn() => (string) get_option( 'members_site_key' ),
	'secret_key'          => fn() => (string) get_option( 'members_secret_key' ),
	'recaptcha_version'   => fn() => get_option( 'members_recaptcha_version' ), // v2_checkbox, v2_invisible, v3
	'recaptcha_threshold' => 0.5,
	'places'              => [ 'signup' => __( 'Sign-up form', 'members' ) ],
] );

echo $check->widget()->slot( 'signup' );        // in the form
$passed = $check->verify( $token, 'signup' );    // true, or a 400/403 WP_Error

Providers::names(); // [ 'turnstile' => 'Cloudflare Turnstile', 'recaptcha' => 'Google reCAPTCHA', 'hcaptcha' => 'hCaptcha' ]
```

The owner picks the service; `provider` is read each time, so the setting is
all there is to switching. Nothing of any service is loaded, and none is asked
anything, until one is chosen with both keys saved -- and then only on a page
with a protected form, never in wp-admin. Their scripts are enqueued, never
printed; the form's own script draws the widget with `mount()` from the
library's module (`assets/js/bot-check.js`), the same for all three, and
`take()`s a token when the form is sent (which is when reCAPTCHA's invisible
and v3 kinds run).

What each is asked, and what its answer is held to -- siteverify reports these
and enforces none of them:

| | Asked | Held to |
|---|---|---|
| Cloudflare Turnstile | `secret`, `response`, `remoteip`, `idempotency_key` | the site's hostnames, the form's action, `max_age` |
| Google reCAPTCHA v2 (box or invisible) | `secret`, `response`, `remoteip` | the site's hostnames, `max_age` |
| Google reCAPTCHA v3 | the same | the hostnames, the form's action, and a score of at least `recaptcha_threshold`; an answer with no score (a v2 token) is refused |
| hCaptcha | `secret`, `response`, `remoteip`, `sitekey` | the site's hostnames -- except `not-provided`, which hCaptcha may answer under load and which is left to the site key it has already held the token to -- and `max_age` |

An answer that leaves out something expected is refused like a wrong one. Each
service's published test keys pass everybody; their answers are held to
nothing (they report `example.com`, `testkey.google.com` and `dummy-key-pass`
as the hostname), and `status()` says "On with test keys". One of hCaptcha's
test site keys saved with a real secret can only ever be refused, so it is
reported as the keys being wrong (`mismatched_keys`, a misconfiguration)
without asking.

Everything else is the same whichever is chosen. A token is asked about once a
request. `fail_open` decides what an outage or a refused secret does (closed by
default); a 4xx from the service, or a wrong hostname, action or score, is a
refusal and never let through by it. Either way the owner is told by an admin
notice and Site Health, under the service's name. `status()` gives a settings
card its word and tone, `key_test()->run()` backs a Test Keys button (siteverify
is asked about a token that is not one: from Cloudflare, which judges the
secret first, an answer about the token means the secret is good; Google and
hCaptcha judge the token first and answer `invalid-input-response` whatever the
secret, so for them the owner is told the service answered and to try a real
form -- `test_answered`, `Provider::judges_secret_first()` -- and hCaptcha also
says when the two keys are not a pair),
`clean_key()` is a key field's sanitize callback, and the privacy policy guide
is offered the chosen service's paragraph -- or, with none chosen, one for each
it may be (`providers` narrows the list). Hooks are `{id}_bot_check_*` and the
error field `bot_check`; `prefix`, `field` and the rest can be given. Every
sentence can be replaced through `messages`; a closure is handed the provider,
so one sentence can name whichever is chosen.

A `Provider` is one service: its script and widget parameters, what it
`expects()`, `verify( $secret, $token, $ip, Expect )`, its key shapes and test
keys, its privacy links and its own words (`message( 'name' )`, `'company'`,
`'dashboard'`, `'keys_url'`). On its own:

```php
use SugarCommerce\Security\BotCheck\Expect;

$answer = Providers::get( 'recaptcha' )->verify( $secret, $token, $ip, new Expect( [ 'shop.example.com' ], 'checkout', 0.5 ) );
// $answer->success, ->reason, ->score, ->misconfigured(), ->unavailable(), ->stale()
```

### Turnstile, as it was

`Turnstile\Turnstile` is a `BotCheck` with Cloudflare fixed and switched by its
`enabled` option, under its old names (`{id}_turnstile_*` hooks, the
`turnstile` field, `Turnstile\Widget` with its `data-turnstile-*` markup, and
`assets/js/turnstile.js`, which is the same module). Deprecated, not removed:
code written for it keeps working.

```php
use SugarCommerce\Security\Turnstile\Turnstile;

$turnstile = Turnstile::register( [ 'id' => 'members', 'enabled' => fn() => (bool) get_option( 'members_turnstile' ) /* , keys, places */ ] );
```

`Turnstile\Verifier` is Cloudflare's server check on its own:
`( new Verifier( $secret ) )->for_hostnames( 'shop.example.com' )->passes( $token, $ip )`.

## Two-factor codes

```php
use SugarCommerce\Security\TwoFactor\{Totp, RecoveryCodes};

$totp   = new Totp();
$secret = $totp->generate_secret();                                   // store against the user
$uri    = $totp->enrolment_uri( $secret, $user->user_email, 'My Shop' ); // show as a QR code

$step = $totp->verify_after( $code, $secret, (int) $last_step );     // null: wrong, or replayed

$codes  = RecoveryCodes::generate();          // show once
$hashes = RecoveryCodes::hash_all( $codes );  // store these
$index  = RecoveryCodes::verify( $typed, $hashes ); // consume that one
```

RFC 6238, checked against its reference vectors. Leave the algorithm on SHA-1:
several apps ignore anything else.

## Codes sent by email

Six digits sent to an address -- to confirm it at a checkout, or as a second
factor at sign-in. This makes, keeps and checks the code; who gets one and the
email itself are yours.

```php
use SugarCommerce\Security\OneTimeCode;
use SugarCommerce\Security\OneTimeCode\Transients;
use SugarCommerce\Security\Models\OneTimeCode\Outcome;

$codes = new OneTimeCode( $limiter, new Transients( 'myplugin_code_' ), name: 'login' );

// Slot: where it is kept (a user, a basket). Subject: who it is sent to.
$issued = $codes->issue( (string) $user->ID, $email, [ 'remember' => true ] );

if ( $issued->limited() ) { /* too many sent; try later */ }
if ( $issued->ok() ) { wp_mail( $email, 'Your code', $issued->code ); }

$result = $codes->verify( (string) $user->ID, $email, $typed ); // "123 456" is fine
match ( $result->outcome ) {
    Outcome::Accepted => sign_in( $user, $result->data ),  // used up now
    Outcome::Wrong    => 'That code is not right.',
    Outcome::Expired  => 'That code has run out. Ask for a new one.',
    Outcome::Spent    => 'Too many tries. Ask for a new one.',
};
```

Kept only as an HMAC bound to the slot and the subject, so a code for one
address never checks out for another and a database dump has nothing to type
in. Ten minutes, five guesses and three sends by default (`lifetime:`,
`tries:`, `sends:`, `digits:`), the guesses counted by the limiter *before*
the comparison so five at once are five; a limiter that cannot count refuses.
A new code replaces the last and starts its guesses again -- but not the
subject's day: ten codes and twenty wrong guesses a day for one subject,
whatever slot or code (`daily:`, `misses:`), so asking for code after code
does not buy more guesses at an address. `Spent` once those are gone.

Where the form must not say which addresses it knows, issue a decoy for the
ones it does not -- `issue( $slot, $email, decoy: true )` -- send nothing, and
the answers match: the same send limit, the same record, and `Wrong` for every
guess. Keep the record anywhere with a `OneTimeCode\Store` of your own (user
meta, a session); `Transients` is the default kind.

## Forms and visitors

```php
use SugarCommerce\Security\{FormGuard, Hash};
use SugarCommerce\Security\Tokens\Signer;

$guard = new FormGuard( Signer::site( 'forms' ), 'contact' );
// Draw hidden FormGuard::STAMP => $guard->stamp(), and an empty, hidden FormGuard::TRAP.
if ( FormGuard::trapped( $_POST[ FormGuard::TRAP ] ?? '' ) || ! $guard->human( $_POST[ FormGuard::STAMP ] ?? '' ) ) { … }

$visitor = Hash::site( 'visitors' )->ip( $ip ); // keyed: comparable, not reversible
```

A person needs three seconds and a page goes stale after a day; both are the constructor's
(`new FormGuard( $signer, 'checkout', 1.0, DAY_IN_SECONDS )`). The stamp is kept to the millisecond, so a
minimum of `1.0` is a whole second and `0` checks only that the stamp is ours and fresh. Bind a stamp to
something of the visitor's -- a basket, a session -- with `$guard->stamp( $basket_token )` and
`$guard->human( $stamp, $basket_token )`, and one collected once is no use for every request; only a digest
of the value is signed into the stamp, so a credential never travels in it.

## SVG somebody else wrote

An SVG inlined into a page runs its scripts and event handlers with the page's
privileges -- in the admin, an administrator's. `Svg` parses it as XML (no
network, no entities, no DOCTYPE, 64 KB at most) and rebuilds it from an
allow-list of shapes and presentation attributes: scripts, event handlers,
`<style>`, `<foreignObject>`, links, images, animation and text are dropped,
and a `href` or `url()` may only point inside the SVG. sugarcommerce/fields'
icon sets print every icon through it.

```php
use SugarCommerce\Security\Svg;

$clean = Svg::sanitize( $markup );                       // '' when it is not an SVG worth drawing
echo Svg::render( $clean, [ 'size' => 20 ] );            // decorative: aria-hidden
echo Svg::render( $clean, [ 'label' => 'Cart' ] );       // an image named "Cart"
```

## Countries a rule looks at twice

Two point-in-time lists, kept as data in `data/country-risk.php`: territories
with elevated payment-fraud rates, and territories under comprehensive
(OFAC) sanctions. Policy, not geography -- sugarcommerce/geo names the
countries; `CountryRisk` says which ones a fraud rule should weigh.

```php
use SugarCommerce\Security\CountryRisk;

CountryRisk::is_high_risk( 'ng' );    // true -- a signal to weigh, never a reason to refuse on its own
CountryRisk::is_sanctioned( 'KP' );   // true -- a coarse first gate, not a compliance product
CountryRisk::high_risk();             // [ 'BY', 'BD', … ] codes; names from geo's Countries::all()
CountryRisk::sanctioned();            // [ 'CU', 'IR', 'KP', 'RU', 'SY', 'VE' ]
```

## Freezing the clock

Everything here that asks the time reads `SugarCommerce\Dates\Clock`, so a test
can see a link expire, a window roll over or a code change without waiting:
`Clock::freeze( 1_800_000_000 )`, `Clock::advance( 61 )`, `Clock::reset()`.

## Security

What each part defends against:

* **A forged or edited link** — HMAC-SHA256 under a key derived per purpose, compared in constant time; a forged token is never reported as `Expired`.
* **A link used for another purpose** — the namespace is mixed into the key, so a `password-reset` token never verifies as a `magic-link`.
* **A guessable secret** — a signing secret, a retired one, a derived signer's shared secret or a cipher key of your own under 32 bytes throws; placeholder salts are never used as key material.
* **A leaked database dump** — AES-256-GCM, so a value altered in the database fails to decrypt instead of decrypting to something else; each purpose has its own key.
* **Secrets in logs and bug reports** — `var_dump()` and `print_r()` show `[redacted]`, and every secret argument is a `#[\SensitiveParameter]`.
* **A burst of attempts** — one atomic increment per attempt; an IPv6 caller counts as its /64; a caller with nothing to count against counts against their address; a counter that cannot count refuses by default.
* **A script at a form** — a bot-check token is held to the site's hostnames, its form (where the service names one), one use and, for reCAPTCHA v3, the site's score; a 4xx from the service is a refusal, so a visitor cannot make the check "unavailable" and slip through a policy that fails open.
* **A form stamp collected once and replayed** — a FormGuard stamp is signed, namespaced to its form, timed to the millisecond and, when bound, good only for the basket or session it was drawn for, compared in constant time; the bound value itself is never in the stamp.
* **A replayed or guessed two-factor code** — compared in constant time across the whole window; `verify_after()` refuses a step already used; recovery codes are stored with `password_hash()`.
* **A guessed or reused emailed code** — kept as an HMAC bound to its slot and subject, guesses counted atomically before the comparison, used up when accepted, sends and wrong guesses per address limited by the hour and the day; a decoy answers exactly as a real code does.
* **A hostile SVG** — rebuilt from an allow-list after an XML parse that fetches nothing and refuses a DOCTYPE (so no entity expansion or external entity); event handlers, scripts, styles and outside links are dropped, not escaped.
* **A stolen key table** — API keys are stored as digests, compared in constant time; visitor addresses are kept as keyed hashes.

## Layout

`Tokens/` signed links, `Encryption/` the cipher and `Secrets`, `RateLimit/`
the limiter and its stores, `BotCheck/` the bot check and its `Providers/`,
`Turnstile/` Cloudflare Turnstile under its old names, `TwoFactor/`
TOTP and recovery codes, `OneTimeCode/` where an emailed code is kept, and at the top the small pieces (`Keys`, `Random`,
`Code`, `OneTimeCode`, `ApiKey`, `Uuid`, `Hash`, `FormGuard`, `Svg`, `CountryRisk`, whose lists are `data/country-risk.php`). `Models/` holds the data
shapes and nothing that does work, by the same areas: a rate-limit `Decision`, a
verified `Token` and why one was refused (`Tokens/Reason`), a bot-check
`Verification` with its `Reason` and `ErrorCode` (and Turnstile's own), the TOTP
`Algorithm`, and an emailed code's `Issued`, `Result` and `Outcome`. `Traits/<Class>/` holds the jobs a larger class is split into.

## Requirements

* PHP 8.3 or later
* WordPress 7.2 or later
* The OpenSSL extension

## License

GPL-2.0-or-later
