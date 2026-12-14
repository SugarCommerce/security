<?php
/**
 * Signed links in a plugin that leaves the bot check out.
 *
 * The README's Strauss recipe (`exclude_from_copy`) drops the bot-check
 * and Turnstile folders -- the code that calls Cloudflare, Google and
 * hCaptcha -- and their scripts. This copies the package the way Strauss
 * would with that recipe, then loads what is left in a fresh PHP process
 * that cannot see the full copy: every remaining class must load, and a
 * Signer must sign and verify.
 *
 * @package SugarCommerce\Security
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests\Tokens;

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

final class WithoutBotCheckTest extends TestCase {

	/**
	 * The README's recipe, as a plugin writes it in
	 * `extra.strauss.exclude_from_copy.file_patterns`.
	 */
	private const array PATTERNS = array(
		'^sugarcommerce/security/src/BotCheck/',
		'^sugarcommerce/security/src/Turnstile/',
		'^sugarcommerce/security/src/Traits/BotCheck/',
		'^sugarcommerce/security/src/Models/BotCheck/',
		'^sugarcommerce/security/src/Models/Turnstile/',
		'^sugarcommerce/security/assets/',
	);

	private string $root = '';

	protected function setUp(): void {
		$this->root = sys_get_temp_dir() . '/sc-security-' . bin2hex( random_bytes( 6 ) );
	}

	protected function tearDown(): void {
		if ( is_dir( $this->root ) ) {
			foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $this->root, RecursiveDirectoryIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST ) as $file ) {
				$file->isDir() ? rmdir( $file->getPathname() ) : unlink( $file->getPathname() );
			}

			rmdir( $this->root );
		}
	}

	public function test_the_recipe_leaves_out_every_outside_call_and_script(): void {
		$copied = $this->copy();

		foreach ( $copied as $path ) {
			$this->assertDoesNotMatchRegularExpression( '~/(BotCheck|Turnstile)/~', $path );
			$this->assertStringNotContainsString( 'wp_remote_', (string) file_get_contents( $this->root . '/' . $path ), $path . ' calls out.' );
		}

		$this->assertContains( 'sugarcommerce/security/src/Tokens/Signer.php', $copied );
		$this->assertNotContains( 'sugarcommerce/security/assets/js/bot-check.js', $copied );
	}

	public function test_signer_and_everything_left_loads_and_works(): void {
		$copied  = $this->copy();
		$classes = array();

		foreach ( $copied as $path ) {
			if ( preg_match( '~^sugarcommerce/security/src/(.+)\.php$~', $path, $match ) ) {
				$classes[] = 'SugarCommerce\\Security\\' . str_replace( '/', '\\', $match[1] );
			}
		}

		$script = $this->root . '/run.php';

		file_put_contents( $script, $this->script( $classes ) );

		$output = array();
		$status = 0;

		exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $script ) . ' 2>&1', $output, $status );

		$this->assertSame( 0, $status, implode( "\n", $output ) );
		$this->assertSame( array( 'loaded ' . count( $classes ), 'signed and verified' ), $output );
	}

	/**
	 * Copy the package as Strauss would with the recipe.
	 *
	 * @return list<string> The vendor-relative paths copied.
	 */
	private function copy(): array {
		$package = dirname( __DIR__, 2 );
		$copied  = array();

		foreach ( array( 'src', 'assets', 'data' ) as $folder ) {
			foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $package . '/' . $folder, RecursiveDirectoryIterator::SKIP_DOTS ) ) as $file ) {
				$relative = 'sugarcommerce/security/' . substr( $file->getPathname(), strlen( $package ) + 1 );

				if ( self::excluded( $relative ) ) {
					continue;
				}

				$target = $this->root . '/' . $relative;

				if ( ! is_dir( dirname( $target ) ) ) {
					mkdir( dirname( $target ), 0777, true );
				}

				copy( $file->getPathname(), $target );
				$copied[] = $relative;
			}
		}

		sort( $copied );

		return $copied;
	}

	/**
	 * Whether Strauss leaves a file out: each pattern is wrapped in `#`
	 * delimiters, as Strauss does when it has none, and matched against
	 * the vendor-relative path.
	 *
	 * @param string $path Vendor-relative.
	 *
	 * @return bool
	 */
	private static function excluded( string $path ): bool {
		foreach ( self::PATTERNS as $pattern ) {
			if ( 1 === preg_match( '#' . $pattern . '#', $path ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * The child process: autoloads the copy and the dates package only.
	 *
	 * @param list<string> $classes Every class left in the copy.
	 *
	 * @return string
	 */
	private function script( array $classes ): string {
		$security = var_export( $this->root . '/sugarcommerce/security/src/', true );
		$dates    = var_export( dirname( __DIR__, 2 ) . '/vendor/sugarcommerce/dates/src/', true );
		$list     = var_export( $classes, true );

		return <<<PHP
<?php
declare( strict_types=1 );

define( 'ABSPATH', __DIR__ . '/' );

function esc_html( \$text ) { return \$text; }

spl_autoload_register(
	static function ( string \$class ): void {
		foreach ( array( 'SugarCommerce\\\\Security\\\\' => {$security}, 'SugarCommerce\\\\Dates\\\\' => {$dates} ) as \$prefix => \$dir ) {
			if ( str_starts_with( \$class, \$prefix ) ) {
				\$file = \$dir . str_replace( '\\\\', '/', substr( \$class, strlen( \$prefix ) ) ) . '.php';

				if ( is_file( \$file ) ) {
					require \$file;
				}
			}
		}
	}
);

foreach ( {$list} as \$class ) {
	if ( ! class_exists( \$class ) && ! interface_exists( \$class ) && ! trait_exists( \$class ) && ! enum_exists( \$class ) ) {
		echo "missing \$class\\n";
		exit( 1 );
	}
}

echo 'loaded ' . count( {$list} ) . "\\n";

\$signer = new SugarCommerce\\Security\\Tokens\\Signer( str_repeat( 'k', 32 ) );
\$token  = \$signer->sign( 'download', array( 'order' => 42 ), 600 );
\$ok     = \$signer->verify( 'download', \$token );

echo null !== \$ok && 42 === \$ok->payload['order'] ? "signed and verified\\n" : "verify failed\\n";
PHP;
	}
}
