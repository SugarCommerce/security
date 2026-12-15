<?php
/**
 * Code::from_pattern().
 *
 * @package   SugarCommerce\Security
 * @copyright Copyright (c) 2026, ArrayPress Limited
 * @license   GPL-2.0-or-later
 * @since     1.0.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\Tests\Generate;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SugarCommerce\Security\Code;

final class CodePatternTest extends TestCase {

	private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

	public function test_fills_each_placeholder_and_keeps_the_rest(): void {
		$code = Code::from_pattern( 'KEY-XXXX-XXXX', self::UPPER );

		$this->assertMatchesRegularExpression( '/^KEY-[A-Z0-9]{4}-[A-Z0-9]{4}$/', $code );
	}

	public function test_the_alphabet_is_used_as_given(): void {
		$this->assertMatchesRegularExpression( '/^[0-9a-f]{8}$/', Code::from_pattern( 'XXXXXXXX', '0123456789abcdef' ) );
	}

	public function test_a_lowercase_x_is_kept_with_the_default_placeholder(): void {
		$this->assertMatchesRegularExpression( '/^x[A-Z0-9]x$/', Code::from_pattern( 'xXx', self::UPPER ) );
	}

	public function test_a_placeholder_of_the_callers_choice(): void {
		$this->assertMatchesRegularExpression( '/^XX-[ab]{3}$/', Code::from_pattern( 'XX-###', 'ab', '#' ) );
	}

	public function test_a_one_character_alphabet_fills_with_that_character(): void {
		$this->assertSame( 'Z-ZZ', Code::from_pattern( 'X-XX', 'Z' ) );
	}

	public function test_multibyte_text_around_the_placeholders_is_kept(): void {
		$this->assertMatchesRegularExpression( '/^Café-[A-Z0-9]{2}$/u', Code::from_pattern( 'Café-XX', self::UPPER ) );
	}

	public function test_every_character_of_the_alphabet_comes_up(): void {
		$all = '';

		for ( $i = 0; $i < 50; $i++ ) {
			$all .= Code::from_pattern( str_repeat( 'X', 20 ), 'abcd' );
		}

		$this->assertSame( array( 'a', 'b', 'c', 'd' ), array_map( 'chr', array_keys( count_chars( $all, 1 ) ) ) );
	}

	public function test_codes_do_not_repeat(): void {
		$codes = array();

		for ( $i = 0; $i < 200; $i++ ) {
			$codes[] = Code::from_pattern( 'XXXX-XXXX-XXXX', self::UPPER );
		}

		$this->assertCount( 200, array_unique( $codes ) );
	}

	/**
	 * @return array<string, array{0: string, 1: string, 2: string}>
	 */
	public static function refused(): array {
		return array(
			'empty alphabet'            => array( 'XXXX', '', 'X' ),
			'repeated character'        => array( 'XXXX', 'ABCA', 'X' ),
			'space in the alphabet'     => array( 'XXXX', 'AB C', 'X' ),
			'non-ASCII alphabet'        => array( 'XXXX', 'ABÉ', 'X' ),
			'no placeholder'            => array( 'ABCD-EFGH', self::UPPER, 'X' ),
			'only a lowercase x'        => array( 'xxxx', self::UPPER, 'X' ),
			'empty pattern'             => array( '', self::UPPER, 'X' ),
			'empty placeholder'         => array( 'XXXX', self::UPPER, '' ),
			'two-character placeholder' => array( 'XXXX', self::UPPER, 'XX' ),
			'space placeholder'         => array( '    ', self::UPPER, ' ' ),
		);
	}

	#[DataProvider( 'refused' )]
	public function test_refuses( string $pattern, string $alphabet, string $placeholder ): void {
		$this->expectException( InvalidArgumentException::class );

		Code::from_pattern( $pattern, $alphabet, $placeholder );
	}

	public function test_the_refusal_names_the_placeholder_escaped(): void {
		$this->expectException( InvalidArgumentException::class );
		$this->expectExceptionMessage( 'A code pattern needs at least one &lt; to fill.' );

		Code::from_pattern( 'ABCD', self::UPPER, '<' );
	}
}
