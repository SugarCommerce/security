<?php
/**
 * What a site using a bot check should say in its privacy policy.
 *
 * @package     SugarCommerce\Security
 * @copyright   Copyright (c) 2026, ArrayPress Limited
 * @license     GPL-2.0-or-later
 * @since       1.1.0
 */

declare( strict_types=1 );

namespace SugarCommerce\Security\BotCheck;

/**
 * A suggested paragraph, offered in WordPress's privacy policy guide.
 *
 * Each service talks to a company the visitor may not expect: their
 * browser loads a script from it, and the site then sends it the result
 * with the visitor's IP address. The owner is the one who has to say so,
 * and this hands them the words (Settings > Privacy > the policy guide),
 * in the chosen service's own: what each says it does with what it is
 * sent differs, and each paragraph claims no more than its company does.
 *
 * Offered whether or not the check is on, as the guide is read once,
 * usually before anything is switched on: with nothing chosen, a
 * paragraph for each service the plugin offers, each saying when it
 * applies.
 *
 * @since 1.1.0
 */
readonly class PrivacyText {

	/**
	 * The paragraph for one plugin's bot check.
	 *
	 * @param BotCheck $check Its configuration.
	 *
	 * @since 1.1.0
	 */
	public function __construct( protected BotCheck $check ) {
	}

	/**
	 * Offer the paragraph to the privacy policy guide, on admin_init.
	 *
	 * @return void
	 * @since 1.1.0
	 */
	public function init(): void {
		add_action( 'admin_init', array( $this, 'register' ) );
	}

	/**
	 * Offer the paragraph, under the plugin's name.
	 *
	 * @return void
	 * @since 1.1.0
	 */
	public function register(): void {
		if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
			wp_add_privacy_policy_content( (string) $this->check->option( 'label' ), wp_kses_post( $this->content() ) );
		}
	}

	/**
	 * The paragraph: the chosen service's, or each offered one's.
	 *
	 * @return string Markup, in the guide's own classes.
	 * @since 1.1.0
	 */
	public function content(): string {
		$chosen    = $this->check->provider();
		$providers = null === $chosen ? $this->check->offered() : array( $chosen );

		return implode( '', array_map( array( $this, 'paragraph' ), $providers ) );
	}

	/**
	 * One service's paragraph.
	 *
	 * @param Provider $provider The service.
	 *
	 * @return string
	 * @since 1.1.0
	 */
	private function paragraph( Provider $provider ): string {
		$links = $provider->privacy_links();

		return '<h2>' . esc_html( $this->check->message( 'privacy_title', $provider ) ) . '</h2>'
			. '<p class="privacy-policy-tutorial">' . esc_html( $this->check->message( 'privacy_tutorial', $provider ) ) . '</p>'
			. '<p><strong class="privacy-policy-tutorial">' . esc_html( $this->check->message( 'privacy_suggested', $provider ) ) . '</strong> '
			. sprintf(
				esc_html( $this->check->message( 'privacy_text', $provider ) ),
				'<a href="' . esc_url( $links['policy'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $this->check->message( 'privacy_policy_link', $provider ) ) . '</a>',
				'<a href="' . esc_url( $links['second'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $this->check->message( 'privacy_addendum', $provider ) ) . '</a>'
			)
			. '</p>';
	}
}
