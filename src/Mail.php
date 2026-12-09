<?php
/**
 * The one email layout every mail of this add-on uses: the AI With Me wordmark, one white card with
 * a heading, one plain line and one button, then a quiet footer. Table layout with inline styles, so Gmail, Apple Mail
 * and Outlook show it the same, and a plain-text part with the same words for a reader that shows no HTML.
 *
 * @package AIWithMeAgentLogin
 */

namespace AIWithMeAgentLogin;

defined( 'ABSPATH' ) || exit;

final class Mail {

	/** The type for every line of text in the layout: Inter where the reader has it, else the system's own. */
	private const FONT = "font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;";

	/**
	 * Sends one message in the layout: HTML, with the plain-text part set on the mailer for this send only.
	 *
	 * @param string                                                                  $to      The address.
	 * @param string                                                                  $subject The subject.
	 * @param array{heading: string, line: string, code?: string, action: string, url: string, footer: string} $parts The words and the link.
	 * @return bool Whether wp_mail accepted the message.
	 */
	public static function send( string $to, string $subject, array $parts ): bool {
		$text = self::text( $parts );
		$alt  = static function ( $phpmailer ) use ( $text ): void {
			$phpmailer->AltBody = $text; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer's own property.
		};
		add_action( 'phpmailer_init', $alt );
		try {
			return wp_mail( $to, $subject, self::html( $parts ), array( 'Content-Type: text/html; charset=UTF-8' ) );
		} finally {
			remove_action( 'phpmailer_init', $alt );
		}
	}

	/**
	 * The HTML part.
	 *
	 * @param array{heading: string, line: string, code?: string, action: string, url: string, footer: string} $parts The words and the link.
	 */
	public static function html( array $parts ): string {
		$font = self::FONT;
		$href = esc_attr( esc_url_raw( $parts['url'] ) );
		$show = esc_html( esc_url_raw( $parts['url'] ) );
		$html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
			. '<meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>' . esc_html( $parts['heading'] ) . '</title></head>'
			. '<body style="margin:0;padding:0;background:#F5F5F7;">'
			. '<div style="display:none;max-height:0;overflow:hidden;">' . esc_html( $parts['line'] ) . '</div>'
			. '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#F5F5F7;"><tr><td align="center" style="padding:40px 16px;">'
			. '<!--[if mso]><table role="presentation" width="520" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->'
			. '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;">'
			. '<tr><td style="padding:0 8px 20px;' . $font . 'font-size:17px;font-weight:600;letter-spacing:-0.01em;color:#1D1D1F;">AI With Me</td></tr>'
			. '<tr><td style="background:#FFFFFF;border-radius:20px;padding:36px 32px;' . $font . '">'
			. '<h1 style="margin:0 0 12px;' . $font . 'font-size:24px;line-height:1.25;font-weight:600;color:#1D1D1F;">' . esc_html( $parts['heading'] ) . '</h1>'
			. '<p style="margin:0 0 28px;' . $font . 'font-size:16px;line-height:1.5;font-weight:400;color:#515154;">' . esc_html( $parts['line'] ) . '</p>'
			. self::code_block( $parts )
			. '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td style="border-radius:12px;background:#0071E3;">'
			. '<a href="' . $href . '" style="display:inline-block;padding:14px 26px;' . $font . 'font-size:16px;font-weight:600;line-height:1.2;color:#FFFFFF;text-decoration:none;border-radius:12px;">' . esc_html( $parts['action'] ) . '</a>'
			. '</td></tr></table>'
			. '<p style="margin:28px 0 0;' . $font . 'font-size:13px;line-height:1.5;color:#515154;">' . esc_html__( 'If the button does not work, paste this address into your browser:', 'ai-with-me-agent-login' )
			. '<br><a href="' . $href . '" style="color:#0066CC;word-break:break-all;">' . $show . '</a></p>'
			. '</td></tr>'
			. '<tr><td style="padding:20px 8px 0;' . $font . 'font-size:12px;line-height:1.5;color:#6E6E73;">' . esc_html( $parts['footer'] ) . '</td></tr>'
			. '</table>'
			. '<!--[if mso]></td></tr></table><![endif]-->'
			. '</td></tr></table></body></html>';
		// A line between tags, so no line nears the 998-character limit of a mail line. Every value is escaped, so no
		// value holds a raw "><" this could split.
		return str_replace( '><', ">\n<", $html );
	}

	/**
	 * The plain-text part: the same words, the link written out in full.
	 *
	 * @param array{heading: string, line: string, code?: string, action: string, url: string, footer: string} $parts The words and the link.
	 */
	public static function text( array $parts ): string {
		$code = isset( $parts['code'] ) ? 'Code: ' . $parts['code'] . "\n\n" : '';
		return "AI With Me\n\n" . $parts['heading'] . "\n\n" . $parts['line'] . "\n\n" . $code . $parts['action'] . ': ' . esc_url_raw( $parts['url'] ) . "\n\n--\n" . $parts['footer'] . "\n";
	}

	/**
	 * The code, when the message carries one: a large monospace block above the button, so an agent that reads only text can type it.
	 *
	 * @param array{code?: string} $parts The words and the link.
	 */
	private static function code_block( array $parts ): string {
		if ( ! isset( $parts['code'] ) ) {
			return '';
		}
		return '<p style="margin:0 0 28px;padding:16px 20px;background:#F5F5F7;border-radius:12px;font-family:SFMono-Regular,Menlo,Consolas,\'Liberation Mono\',monospace;font-size:28px;line-height:1.2;font-weight:600;letter-spacing:0.12em;color:#1D1D1F;text-align:center;">'
			. esc_html( $parts['code'] ) . '</p>';
	}

	/** The site's name as people read it, for headings and footers. */
	public static function site_name(): string {
		return wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
	}
}
