/**
 * Cloudflare Turnstile in a form, by the module's old name.
 *
 * The library's one script is bot-check.js, which draws Turnstile,
 * reCAPTCHA and hCaptcha alike; this is it for a plugin whose module still
 * points here (Turnstile\Widget). A configuration that names no provider
 * is Turnstile.
 *
 * @deprecated 1.1.0 Import bot-check.js.
 */

export { mount } from './bot-check.js';
