/**
 * A bot check in a form -- Cloudflare Turnstile, Google reCAPTCHA or
 * hCaptcha: drawing the widget, and handing its token over when the form
 * is sent.
 *
 * The service's script is on the page already, put there by PHP and asked
 * not to draw anything by itself. This draws a widget into a slot when a
 * form wants one -- which may be long after the page loaded -- and looks
 * after it from then on. A form does the same whichever service it is:
 * `mount()` the slot with the configuration PHP gave it, and `take()` a
 * token when the form is sent.
 *
 * How the token is come by is the configuration's `mode`:
 *
 *   - `managed`   Turnstile: runs by itself, asks for a tick when it must.
 *   - `checkbox`  reCAPTCHA v2 and hCaptcha: a box the visitor ticks.
 *   - `invisible` reCAPTCHA v2 invisible: run when the form is sent, with
 *                 a picture challenge when Google is unsure.
 *   - `score`     reCAPTCHA v3: run when the form is sent; never a challenge.
 *
 * A widget is in one of these states, and a form only has to ask for the
 * token to find out which:
 *
 *   - `loading`     The service's script has not arrived yet.
 *   - `ready`       Nothing yet: a token is made when the form asks.
 *   - `working`     The check is running.
 *   - `solved`      There is a token. It is good for a few minutes, once.
 *   - `interactive` The visitor has been asked to tick a box.
 *   - `failed`      The service could not check this visitor.
 *   - `blocked`     The service's script never arrived: a content blocker,
 *                   or no connection.
 *
 * The slot takes up no room until the widget has something to show (the
 * `is-visible` class), so a check that passes by itself moves nothing.
 */

/**
 * How long a form waits for a check that is still running, in
 * milliseconds, before telling the visitor to try again.
 */
const PATIENCE = 12000;

/**
 * How long a form waits for a check run when it was sent, which may put a
 * picture challenge in front of the visitor. A token is good for two
 * minutes; a challenge left longer than this has been walked away from.
 */
const CHALLENGE = 60000;

/**
 * How long the service's script is waited for after the page has finished
 * loading, in milliseconds. It is deferred, so by then it has either run
 * or failed.
 */
const GRACE = 1500;

/**
 * Where each service puts itself, and how to tell it has arrived.
 */
const SERVICES = {
	turnstile: {
		global: 'turnstile',
		arrived: ( api ) => typeof api.render === 'function',
	},
	recaptcha: {
		global: 'grecaptcha',

		// Google's script defines `grecaptcha.ready` first and the rest
		// once its second script has run; ready() says when that is.
		arrived: ( api ) => typeof api.ready === 'function',
		settle: ( api ) =>
			new Promise( ( resolve ) => api.ready( () => resolve( api ) ) ),
	},
	hcaptcha: {
		global: 'hcaptcha',
		arrived: ( api ) => typeof api.render === 'function',
	},
};

const arriving = {};

/**
 * The service's script, once it has run.
 *
 * It tells nobody when it fails to load, so this watches for it: an error
 * on the script element when that is seen, and otherwise a page that has
 * finished loading without it.
 *
 * @param {string} id      The id of the script element.
 * @param {Object} service From SERVICES.
 * @return {Promise<Object>} The service's API. Rejects when it is not coming.
 */
function arrival( id, service ) {
	const present = () => {
		const found = window[ service.global ];

		return found && service.arrived( found ) ? found : null;
	};

	if ( arriving[ id ] ) {
		return arriving[ id ];
	}

	arriving[ id ] = new Promise( ( resolve, reject ) => {
		const tag = document.getElementById( id );
		const started = Date.now();
		let loaded = 0;
		let done = false;

		const give = ( found ) => {
			if ( done ) {
				return;
			}

			done = true;

			if ( found ) {
				resolve( service.settle ? service.settle( found ) : found );
			} else {
				// Asked again by the next widget: the visitor may have
				// come back on line.
				delete arriving[ id ];
				reject( new Error( 'blocked' ) );
			}
		};

		if ( tag ) {
			tag.addEventListener( 'error', () => give( null ) );
		}

		const look = () => {
			const found = present();

			if ( found ) {
				give( found );

				return;
			}

			if ( document.readyState === 'complete' && ! loaded ) {
				loaded = Date.now();
			}

			if (
				! tag ||
				( loaded && Date.now() - loaded > GRACE ) ||
				Date.now() - started > PATIENCE
			) {
				give( null );

				return;
			}

			window.setTimeout( look, 100 );
		};

		look();
	} );

	return arriving[ id ];
}

/**
 * `light` or `dark` for a service that has no `auto`, from the visitor's
 * own setting.
 *
 * @param {string} theme As configured.
 * @return {string} The theme to draw.
 */
function colours( theme ) {
	if ( theme !== 'auto' ) {
		return theme;
	}

	return window.matchMedia &&
		window.matchMedia( '(prefers-color-scheme: dark)' ).matches
		? 'dark'
		: 'light';
}

/**
 * What the service's render() is given, with its callbacks.
 *
 * @param {string} provider `turnstile`, `recaptcha` or `hcaptcha`.
 * @param {Object} params   From PHP.
 * @param {number} room     How wide the form is, in pixels.
 * @param {Object} on       What to do: `solved`, `expired`, `failed`, `asking`, `asked`, `closed`.
 * @return {Object} The parameters.
 */
function parameters( provider, params, room, on ) {
	if ( provider === 'turnstile' ) {
		return {
			...params,

			// A form in a column too narrow for the usual widget gets the
			// small one: 150px wide where the other needs 300.
			size: room && room < 300 ? 'compact' : params.size,

			// The token goes with the form's own request, not in a hidden
			// field of Cloudflare's making.
			'response-field': false,

			// Expiry is handled here and only here.
			'refresh-expired': 'never',

			callback: on.solved,
			'expired-callback': on.expired,
			'timeout-callback': on.expired,
			'error-callback': on.failed,
			'unsupported-callback': on.failed,
			'before-interactive-callback': on.asking,
			'after-interactive-callback': on.asked,
		};
	}

	const { action, ...rest } = params;
	const drawn = {
		...rest,
		callback: on.solved,
		'expired-callback': on.expired,
		'error-callback': on.failed,
	};

	if ( drawn.theme ) {
		drawn.theme = colours( drawn.theme );
	}

	// The box is 304px wide; the compact one fits a narrow column.
	if ( drawn.size === 'normal' && room && room < 304 ) {
		drawn.size = 'compact';
	}

	if ( provider === 'hcaptcha' ) {
		drawn[ 'chalexpired-callback' ] = on.expired;
		drawn[ 'close-callback' ] = on.closed;
	}

	return drawn;
}

/**
 * Draw a widget in a slot.
 *
 * @param {Element}                slot       The slot: the element with `data-place`.
 * @param {Object}                 config     From PHP: `provider`, `mode`, `params`, `script`, `messages`.
 * @param {function(string): void} [onChange] Called with the new state whenever it changes.
 * @return {Object} `take()`, `reset()`, `remove()`, `focus()` and `message()`.
 */
export function mount( slot, config, onChange = () => {} ) {
	const provider = SERVICES[ config.provider ]
		? config.provider
		: 'turnstile';
	const service = SERVICES[ provider ];
	const params = config.params || {};
	const mode = config.mode || 'managed';

	// Made when the form asks, rather than kept fresh in the background.
	const asked = mode === 'invisible' || mode === 'score';

	// The box inside the slot: marked as such by the library's markup, or
	// the first child of a plugin's own template.
	const box =
		slot.querySelector(
			'[data-bot-check-widget], [data-turnstile-widget]'
		) ||
		slot.firstElementChild ||
		slot;
	const always = mode === 'checkbox' || params.appearance === 'always';

	let status = 'loading';
	let token = '';
	let id = null;
	let client = null;
	let gone = false;
	let waiting = [];

	// Whether the widget has something on show. Once it has asked the
	// visitor for anything it stays, so the form does not jump twice.
	let shown = false;

	const set = ( next, value = '' ) => {
		if ( gone ) {
			return;
		}

		status = next;
		token = value;
		shown =
			shown ||
			( always && next !== 'loading' && next !== 'blocked' ) ||
			next === 'interactive';

		slot.classList.toggle( 'is-visible', shown );

		// Whoever is waiting for a token is told as soon as there is an
		// answer either way.
		if ( next !== 'loading' && next !== 'working' ) {
			const told = waiting;

			waiting = [];
			told.forEach( ( { resolve, reject, timer } ) => {
				window.clearTimeout( timer );

				if ( next === 'solved' ) {
					resolve( value );
				} else {
					reject( next );
				}
			} );
		}

		onChange( next );
	};

	// Where a token comes from once it has been used or has run out.
	const fresh = () => {
		if ( asked ) {
			set( 'ready' );
		} else if ( mode === 'checkbox' ) {
			set( 'interactive' );
		} else {
			set( 'working' );
		}
	};

	const start = () => {
		if ( mode === 'score' ) {
			client.execute( params.sitekey, { action: params.action } ).then(
				( value ) => set( 'solved', value ),
				() => set( 'failed' )
			);
		} else {
			client.execute( id );
		}
	};

	arrival( config.script, service ).then(
		( found ) => {
			if ( gone ) {
				return;
			}

			client = found;

			// Nothing to draw for a score: Google puts its badge on the
			// page itself.
			if ( mode !== 'score' ) {
				const room = slot.parentElement
					? slot.parentElement.clientWidth
					: 300;

				id = found.render(
					box,
					parameters( provider, params, room, {
						solved: ( value ) => set( 'solved', value ),
						expired: () => {
							if ( provider === 'turnstile' ) {
								set( 'working' );
								found.reset( id );
							} else {
								fresh();
							}
						},
						failed: () => set( 'failed' ),
						asking: () => set( 'interactive' ),
						asked: () => {
							if ( status === 'interactive' ) {
								set( 'working' );
							}
						},
						closed: () => {
							if ( asked && status === 'working' ) {
								set( 'ready' );
							}
						},
					} )
				);
			}

			if ( status === 'loading' ) {
				fresh();
			}
		},
		() => set( 'blocked' )
	);

	return {
		/**
		 * The token, as soon as there is one. For a check run when the form
		 * is sent, this is what runs it.
		 *
		 * @return {Promise<string>} Rejects with the state when there
		 *                           will not be one without the visitor
		 *                           doing something.
		 */
		take() {
			if ( status === 'solved' ) {
				return Promise.resolve( token );
			}

			if ( asked && status === 'ready' ) {
				set( 'working' );
				start();
			} else if ( status !== 'loading' && status !== 'working' ) {
				return Promise.reject( status );
			}

			return new Promise( ( resolve, reject ) => {
				const entry = { resolve, reject, timer: 0 };

				entry.timer = window.setTimeout(
					() => {
						waiting = waiting.filter(
							( other ) => other !== entry
						);

						if ( asked && status === 'working' ) {
							fresh();
						}

						reject( 'slow' );
					},
					asked ? CHALLENGE : PATIENCE
				);

				waiting.push( entry );
			} );
		},

		/**
		 * Throw the token away and check again. A token is single use,
		 * so this follows every request that carried one.
		 */
		reset() {
			if ( gone || ! client ) {
				return;
			}

			if ( id !== null ) {
				client.reset( id );
			}

			fresh();
		},

		/**
		 * Take the widget off the page.
		 */
		remove() {
			if ( id !== null && client ) {
				if ( typeof client.remove === 'function' ) {
					client.remove( id );
				} else {
					// Google has no remove(): the widget is reset and its
					// box emptied.
					client.reset( id );
					box.replaceChildren();
				}
			}

			waiting.forEach( ( { reject, timer } ) => {
				window.clearTimeout( timer );
				reject( 'removed' );
			} );

			waiting = [];
			gone = true;
			slot.classList.remove( 'is-visible' );
		},

		/**
		 * Put the keyboard at the widget, when it is asking for something.
		 */
		focus() {
			// The service keeps its frame where a page's script cannot
			// reach it, so the keyboard is put on the slot, which is
			// named "Security check": the box to tick is the next press
			// of Tab.
			if ( shown ) {
				slot.setAttribute( 'tabindex', '-1' );
				slot.focus();
			}
		},

		/**
		 * What to tell the visitor when there is no token.
		 *
		 * @param {string} why The state take() rejected with.
		 * @return {string} A sentence.
		 */
		message( why ) {
			if ( why === 'blocked' ) {
				return config.messages.blocked;
			}

			// Nothing for the visitor to tick: say so, and what to do.
			if ( why === 'failed' ) {
				return config.messages.failed;
			}

			return config.messages.incomplete;
		},
	};
}
