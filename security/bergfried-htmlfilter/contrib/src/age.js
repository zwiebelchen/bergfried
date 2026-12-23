/* Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * "Are you 18 or older?" answered with yes, only for devices for which the
 * administrator has confirmed that everybody who uses them has reached the age
 * "limit". A question about a higher age is left to the user. Only the simple
 * question with two buttons: a real check of the age (identity card, account,
 * date of birth) is left to the user.
 */
(function (limit) {
    'use strict';
    /* the question itself */
    const ages = new RegExp('(?:' +
        /* "18+", "18 years or older", "16 Jahre alt" */
        '(1[2-9]|2[015])\\s*(?:\\+|(?:years? |jahren? )?(?:old|of age|alt\\b|or older|or over|and over|oder älter|und älter|ans ou plus|anni o più|años o más))' +
        /* "over 18", "mindestens 18", but not "ab 18 Uhr" or "ab 18 €" */
        '|(?:over|under|über|unter|ab|least|mindestens|ich bin|i am|plus de|moins de|avez|tienes|más de|hai|ouder dan)\\s*(1[2-9]|2[015])(?!\\d|[.,]\\d|\\s*(?:€|euro?\\b|uhr|%|pm\\b|stück|\\.\\s*(?:jan|feb|m[aä]|apr|ju|aug|sep|okt|nov|dez)))' +
        ')', 'gi');
    const grown = /volljährig|erwachsene|adults?\b|adultes?\b|adultos?\b|adulti|volwassen|legal age/i;
    /* the highest age that is asked for, 0: this is no question about the age */
    const asked = text => Math.max(grown.test(text) ? 18 : 0, ...Array.from(text.matchAll(ages), x => Number(x[1] || x[2])));
    const yes = [
        /^(ja|yes|oui|sí|si|tak)?[\s,.!:–-]*(ich bin|i am|i['’]m|j['’]ai|tengo|soy|ho|ik ben|mam)\s.*(1[2-9]|2[015])(\D|$)/i,
        /^(ja|yes)?[\s,.!:–-]*(ich bin (volljährig|erwachsen)|i am an adult|i am of legal age)/i,
        /^(ja|yes|oui|sí|si|tak)?[\s,.!:–-]*(over|über|ab|plus de)?\s*(1[2-9]|2[015])\s*(\+|or older|or over|oder älter|years or older|jahre oder älter)/i,
        /^(ja|yes|oui|sí|si|tak)([\s,.!:–-]*(enter|eintreten|betreten|weiter|continue|entrer|entrar))?$/i,
        /^(enter|eintreten|betreten|entrer|entrar)$/i
    ];
    const no = /^(nein|no|non|nee|nie)([\s,.!-]|$)|(unter|under|younger than|jünger als|noch nicht|not yet|not|nicht|moins de|menor|minder|onder)\s.*(1[2-9]|2[015])|^(exit|leave|beenden|verlassen|quitter|salir|esci|verlaten)/i;
    /* these are more than a question, or lead to something else */
    const more = /verif|ausweis|\bident|passport|log ?in|sign|anmeld|registr|geburt|birth|abo|kauf|buy|pay|zahl|€|\$/i;
    const visible = x => x.checkVisibility ? x.checkVisibility({visibilityProperty: true, opacityProperty: true}) : x.offsetParent !== null;
    const words = x => (x.innerText || x.value || '').replace(/\s+/g, ' ').trim();

    function here(x) {
        const link = x.closest('a[href]');
        /* a link to another site would be a service that checks the age */
        return !link || !/^https?:$/.test(link.protocol) || link.hostname === location.hostname;
    }
    function find() {
        const buttons = Array.from(document.querySelectorAll('button, a, [role="button"], input[type="button"], input[type="submit"]')).slice(0, 3000)
            .map(x => [x, words(x)]).filter(x => x[1] && x[1].length <= 60);
        const against = buttons.filter(x => no.test(x[1]) && visible(x[0]));
        if (!against.length) {
            return null;
        }
        for (const [button, text] of buttons) {
            if (no.test(text) || more.test(text) || !yes.some(x => x.test(text)) || !visible(button) || !here(button)) {
                continue;
            }
            /* the other answer is next to it, and both belong to a question about the age */
            let box = button.parentElement;
            for (let i = 0; i < 6 && box && box !== document.documentElement; i++, box = box.parentElement) {
                if (against.some(x => box.contains(x[0]))) {
                    const wanted = asked(words(box));
                    if (wanted > limit) {
                        break;
                    }
                    if (wanted && !box.querySelector('select, input[type="password"], input[type="date"], input[type="number"], input[type="tel"]')) {
                        return button;
                    }
                }
            }
        }
        return null;
    }
    /* a site that asks again and again does not accept the answer */
    const count = function () {
        try {
            const seen = Number(sessionStorage.getItem('bergfried-age') || 0);
            sessionStorage.setItem('bergfried-age', String(seen + 1));
            return seen;
        } catch (e) {
            return 0;
        }
    };
    const end = Date.now() + 15000;
    const timer = setInterval(function () {
        if (Date.now() > end) {
            return clearInterval(timer);
        }
        const button = document.readyState === 'loading' ? null : find();
        if (button) {
            clearInterval(timer);
            if (count() < 3) {
                button.click();
            }
        }
    }, 400);
})
