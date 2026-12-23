/* Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * "Are you 18 or older?" answered with yes, only for devices for which the
 * administrator has confirmed that nobody but adults uses them. Only the simple
 * question with two buttons: a real check of the age (identity card, account,
 * date of birth) is left to the user.
 */
(function () {
    'use strict';
    const age = /(^|\D)(18|21)(\D|$)/;
    /* the question itself */
    const question = /18\s*\+|(18|21)\s*(jahre|years|ans|años|anni|jaar|lat|or older|or over|oder älter)|(over|under|über|unter|ab|least|mindestens)\s*(18|21)|volljährig|erwachsene|adults?\b|adultes?\b|adultos?\b|adulti|volwassen/i;
    const yes = [
        /^(ja|yes|oui|sí|si|tak)?[\s,.!:–-]*(ich bin|i am|i['’]m|j['’]ai|tengo|soy|ho|ik ben|mam)\s.*(18|21)(\D|$)/i,
        /^(ja|yes)?[\s,.!:–-]*(ich bin (volljährig|erwachsen)|i am an adult|i am of legal age)/i,
        /^(ja|yes|oui|sí|si|tak)?[\s,.!:–-]*(over|über|ab|plus de)?\s*(18|21)\s*(\+|or older|or over|oder älter|years or older|jahre oder älter)/i,
        /^(ja|yes|oui|sí|si|tak)([\s,.!:–-]*(enter|eintreten|betreten|weiter|continue|entrer|entrar))?$/i,
        /^(enter|eintreten|betreten|entrer|entrar)$/i
    ];
    const no = /^(nein|no|non|nee|nie)([\s,.!-]|$)|(unter|under|younger than|jünger als|noch nicht|not yet|not|nicht|moins de|menor|minder|onder)\s.*(18|21)|^(exit|leave|beenden|verlassen|quitter|salir|esci|verlaten)/i;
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
            for (let i = 0; i < 5 && box && box !== document.documentElement; i++, box = box.parentElement) {
                if (against.some(x => box.contains(x[0]))) {
                    const all = words(box);
                    if (question.test(all) && (age.test(all) || !age.test(text)) && !box.querySelector('select, input[type="password"], input[type="date"], input[type="number"], input[type="tel"]')) {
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
})();
