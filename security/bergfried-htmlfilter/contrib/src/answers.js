/* Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 *
 * Answers questions about cookies, switched on by the administrator. "rules"
 * is plain data. An answer that is there already is never replaced.
 */
(function (rules) {
    'use strict';
    const fill = text => text
        .replace(/\$now\$/g, String(Date.now()))
        .replace(/\$currentDate\$/g, String(new Date()))
        .replace(/\$currentISODate\$/g, new Date().toISOString());
    const encoded = text => /[\s;,]/.test(text) ? encodeURIComponent(text) : text;
    const cookies = () => document.cookie.split(';').map(x => x.trim());
    const store = () => { try { return window.localStorage; } catch (e) { return null; } };
    let reload = false;
    for (const [name, value, path, domain, again, days] of rules.cookies) {
        const key = encoded(name);
        if (cookies().some(x => x.startsWith(key + '='))) {
            continue;
        }
        document.cookie = key + '=' + encoded(fill(value)) + '; path=' + (path || '/') + (domain ? '; domain=' + domain : '') +
            (days ? '; max-age=' + days * 86400 : '') + (location.protocol === 'https:' ? '; secure' : '');
        reload = reload || (again && cookies().some(x => x.startsWith(key + '=')));
    }
    const local = store();
    for (const [name, value] of rules.storage) {
        try {
            if (local && local.getItem(name) === null) {
                local.setItem(name, fill(value));
            }
        } catch (e) { /* full or forbidden */ }
    }
    if (reload) {
        location.reload();
        return;
    }

    const visible = x => x.checkVisibility ? x.checkVisibility({visibilityProperty: true, opacityProperty: true}) : x.offsetParent !== null;
    function find(selector) {
        const wanted = selector.startsWith('when-visible:');
        const text = wanted ? selector.slice(13) : selector;
        try {
            if (text.startsWith('xpath:')) {
                const found = document.evaluate(text.slice(6), document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue;
                return found && (!wanted || visible(found)) ? found : null;
            }
            let roots = [document];
            const parts = text.split('>>>').map(x => x.trim());
            for (let i = 0; i < parts.length; i++) {
                const found = roots.flatMap(x => Array.from(x.querySelectorAll(parts[i])));
                if (i === parts.length - 1) {
                    return found.find(x => !wanted || visible(x)) || null;
                }
                roots = found.map(x => x.shadowRoot).filter(x => x);
            }
        } catch (e) { /* unknown selector */ }
        return null;
    }
    /* "cookie:name", "!localStorage:name": only (not) when that is there */
    const holds = function (text) {
        const not = text.startsWith('!');
        const [kind, name] = [text.replace(/^!/, '').split(':')[0], text.replace(/^!?[A-Za-z]+:/, '')];
        const all = kind === 'cookie' ? cookies() : local ? Object.keys(local).map(x => x + '=' + local.getItem(x)) : [];
        return all.some(x => x.includes(name)) !== not;
    };
    for (const [steps, conditions, delay] of rules.clicks) {
        if (!conditions.every(holds)) {
            continue;
        }
        let step = 0, next = Date.now() + (delay || 1);
        let end = Date.now() + 15000 + (delay || 0);
        const timer = setInterval(function () {
            const now = Date.now();
            if (now > end || step >= steps.length) {
                return clearInterval(timer);
            }
            if (now < next || document.readyState === 'loading') {
                return;
            }
            if (/^\d+$/.test(steps[step])) {
                next = now + Math.min(Number(steps[step]), 10000);
                end += Math.min(Number(steps[step]), 10000);
                step++;
                return;
            }
            const element = find(steps[step]);
            if (element) {
                step++;
                next = now + 100;
                element.click();
            }
        }, 100);
    }
})
