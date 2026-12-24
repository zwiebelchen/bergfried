/*
 * Copyright (C) 2026 The Bergfried Project
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 */

export default class Bergfried extends BaseTableWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    getGridOptions() {
        return {
            sizeToContent: 450
        };
    }

    getMarkup() {
        const $container = $('<div></div>');
        $container.append($(`<div id="bergfried-summary-${this.id}" style="padding: 6px 10px;"></div>`));
        $container.append(this.createTable(`bergfried-table-${this.id}`, {
            headerPosition: 'top',
            headers: [this.translations.top, this.translations.count]
        }));
        return $container;
    }

    async onMarkupRendered() {
        await this._update();
    }

    async onWidgetTick() {
        await this._update();
    }

    async _update() {
        const data = await this.ajaxCall('/api/bergfried/service/report/24');
        const fmt = n => Number(n || 0).toLocaleString();
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const dns = (data && data.dns) || {};
        const t = dns.totals || {};
        let summary = '';
        if (!data || !data.enabled) {
            summary = `<i>${this.translations.disabled}</i>`;
        } else if (!dns.available) {
            summary = `<i>${this.translations.nodata}</i>`;
        } else {
            const pct = t.queries ? ` (${(100 * t.blocked / t.queries).toFixed(1)} %)` : '';
            summary = `<b>${this.translations.queries}:</b> ${fmt(t.queries)} &nbsp; ` +
                `<b>${this.translations.blocked}:</b> ${fmt(t.blocked)}${pct} &nbsp; ` +
                `<b>${this.translations.bergfried}:</b> ${fmt(t.bergfried)} &nbsp; ` +
                `<b>${this.translations.clients}:</b> ${fmt(t.clients)}`;
        }
        $(`#bergfried-summary-${this.id}`).html(summary);
        const rows = (dns.top_blocked || []).slice(0, 8).map(r => [esc(r.domain), fmt(r.count)]);
        /* rows are inserted below the header one by one, so pass them in reverse order */
        this.updateTable(`bergfried-table-${this.id}`, rows.reverse());
        if (this.config && this.config.callbacks && this.config.callbacks.updateGrid) {
            this.config.callbacks.updateGrid();
        }
    }
}
