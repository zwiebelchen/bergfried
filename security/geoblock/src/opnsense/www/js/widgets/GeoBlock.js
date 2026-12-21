/*
 * Copyright (C) 2026 zwiebelchen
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

import { GeoMap, COLORS, scaleColor, flag } from '/ui/js/geoblock/geomap.js';

export default class GeoBlock extends BaseTableWidget {
    constructor(config) {
        super(config);
        this.configurable = true;
        this.tickTimeout = 60;
        this.map = null;
        this.data = null;
        this.hours = 24;
        this.interfaces = [];
        this.mode = 'block';
    }

    getGridOptions() {
        return {
            sizeToContent: 650
        };
    }

    async getWidgetOptions() {
        let ifaceOptions = [];
        try {
            const data = await this.ajaxCall('/api/geoblock/service/stats/1/all/all');
            const names = data.interface_names || {};
            ifaceOptions = (data.interfaces || []).map(i => ({value: i, label: names[i] || i}));
        } catch (e) {
            ifaceOptions = [];
        }
        return {
            hours: {
                id: 'geoblock-hours',
                title: this.translations.period,
                type: 'select',
                options: [
                    {value: '1', label: this.translations.hour},
                    {value: '6', label: this.translations.hours6},
                    {value: '24', label: this.translations.hours24},
                    {value: '168', label: this.translations.days7},
                    {value: '720', label: this.translations.days30},
                ],
                default: '24'
            },
            mode: {
                id: 'geoblock-mode',
                title: this.translations.show,
                type: 'select',
                options: [
                    {value: 'block', label: this.translations.blocked},
                    {value: 'pass', label: this.translations.passed},
                    {value: 'all', label: this.translations.all},
                ],
                default: 'block'
            },
            interfaces: {
                id: 'geoblock-interfaces',
                title: this.translations.interfaces,
                type: 'select_multiple',
                options: ifaceOptions,
                default: []
            }
        };
    }

    async _readConfig() {
        const config = await this.getWidgetConfig();
        this.hours = Number(config.hours) || 24;
        this.mode = config.mode || 'block';
        this.interfaces = config.interfaces || [];
    }

    async onWidgetOptionsChanged() {
        await this._readConfig();
        await this._update();
    }

    getMarkup() {
        const $container = $('<div></div>');
        $container.append($(`<div id="geoblock-map-${this.id}" style="width: 100%; aspect-ratio: 1000 / 431;"></div>`));
        $container.append($(`<div id="geoblock-summary-${this.id}" style="padding: 4px 10px; font-size: 90%;"></div>`));
        $container.append(this.createTable(`geoblock-table-${this.id}`, {
            headerPosition: 'top',
            headers: [this.translations.top, this.translations.blocked, this.translations.passed]
        }));
        return $container;
    }

    async onMarkupRendered() {
        await this._readConfig();
        this.map = new GeoMap(document.getElementById(`geoblock-map-${this.id}`), {
            tooltip: (cc, name) => this._tooltip(cc, name)
        });
        await this.map.render();
        await this._update();
    }

    async onWidgetTick() {
        await this._update();
    }

    _count(entry) {
        if (!entry) {
            return 0;
        }
        if (this.mode === 'all') {
            return (entry.block || 0) + (entry.pass || 0);
        }
        return entry[this.mode] || 0;
    }

    _tooltip(cc, name) {
        const entry = this.data && this.data.countries ? this.data.countries[cc] : null;
        const fmt = n => Number(n || 0).toLocaleString();
        let text = `${flag(cc)} <b>${name}</b>`;
        if (entry) {
            text += `<br/>${this.translations.blocked}: ${fmt(entry.block)}<br/>${this.translations.passed}: ${fmt(entry.pass)}`;
        }
        return text;
    }

    async _update() {
        if (!this.map) {
            return;
        }
        const ifaces = this.interfaces.length ? this.interfaces.join(',') : 'all';
        this.data = await this.ajaxCall(`/api/geoblock/service/stats/${this.hours}/${encodeURIComponent(ifaces)}/all`);
        const countries = (this.data && this.data.countries) || {};
        const ramp = this.mode === 'pass' ? COLORS.pass : COLORS.block;

        let max = 0;
        for (const entry of Object.values(countries)) {
            max = Math.max(max, this._count(entry));
        }
        this.map.resetFills();
        for (const [cc, entry] of Object.entries(countries)) {
            const n = this._count(entry);
            if (n > 0 && cc !== '??') {
                /* logarithmic scale, otherwise one noisy country hides all others */
                this.map.setFill(cc, scaleColor(ramp, max > 1 ? Math.log(n) / Math.log(max) : 1));
            }
        }

        const totals = (this.data && this.data.totals) || {block: 0, pass: 0};
        const fmt = n => Number(n || 0).toLocaleString();
        const active = Object.values(countries).filter(e => this._count(e) > 0).length;
        $(`#geoblock-summary-${this.id}`).html(
            `<b>${this.translations.blocked}:</b> ${fmt(totals.block)} &nbsp; ` +
            `<b>${this.translations.passed}:</b> ${fmt(totals.pass)} &nbsp; ` +
            `(${active} ${this.translations.countries})`
        );

        const top = Object.entries(countries)
            .map(([cc, e]) => [cc, e, this._count(e)])
            .filter(x => x[2] > 0)
            .sort((a, b) => b[2] - a[2])
            .slice(0, 8);
        if (top.length === 0) {
            $(`#geoblock-summary-${this.id}`).append(`<br/><i>${this.translations.no_data}</i>`);
            super.updateTable(`geoblock-table-${this.id}`, []);
        } else {
            const rows = [];
            for (const [cc, e] of top) {
                const name = cc === '??' ? this.translations.unknown : `${flag(cc)} ${this.map.countryName(cc)}`;
                rows.push([name, fmt(e.block), fmt(e.pass)]);
            }
            /* rows are inserted below the header one by one, so pass them in reverse order */
            super.updateTable(`geoblock-table-${this.id}`, rows.reverse());
        }
        if (this.config && this.config.callbacks && this.config.callbacks.updateGrid) {
            this.config.callbacks.updateGrid();
        }
    }
}
