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
 * Small dependency free world map (SVG), map data: Natural Earth (public domain).
 */

const MAP_URL = '/ui/js/geoblock/worldmap.json';
const SVG_NS = 'http://www.w3.org/2000/svg';
let mapDataPromise = null;

export function loadMapData() {
    if (mapDataPromise === null) {
        mapDataPromise = fetch(MAP_URL, {credentials: 'same-origin'}).then(r => r.json());
    }
    return mapDataPromise;
}

export const COLORS = {
    base: 'rgba(128, 128, 128, 0.28)',
    border: 'rgba(255, 255, 255, 0.55)',
    hover: 'rgba(128, 128, 128, 0.55)',
    selected: '#d94f00',
    block: [253, 141, 60, 165, 15, 21],   /* light -> dark red */
    pass: [161, 217, 155, 0, 109, 44],    /* light -> dark green */
};

/* interpolate between two rgb triplets stored in one array */
export function scaleColor(ramp, t) {
    t = Math.max(0, Math.min(1, t));
    const c = [0, 1, 2].map(i => Math.round(ramp[i] + (ramp[i + 3] - ramp[i]) * t));
    return `rgb(${c[0]}, ${c[1]}, ${c[2]})`;
}

export function flag(cc) {
    if (!/^[A-Z]{2}$/.test(cc)) {
        return '';
    }
    return String.fromCodePoint(...[...cc].map(c => 0x1F1E6 + c.charCodeAt(0) - 65));
}

export class GeoMap {
    /**
     * @param {HTMLElement} container
     * @param {object} opts  onClick(cc), tooltip(cc, name) -> string, zoom (bool)
     */
    constructor(container, opts = {}) {
        this.container = container;
        this.opts = opts;
        this.paths = {};
        this.names = {};
        this.svg = null;
        this.viewBox = null;
        this.fullViewBox = null;
        this.tip = null;
    }

    async render() {
        const data = await loadMapData();
        this.fullViewBox = data.vb.slice();
        this.viewBox = data.vb.slice();
        const svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('viewBox', this.viewBox.join(' '));
        svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
        svg.style.width = '100%';
        svg.style.height = '100%';
        svg.style.display = 'block';
        svg.style.userSelect = 'none';
        const group = document.createElementNS(SVG_NS, 'g');
        group.setAttribute('stroke', COLORS.border);
        group.setAttribute('stroke-width', '0.35');
        group.setAttribute('stroke-linejoin', 'round');
        for (const [cc, item] of Object.entries(data.c)) {
            const path = document.createElementNS(SVG_NS, 'path');
            path.setAttribute('d', item.d);
            path.setAttribute('fill', COLORS.base);
            path.dataset.cc = cc;
            path.dataset.fill = COLORS.base;
            if (this.opts.onClick) {
                path.style.cursor = 'pointer';
            }
            group.appendChild(path);
            this.paths[cc] = path;
            this.names[cc] = item.n;
        }
        svg.appendChild(group);
        this.container.innerHTML = '';
        this.container.style.position = 'relative';
        this.container.appendChild(svg);
        this.svg = svg;

        this.tip = document.createElement('div');
        Object.assign(this.tip.style, {
            position: 'absolute', pointerEvents: 'none', display: 'none', zIndex: 10,
            background: 'rgba(30, 30, 30, 0.9)', color: '#fff', padding: '3px 7px',
            borderRadius: '3px', fontSize: '12px', whiteSpace: 'nowrap'
        });
        this.container.appendChild(this.tip);
        this._bindEvents();
        return this;
    }

    _bindEvents() {
        let dragging = null;
        let moved = false;
        this.svg.addEventListener('mousemove', (e) => {
            const cc = e.target.dataset ? e.target.dataset.cc : undefined;
            if (dragging) {
                const scale = this.viewBox[2] / this.svg.clientWidth;
                const dx = (e.clientX - dragging.x) * scale;
                const dy = (e.clientY - dragging.y) * scale;
                if (Math.abs(dx) + Math.abs(dy) > 1) {
                    moved = true;
                }
                this.viewBox[0] = dragging.vb[0] - dx;
                this.viewBox[1] = dragging.vb[1] - dy;
                this._applyViewBox();
                return;
            }
            if (cc) {
                const rect = this.container.getBoundingClientRect();
                const text = this.opts.tooltip ? this.opts.tooltip(cc, this.names[cc]) : `${flag(cc)} ${this.names[cc]}`;
                this.tip.innerHTML = text;
                this.tip.style.display = 'block';
                let left = e.clientX - rect.left + 12;
                if (left + this.tip.offsetWidth > rect.width) {
                    left = e.clientX - rect.left - this.tip.offsetWidth - 12;
                }
                this.tip.style.left = `${left}px`;
                this.tip.style.top = `${e.clientY - rect.top + 12}px`;
                this._hover(cc);
            } else {
                this._hideTip();
            }
        });
        this.svg.addEventListener('mouseleave', () => {
            dragging = null;
            this._hideTip();
        });
        if (this.opts.onClick) {
            this.svg.addEventListener('click', (e) => {
                const cc = e.target.dataset ? e.target.dataset.cc : undefined;
                if (cc && !moved) {
                    this.opts.onClick(cc);
                }
            });
        }
        if (this.opts.zoom !== false) {
            this.svg.addEventListener('wheel', (e) => {
                e.preventDefault();
                const rect = this.svg.getBoundingClientRect();
                const factor = e.deltaY < 0 ? 0.8 : 1.25;
                this.zoomAt((e.clientX - rect.left) / rect.width, (e.clientY - rect.top) / rect.height, factor);
            }, {passive: false});
            this.svg.addEventListener('mousedown', (e) => {
                dragging = {x: e.clientX, y: e.clientY, vb: this.viewBox.slice()};
                moved = false;
            });
            window.addEventListener('mouseup', () => {
                dragging = null;
            });
            this.svg.addEventListener('dblclick', (e) => {
                e.preventDefault();
                this.resetZoom();
            });
        }
    }

    zoomAt(fx, fy, factor) {
        const full = this.fullViewBox;
        let w = Math.min(full[2], Math.max(full[2] / 20, this.viewBox[2] * factor));
        let h = w * full[3] / full[2];
        const cx = this.viewBox[0] + this.viewBox[2] * fx;
        const cy = this.viewBox[1] + this.viewBox[3] * fy;
        this.viewBox = [cx - w * fx, cy - h * fy, w, h];
        this._applyViewBox();
    }

    resetZoom() {
        this.viewBox = this.fullViewBox.slice();
        this._applyViewBox();
    }

    _applyViewBox() {
        const full = this.fullViewBox;
        const vb = this.viewBox;
        vb[0] = Math.max(full[0] - vb[2] * 0.25, Math.min(full[0] + full[2] - vb[2] * 0.75, vb[0]));
        vb[1] = Math.max(full[1] - vb[3] * 0.25, Math.min(full[1] + full[3] - vb[3] * 0.75, vb[1]));
        this.svg.setAttribute('viewBox', vb.join(' '));
        /* keep borders thin when zoomed in */
        this.svg.firstChild.setAttribute('stroke-width', String(0.35 * vb[2] / full[2]));
    }

    _hover(cc) {
        if (this._hovered && this._hovered !== cc && this.paths[this._hovered]) {
            const p = this.paths[this._hovered];
            p.setAttribute('fill', p.dataset.fill);
        }
        this._hovered = cc;
        const p = this.paths[cc];
        if (p && p.dataset.fill === COLORS.base) {
            p.setAttribute('fill', COLORS.hover);
        }
    }

    _hideTip() {
        this.tip.style.display = 'none';
        if (this._hovered && this.paths[this._hovered]) {
            const p = this.paths[this._hovered];
            p.setAttribute('fill', p.dataset.fill);
        }
        this._hovered = null;
    }

    setFill(cc, color) {
        const p = this.paths[cc];
        if (p) {
            p.dataset.fill = color || COLORS.base;
            p.setAttribute('fill', p.dataset.fill);
        }
    }

    resetFills() {
        for (const cc of Object.keys(this.paths)) {
            this.setFill(cc, null);
        }
    }

    countryName(cc) {
        return this.names[cc] || cc;
    }
}
