{#
 # Copyright (c) 2026 zwiebelchen
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<style>
    #geoblock-map { height: 440px; border: 1px solid rgba(128,128,128,0.3); border-radius: 3px; }
    #geoblock-country-list { height: 440px; overflow-y: auto; border: 1px solid rgba(128,128,128,0.3); border-radius: 3px; padding: 4px 8px; }
    #geoblock-country-list label { display: block; font-weight: normal; margin: 0; padding: 1px 0; cursor: pointer; }
    #geoblock-country-list label.selected { font-weight: bold; }
    .geoblock-toolbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 10px; }
    .geoblock-toolbar select, .geoblock-toolbar input { width: auto; display: inline-block; }
    .geoblock-hint { opacity: 0.7; font-size: 90%; }
    #geoblock-status td:first-child { width: 30%; }
</style>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#lists" id="lists_tab">{{ lang._('Country lists') }}</a></li>
    <li><a data-toggle="tab" href="#map" id="map_tab">{{ lang._('Map') }}</a></li>
    <li><a data-toggle="tab" href="#settings" id="settings_tab">{{ lang._('Settings') }}</a></li>
    <li><a data-toggle="tab" href="#status" id="status_tab">{{ lang._('Status') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="lists" class="tab-pane fade in active">
        {{ partial('layout_partials/base_bootgrid_table', formGridList) }}
        <div class="col-md-12 geoblock-hint">
            {{ lang._('Every enabled list becomes a firewall alias named __geoblock_&lt;name&gt;. Use it as source in a WAN rule or port forward, e.g. allow only selected countries, or block them.') }}
        </div>
    </div>
    <div id="map" class="tab-pane fade in">
        <div class="col-md-12" style="padding-top: 10px;">
            <div class="geoblock-toolbar">
                <label for="geoblock-list-select" style="margin: 0;">{{ lang._('List') }}</label>
                <select id="geoblock-list-select" class="form-control"></select>
                <span id="geoblock-selected-count" class="geoblock-hint"></span>
                <button class="btn btn-default btn-sm" id="geoblock-clear" type="button">{{ lang._('Clear selection') }}</button>
                <button class="btn btn-primary btn-sm" id="geoblock-save-map" type="button">
                    <b>{{ lang._('Save countries') }}</b> <i id="geoblock-save-progress"></i>
                </button>
                <span class="geoblock-hint">{{ lang._('Click countries to toggle them. Mouse wheel zooms, drag moves, double click resets.') }}</span>
            </div>
            <div class="row">
                <div class="col-md-9"><div id="geoblock-map"></div></div>
                <div class="col-md-3">
                    <input type="text" id="geoblock-country-filter" class="form-control" placeholder="{{ lang._('Search country') }}" style="margin-bottom: 6px;"/>
                    <div id="geoblock-country-list"></div>
                </div>
            </div>
            <br/>
        </div>
    </div>
    <div id="settings" class="tab-pane fade in">
        {{ partial("layout_partials/base_form", ['fields': formSettings, 'id': 'frm_settings']) }}
    </div>
    <div id="status" class="tab-pane fade in">
        <div class="col-md-12" style="padding-top: 10px;">
            <table class="table table-condensed table-striped" id="geoblock-status"><tbody></tbody></table>
            <button class="btn btn-default" id="geoblock-update-now" type="button">
                {{ lang._('Download country data now') }} <i id="geoblock-update-progress"></i>
            </button>
            <span class="geoblock-hint">{{ lang._('Downloads are limited to once every 24 hours, even when started manually.') }}</span>
            <pre id="geoblock-update-result" style="margin-top: 10px; display: none;"></pre>
        </div>
    </div>
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/geoblock/service/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying GeoBlock settings') }}"
                    type="button"
            ></button>
            <br/><br/>
        </div>
    </div>
</section>

{{ partial("layout_partials/base_dialog", ['fields': formDialogList, 'id': formGridList['edit_dialog_id'], 'label': lang._('Edit country list')]) }}

<script>
    window.geoblock_i18n = {
        never: "{{ lang._('never') }}",
        enabled: "{{ lang._('Enabled') }}",
        source: "{{ lang._('Data source') }}",
        data: "{{ lang._('Country data') }}",
        countries: "{{ lang._('countries') }}",
        last_success: "{{ lang._('Last successful download') }}",
        next_update: "{{ lang._('Next download allowed') }}",
        error: "{{ lang._('Last error') }}",
        tables: "{{ lang._('Alias tables') }}",
        entries: "{{ lang._('entries') }}",
        not_loaded: "{{ lang._('not loaded') }}",
        selected: "{{ lang._('%s countries selected') }}",
        no_lists: "{{ lang._('Create a list on the tab Country lists first.') }}",
        saved: "{{ lang._('Saved. Press Apply to activate the changes.') }}",
        yes: "{{ lang._('yes') }}",
        no: "{{ lang._('no') }}"
    };

    $(document).ready(function () {
        mapDataToFormUI({'frm_settings': '/api/geoblock/settings/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });

        $("#{{ formGridList['table_id'] }}").UIBootgrid({
            search: '/api/geoblock/settings/search_list/',
            get: '/api/geoblock/settings/get_list/',
            set: '/api/geoblock/settings/set_list/',
            add: '/api/geoblock/settings/add_list/',
            del: '/api/geoblock/settings/del_list/',
            toggle: '/api/geoblock/settings/toggle_list/'
        });

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/geoblock/settings/set', 'frm_settings', function () {
                    dfObj.resolve();
                }, true, function () {
                    dfObj.reject();
                });
                return dfObj;
            },
            onAction: function () {
                loadStatus();
            }
        });

        $('a[data-toggle="tab"]').on('shown.bs.tab', function (e) {
            if (e.target.id === 'map_tab') {
                window.geoblockMapTab && window.geoblockMapTab.show();
            } else if (e.target.id === 'status_tab') {
                loadStatus();
            }
        });

        $("#geoblock-update-now").click(function () {
            $("#geoblock-update-progress").addClass("fa fa-spinner fa-pulse");
            ajaxCall('/api/geoblock/service/update', {}, function (data) {
                $("#geoblock-update-progress").removeClass("fa fa-spinner fa-pulse");
                const res = data && data.result ? data.result : data;
                $("#geoblock-update-result").text(res && res.message ? res.message : JSON.stringify(res)).show();
                loadStatus();
            });
        });
    });

    function fmtTime(ts) {
        return ts ? new Date(ts * 1000).toLocaleString() : window.geoblock_i18n.never;
    }

    function loadStatus() {
        const t = window.geoblock_i18n;
        ajaxGet('/api/geoblock/service/status', {}, function (data) {
            const $body = $("#geoblock-status tbody").empty();
            const row = (label, value) => $body.append($('<tr>').append($('<td>').text(label), $('<td>').text(value)));
            row(t.enabled, data.enabled ? t.yes : t.no);
            row(t.source, data.source || '');
            row(t.data, data.data_available ? `IPv4: ${data.countries_v4} / IPv6: ${data.countries_v6} ${t.countries}` : t.never);
            if (data.source === 'ipdeny') {
                row(t.last_success, fmtTime(data.last_success));
                row(t.next_update, fmtTime(data.next_update));
            }
            if (data.error) {
                row(t.error, data.error);
            }
            const tables = Object.entries(data.tables || {}).map(([name, info]) =>
                `${name}: ${info.loaded ? info.entries + ' ' + t.entries : t.not_loaded}`
            );
            row(t.tables, tables.length ? tables.join(', ') : '-');
        });
    }
</script>

<script type="module">
    import { GeoMap, COLORS, flag } from '/ui/js/geoblock/geomap.js';

    const t = window.geoblock_i18n;
    let map = null;
    let current = null;      /* uuid of selected list */
    let selected = new Set();
    let names = {};          /* CC -> name from CountryField options */

    function updateView() {
        if (map) {
            map.resetFills();
            for (const cc of selected) {
                map.setFill(cc, COLORS.selected);
            }
        }
        $("#geoblock-country-list label").each(function () {
            const cc = $(this).data('cc');
            const on = selected.has(cc);
            $(this).toggleClass('selected', on).find('input').prop('checked', on);
        });
        $("#geoblock-selected-count").text(t.selected.replace('%s', selected.size));
    }

    function toggle(cc) {
        if (!(cc in names)) {
            return; /* not a selectable iso3166 code */
        }
        selected.has(cc) ? selected.delete(cc) : selected.add(cc);
        updateView();
    }

    function buildCountryList() {
        const $list = $("#geoblock-country-list").empty();
        const sorted = Object.entries(names).sort((a, b) => a[1].localeCompare(b[1]));
        for (const [cc, name] of sorted) {
            const $cb = $('<input type="checkbox" style="margin-right: 6px;">').on('change', () => toggle(cc));
            $list.append($('<label>').attr('data-cc', cc).append($cb, document.createTextNode(`${flag(cc)} ${name} (${cc})`)));
        }
    }

    function loadList(uuid) {
        current = uuid;
        ajaxGet('/api/geoblock/settings/get_list/' + uuid, {}, function (data) {
            const opts = data && data.list ? data.list.countries : {};
            names = {};
            selected = new Set();
            for (const [cc, opt] of Object.entries(opts || {})) {
                names[cc] = opt.value;
                if (opt.selected == 1) {
                    selected.add(cc);
                }
            }
            buildCountryList();
            updateView();
        });
    }

    async function show() {
        if (map === null) {
            map = new GeoMap(document.getElementById('geoblock-map'), {
                onClick: toggle,
                tooltip: (cc, name) => `${flag(cc)} ${names[cc] || name} (${cc})${selected.has(cc) ? ' ✔' : ''}`
            });
            await map.render();
        }
        ajaxGet('/api/geoblock/settings/search_list/', {}, function (data) {
            const $sel = $("#geoblock-list-select").empty();
            const rows = data && data.rows ? data.rows : [];
            for (const row of rows) {
                $sel.append($('<option>').val(row.uuid).text(row.name + (row.description ? ` (${row.description})` : '')));
            }
            if (rows.length === 0) {
                $("#geoblock-selected-count").text(t.no_lists);
                return;
            }
            const uuid = rows.some(r => r.uuid === current) ? current : rows[0].uuid;
            $sel.val(uuid);
            loadList(uuid);
        });
    }

    $("#geoblock-list-select").on('change', function () {
        loadList($(this).val());
    });
    $("#geoblock-clear").on('click', function () {
        selected = new Set();
        updateView();
    });
    $("#geoblock-country-filter").on('input', function () {
        const q = $(this).val().toLowerCase();
        $("#geoblock-country-list label").each(function () {
            $(this).toggle($(this).text().toLowerCase().includes(q));
        });
    });
    $("#geoblock-save-map").on('click', function () {
        if (!current) {
            return;
        }
        $("#geoblock-save-progress").addClass("fa fa-spinner fa-pulse");
        ajaxCall('/api/geoblock/settings/set_list/' + current, {list: {countries: [...selected].join(',')}}, function (data) {
            $("#geoblock-save-progress").removeClass("fa fa-spinner fa-pulse");
            if (data && data.result === 'saved') {
                $("#reconfigureAct").addClass('btn-primary');
                $("#geoblock-selected-count").text(t.selected.replace('%s', selected.size) + ' – ' + t.saved);
                $("#{{ formGridList['table_id'] }}").bootgrid('reload');
            } else {
                BootstrapDialog.show({
                    type: BootstrapDialog.TYPE_WARNING,
                    title: 'GeoBlock',
                    message: JSON.stringify(data && data.validations ? data.validations : data)
                });
            }
        });
    });

    window.geoblockMapTab = {show};
</script>
