{#
 # Copyright (C) 2026 The Bergfried Project
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright
 #    notice, this list of conditions and the following disclaimer in the
 #    documentation and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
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

<script src="{{ cache_safe('/ui/js/chart.umd.min.js') }}"></script>
<style>
    .bf-tiles { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 10px; }
    .bf-tile { flex: 1 1 150px; padding: 10px 14px; border-left: 4px solid #d94f00; }
    .bf-tile .bf-value { font-size: 24px; font-weight: bold; }
    .bf-tile .bf-label { color: #777; }
    .bf-section { margin-bottom: 15px; }
    .bf-section h3 { margin: 10px; font-size: 16px; }
    .bf-bar { display: inline-block; height: 8px; background: #d94f00; vertical-align: middle; margin-right: 5px; }
</style>

<script>
    $(document).ready(function () {
        let chart = null;
        let hours = 24;
        const fmt = n => Number(n || 0).toLocaleString();
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');

        function tile(label, value, extra) {
            return '<div class="bf-tile content-box"><div class="bf-value">' + value + '</div>' +
                '<div class="bf-label">' + label + (extra ? ' <small>' + extra + '</small>' : '') + '</div></div>';
        }

        function render(data) {
            const dns = data.dns || {};
            const totals = dns.totals || {};
            const pct = totals.queries ? (100 * totals.blocked / totals.queries).toFixed(1) + ' %' : '';
            let pfBlocked = 0;
            (data.policies || []).forEach(function (p) {
                if (p.action !== 'pass') {
                    pfBlocked += (p.pf || {}).packets || 0;
                }
            });
            $("#bf_tiles").html(
                tile("{{ lang._('DNS queries') }}", fmt(totals.queries)) +
                tile("{{ lang._('Blocked') }}", fmt(totals.blocked), pct) +
                tile("{{ lang._('Blocked by Bergfried') }}", fmt(totals.bergfried)) +
                tile("{{ lang._('Clients') }}", fmt(totals.clients)) +
                tile("{{ lang._('Firewall blocks') }}", fmt(pfBlocked), "{{ lang._('packets since last reload') }}")
            );

            $("#bf_notice").hide();
            if (data.error) {
                $("#bf_notice").removeClass('alert-info').addClass('alert-danger')
                    .text("{{ lang._('Dashboard error') }}: " + data.error + (data.trace ? ' | ' + data.trace.join(' ') : '')).show();
            } else if (!data.enabled) {
                $("#bf_notice").html("{{ lang._('Bergfried is disabled.') }} <a href='/ui/bergfried/#settings'>{{ lang._('Settings') }}</a>").show();
            } else if (!dns.available) {
                $("#bf_notice").text("{{ lang._('No DNS statistics available. Switch them on at Reporting: Unbound DNS, the event log needs them, too.') }}" + (dns.error ? ' (' + dns.error + ')' : '')).show();
            }
            const hint = dns.forwarder_hint;
            if (hint && !(data.dns_forwarders || []).includes(hint.client)) {
                $("#bf_forwarder").html(
                    "{{ lang._('Most DNS queries come from') }} <b>" + esc(hint.hostname || hint.client) + "</b> (" +
                    hint.share + " %). {{ lang._('This looks like a DNS forwarder (e.g. AdGuard Home): Unbound does not see the clients behind it.') }} " +
                    "<a href='/ui/bergfried/#settings'>{{ lang._('Add it under Settings: DNS forwarders') }}</a>"
                ).show();
            } else {
                $("#bf_forwarder").hide();
            }

            // time series
            const series = dns.series || [];
            const labels = series.map(x => new Date(x.t * 1000).toLocaleString([], hours > 48 ?
                {weekday: 'short', hour: '2-digit'} : {hour: '2-digit', minute: '2-digit'}));
            const datasets = [
                {label: "{{ lang._('Allowed') }}", data: series.map(x => x.total - x.blocked), backgroundColor: '#7cb342'},
                {label: "{{ lang._('Blocked') }}", data: series.map(x => x.blocked), backgroundColor: '#d94f00'}
            ];
            if (chart) {
                chart.data.labels = labels;
                chart.data.datasets = datasets;
                chart.update();
            } else {
                chart = new Chart(document.getElementById('bf_chart'), {
                    type: 'bar',
                    data: {labels: labels, datasets: datasets},
                    options: {
                        responsive: true, maintainAspectRatio: false, animation: false,
                        scales: {x: {stacked: true}, y: {stacked: true, beginAtZero: true}},
                        plugins: {legend: {position: 'bottom'}}
                    }
                });
            }

            // top blocked domains
            const maxBlocked = Math.max(1, ...(dns.top_blocked || []).map(x => x.count));
            $("#bf_top_blocked tbody").html((dns.top_blocked || []).map(function (row) {
                const allow = row.bergfried ?
                    '<button class="btn btn-xs btn-default bf-allow" data-domain="' + esc(row.domain) + '" title="{{ lang._('Add to allowed domains and apply') }}">' +
                    '<i class="fa fa-check"></i> {{ lang._('Allow') }}</button>' : '';
                return '<tr><td>' + esc(row.domain) + '</td><td><span class="bf-bar" style="width:' +
                    Math.round(60 * row.count / maxBlocked) + 'px"></span>' + fmt(row.count) + '</td><td><small>' +
                    esc(row.blocklist) + '</small></td><td>' + allow + '</td></tr>';
            }).join('') || '<tr><td colspan="4"><i>{{ lang._('Nothing blocked in this period.') }}</i></td></tr>');

            // top clients
            $("#bf_top_clients tbody").html((dns.top_clients || []).map(function (row) {
                const pc = row.total ? (100 * row.blocked / row.total).toFixed(1) : '0.0';
                return '<tr><td>' + esc(row.hostname || row.client) + (row.hostname ? ' <small class="text-muted">' +
                    esc(row.client) + '</small>' : '') + '</td><td>' + fmt(row.total) + '</td><td>' + fmt(row.blocked) +
                    ' <small class="text-muted">(' + pc + ' %)</small></td></tr>';
            }).join('') || '<tr><td colspan="3"><i>{{ lang._('No data.') }}</i></td></tr>');

            // security events of all layers (event log)
            const ev = data.events || {};
            $("#bf_events_section").toggle(!!ev.available);
            if (ev.available) {
                const list = (items, empty) => (items || []).map(r => '<tr><td>' + esc(r.name) + '</td><td class="text-right">' +
                    fmt(r.count) + '</td></tr>').join('') || '<tr><td colspan="2"><i>' + empty + '</i></td></tr>';
                $("#bf_ev_layers tbody").html((ev.by_layer || []).map(r => '<tr><td>' + esc(r.layer) + '</td><td>' + esc(r.action) +
                    '</td><td class="text-right">' + fmt(r.count) + '</td></tr>').join('') ||
                    '<tr><td colspan="3"><i>{{ lang._('No events.') }}</i></td></tr>');
                $("#bf_ev_users tbody").html(list(ev.top_users, "{{ lang._('No users known.') }}"));
                $("#bf_ev_sources tbody").html(list(ev.top_sources, "{{ lang._('No events.') }}"));
                $("#bf_ev_threats tbody").html(list(ev.threats, "{{ lang._('No threats found.') }}"));
            }

            // applications (os-bergfried-appcontrol) and names without one
            const apps = data.apps || {};
            $("#bf_apps_section").toggle(!!apps.available);
            if (apps.available) {
                const open = {};
                $("#bf_apps_section tr.bf-open").each(function () { open[$(this).data('id')] = true; });
                const who = (id, list, more) => '<tr class="bf-detail" data-of="' + esc(id) + '"' + (open[id] ? '' : ' style="display:none"') +
                    '><td colspan="4" class="text-muted">' + list.map(c => esc(c.name || c.client) + (c.name ? ' <small>' + esc(c.client) + '</small>' : '') +
                    ' (' + fmt(c.queries) + ')').join(', ') + (more > 0 ? ' … +' + more : '') + '</td></tr>';
                const row = (id, cells, item) => '<tr class="bf-row' + (open[id] ? ' bf-open' : '') + '" data-id="' + esc(id) + '" style="cursor: pointer;">' +
                    cells + '</tr>' + who(id, item.clients || [], item.client_count - (item.clients || []).length);
                $("#bf_apps_share").text(apps.share + " {{ lang._('% of the DNS queries belong to a known application') }}");
                $("#bf_apps tbody").html((apps.apps || []).map(a => row('app:' + a.key, '<td>' + esc(a.name) + ' <small class="text-muted">' + esc(a.group) +
                    '</small></td><td class="text-right">' + fmt(a.client_count) + '</td><td class="text-right">' + fmt(a.queries) + '</td><td class="text-right">' +
                    (a.blocked ? '<span class="label label-danger">' + fmt(a.blocked) + '</span>' : '') + '</td>', a)).join('') ||
                    '<tr><td colspan="4"><i>{{ lang._('No data.') }}</i></td></tr>');
                $("#bf_unknown tbody").html((apps.unknown || []).map(a => row('dom:' + a.domain, '<td colspan="2">' + esc(a.domain) + (a.shared ?
                    ' <span class="label label-default" title="{{ lang._('Used by many sites, blocking it breaks them') }}">{{ lang._('shared') }}</span>' : '') +
                    '</td><td class="text-right">' + fmt(a.client_count) + '</td><td class="text-right">' + fmt(a.queries) + '</td>', a)).join('') ||
                    '<tr><td colspan="4"><i>{{ lang._('No data.') }}</i></td></tr>');
            }

            // deep packet inspection (os-bergfried-dpi)
            const dpi = data.dpi || {};
            $("#bf_dpi_section").toggle(!!dpi.available);
            if (dpi.available) {
                $("#bf_dpi_summary").text(fmt(dpi.flows) + " {{ lang._('connections recognised') }}, " +
                    fmt(dpi.blocked) + " {{ lang._('blocked since') }} " + new Date(dpi.started * 1000).toLocaleString());
                $("#bf_dpi tbody").html((dpi.top_protocols || []).map(function (row) {
                    return '<tr><td>' + esc(row.protocol) + '</td><td>' + fmt(row.clients) + '</td><td>' +
                        fmt(row.flows) + '</td><td>' + fmt(row.blocked) + '</td></tr>';
                }).join('') || '<tr><td colspan="4"><i>{{ lang._('No data.') }}</i></td></tr>');
            }

            // policies
            const byLabel = dns.by_policy || [];
            $("#bf_policies tbody").html((data.policies || []).filter(p => p.enabled).map(function (p) {
                const prefix = 'Bergfried: ' + p.description;
                const dnsBlocks = byLabel.filter(x => x.label === prefix || x.label.startsWith(prefix + ' (')).reduce((a, x) => a + x.count, 0);
                const layers = (p.layers || []).map(l => '<span class="label label-default">' + esc(l) + '</span>').join(' ');
                return '<tr><td>' + p.sequence + '</td><td>' + esc(p.description) + '</td><td>' + esc(p.action) +
                    '</td><td>' + layers + '</td><td>' + fmt(p.entries) + '</td><td>' + fmt(dnsBlocks) + '</td><td>' +
                    fmt((p.pf || {}).packets) + '</td></tr>';
            }).join('') || '<tr><td colspan="7"><i>{{ lang._('No active policies.') }}</i></td></tr>');
        }

        function load() {
            $("#bf_notice").removeClass('alert-danger').addClass('alert-info');
            $.ajax({url: '/api/bergfried/service/report/' + hours, dataType: 'json'})
                .done(function (data) {
                    try {
                        render(data || {});
                    } catch (e) {
                        $("#bf_notice").removeClass('alert-info').addClass('alert-danger')
                            .text("{{ lang._('Dashboard error') }}: " + e).show();
                    }
                })
                .fail(function (xhr) {
                    $("#bf_notice").removeClass('alert-info').addClass('alert-danger')
                        .text("{{ lang._('Dashboard error') }}: HTTP " + xhr.status + ' ' + (xhr.responseText || '').substring(0, 300)).show();
                });
            if (window.bergfriedMap) {
                window.bergfriedMap(hours);
            }
        }

        $("#bf_hours").change(function () {
            hours = parseInt($(this).val());
            load();
        });
        $("#bf_refresh").click(load);
        $(document).on('click', '.bf-row', function () {
            $(this).toggleClass('bf-open').next('.bf-detail').toggle($(this).hasClass('bf-open'));
        });
        $(document).on('click', '.bf-allow', function () {
            const $btn = $(this);
            $btn.prop('disabled', true).find('i').attr('class', 'fa fa-spinner fa-spin');
            ajaxCall('/api/bergfried/adblock/allow', {domain: $btn.data('domain')}, function (data) {
                $btn.find('i').attr('class', data.result === 'saved' ? 'fa fa-check text-success' : 'fa fa-times text-danger');
            });
        });
        load();
        setInterval(load, 60000);
    });
</script>

<script type="module">
    /* country map, only when os-geoblock is installed */
    try {
        const {GeoMap, COLORS, scaleColor, flag} = await import('/ui/js/geoblock/geomap.js');
        $("#bf_map_section").show();
        const map = new GeoMap(document.getElementById('bf_map'), {
            tooltip: (cc, name) => {
                const e = (window.bfCountries || {})[cc];
                return flag(cc) + ' <b>' + name + '</b>' + (e ? '<br/>' + Number(e.block || 0).toLocaleString() : '');
            }
        });
        await map.render();
        window.bergfriedMap = async function (hours) {
            const data = await $.ajax({url: '/api/geoblock/service/stats/' + hours + '/all/block', dataType: 'json'});
            const countries = (data && data.countries) || {};
            window.bfCountries = countries;
            const max = Math.max(1, ...Object.values(countries).map(e => e.block || 0));
            map.resetFills();
            for (const [cc, e] of Object.entries(countries)) {
                if ((e.block || 0) > 0 && cc !== '??') {
                    map.setFill(cc, scaleColor(COLORS.block, max > 1 ? Math.log(e.block) / Math.log(max) : 1));
                }
            }
        };
        window.bergfriedMap(parseInt($("#bf_hours").val()));
    } catch (e) {
        /* os-geoblock not installed */
    }
</script>

<div class="content-box" style="padding: 10px; margin-bottom: 10px;">
    {{ lang._('Period') }}:
    <select id="bf_hours" class="selectpicker" data-width="140px">
        <option value="1">{{ lang._('1 hour') }}</option>
        <option value="24" selected="selected">{{ lang._('24 hours') }}</option>
        <option value="168">{{ lang._('7 days') }}</option>
    </select>
    <button id="bf_refresh" class="btn btn-default btn-sm"><i class="fa fa-refresh"></i></button>
    <a href="/ui/bergfried/" class="btn btn-default btn-sm pull-right"><i class="fa fa-cog"></i> {{ lang._('Policies') }}</a>
</div>
<div id="bf_notice" class="alert alert-info" style="display: none;"></div>
<div id="bf_forwarder" class="alert alert-warning" style="display: none;"></div>

<div id="bf_tiles" class="bf-tiles"></div>

<div class="content-box bf-section">
    <h3>{{ lang._('DNS activity') }}</h3>
    <div style="height: 260px; padding: 0 10px 10px 10px;"><canvas id="bf_chart"></canvas></div>
</div>

<div class="row">
    <div class="col-md-7">
        <div class="content-box bf-section">
            <h3>{{ lang._('Top blocked domains') }}</h3>
            <table id="bf_top_blocked" class="table table-condensed table-striped">
                <thead><tr><th>{{ lang._('Domain') }}</th><th>{{ lang._('Queries') }}</th><th>{{ lang._('Blocked by') }}</th><th></th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
    <div class="col-md-5">
        <div class="content-box bf-section">
            <h3>{{ lang._('Top clients') }}</h3>
            <table id="bf_top_clients" class="table table-condensed table-striped">
                <thead><tr><th>{{ lang._('Client') }}</th><th>{{ lang._('Queries') }}</th><th>{{ lang._('Blocked') }}</th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
</div>

<div id="bf_apps_section" class="content-box bf-section" style="display: none;">
    <h3>{{ lang._('Applications') }} <small id="bf_apps_share"></small></h3>
    <div class="row" style="padding: 0 10px;">
        <div class="col-md-7">
            <table id="bf_apps" class="table table-condensed">
                <thead><tr><th>{{ lang._('Application') }}</th><th class="text-right">{{ lang._('Clients') }}</th><th class="text-right">{{ lang._('DNS queries') }}</th><th class="text-right">{{ lang._('Blocked') }}</th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
        <div class="col-md-5">
            <table id="bf_unknown" class="table table-condensed">
                <thead><tr><th colspan="2">{{ lang._('Not assigned to an application') }}</th><th class="text-right">{{ lang._('Clients') }}</th><th class="text-right">{{ lang._('DNS queries') }}</th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
    <p class="text-muted" style="padding: 0 10px 10px 10px;">
        {{ lang._('Click a line to see the clients. Counted are DNS queries, not the amount of data. Names without an application can be blocked with an own object:') }}
        <a href="/ui/bergfried/#objects">{{ lang._('Objects') }}</a>
    </p>
</div>

<div class="content-box bf-section">
    <h3>{{ lang._('Policies') }}</h3>
    <table id="bf_policies" class="table table-condensed table-striped">
        <thead><tr>
            <th>#</th><th>{{ lang._('Description') }}</th><th>{{ lang._('Action') }}</th><th>{{ lang._('Layers') }}</th>
            <th>{{ lang._('Entries') }}</th><th>{{ lang._('DNS blocks') }}</th><th>{{ lang._('Firewall packets') }}</th>
        </tr></thead>
        <tbody></tbody>
    </table>
</div>

<div id="bf_events_section" class="content-box bf-section" style="display: none;">
    <h3>{{ lang._('Security events') }} <small><a href="/ui/bergfried/events">{{ lang._('all events') }}</a></small></h3>
    <div class="row" style="padding: 0 10px;">
        <div class="col-md-3"><table id="bf_ev_layers" class="table table-condensed"><thead><tr><th>{{ lang._('Layer') }}</th><th>{{ lang._('Action') }}</th><th class="text-right">{{ lang._('Events') }}</th></tr></thead><tbody></tbody></table></div>
        <div class="col-md-3"><table id="bf_ev_users" class="table table-condensed"><thead><tr><th>{{ lang._('User') }}</th><th class="text-right">{{ lang._('Events') }}</th></tr></thead><tbody></tbody></table></div>
        <div class="col-md-3"><table id="bf_ev_sources" class="table table-condensed"><thead><tr><th>{{ lang._('Source') }}</th><th class="text-right">{{ lang._('Events') }}</th></tr></thead><tbody></tbody></table></div>
        <div class="col-md-3"><table id="bf_ev_threats" class="table table-condensed"><thead><tr><th>{{ lang._('Threat (IPS, malware)') }}</th><th class="text-right">{{ lang._('Events') }}</th></tr></thead><tbody></tbody></table></div>
    </div>
</div>

<div id="bf_dpi_section" class="content-box bf-section" style="display: none;">
    <h3>{{ lang._('Recognised protocols (deep packet inspection)') }}</h3>
    <p id="bf_dpi_summary" class="text-muted" style="padding: 0 10px;"></p>
    <table id="bf_dpi" class="table table-condensed table-striped">
        <thead><tr><th>{{ lang._('Protocol') }}</th><th>{{ lang._('Clients') }}</th><th>{{ lang._('Connections') }}</th><th>{{ lang._('Blocked') }}</th></tr></thead>
        <tbody></tbody>
    </table>
</div>

<div id="bf_map_section" class="content-box bf-section" style="display: none;">
    <h3>{{ lang._('Blocked connections by country (GeoBlock)') }}</h3>
    <div id="bf_map" style="width: 100%; aspect-ratio: 1000 / 431;"></div>
</div>
