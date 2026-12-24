{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}

{{ partial("OPNsense/Bergfried/choices") }}

<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const size = n => n >= 1e12 ? (n / 1e12).toLocaleString(undefined, {maximumFractionDigits: 1}) + ' TB' : n >= 1e9 ? (n / 1e9).toLocaleString(undefined, {maximumFractionDigits: 1}) + ' GB' :
            Math.round(n / 1e6).toLocaleString() + ' MB';
        const periods = {day: "{{ lang._('today') }}", week: "{{ lang._('this week') }}", month: "{{ lang._('this month') }}"};
        const kinds = {user: ['fa-user', "{{ lang._('User') }}"], device: ['fa-laptop', "{{ lang._('Device') }}"], address: ['fa-globe', "{{ lang._('Address') }}"]};
        let data = {rows: [], days: []}, timer = null;

        const amount = (n, x) => x.unit === 'min' ? n + ' min' : size(n);

        function bar(x) {
            const share = Math.max(0, Math.min(100, Math.round(100 * x.used / x.limit))), over = x.used >= x.limit;
            return '<div title="' + esc(x.name) + '"><small>' + esc(x.name) + ': ' + amount(Math.max(0, x.used), x) + ' / ' + amount(x.limit, x) + ' ' + periods[x.period] + '</small>' +
                (over ? ' <span class="label label-' + (x.action === 'block' ? 'danger' : 'warning') + '">' + (x.action !== 'report' ? (x.action === 'block' ? "{{ lang._('blocked until') }} " : "{{ lang._('slowed down until') }} ") + esc(new Date(x.until + 'T00:00:00').toLocaleDateString()) :
                    "{{ lang._('limit reached') }}") + '</span>' : '') +
                '<div class="progress" style="height: 6px; margin: 2px 0 6px;"><div class="progress-bar progress-bar-' + (over ? 'danger' : share > 80 ? 'warning' : 'success') + '" style="width: ' + share + '%"></div></div></div>';
        }

        function table() {
            const text = $("#qu_search").val().toLowerCase(), key = $("#qu_period").val();
            const total = x => x[key][0] + x[key][1];
            const rows = data.rows.filter(x => (x.name + ' ' + x.who).toLowerCase().includes(text)).sort((a, b) => total(b) - total(a));
            $("#qu_rows").html(rows.slice(0, 200).map(function (x) {
                const kind = kinds[x.who.split(':')[0]] || kinds.address, who = x.who.slice(x.who.indexOf(':') + 1);
                return '<tr><td><i class="fa ' + kind[0] + ' fa-fw" title="' + kind[1] + '"></i> ' + esc(x.name) + (who !== x.name ? ' <small class="text-muted">' + esc(who) + '</small>' : '') + '</td><td class="text-right">' +
                    size(x[key][1]) + '</td><td class="text-right">' + size(x[key][0]) + '</td><td class="text-right"><strong>' + size(total(x)) + '</strong></td><td style="min-width: 220px;">' + x.quotas.map(bar).join('') + '</td><td class="text-right">' +
                    (x.quotas.length ? '<button type="button" class="btn btn-default btn-xs qu_forgive" data-who="' + esc(x.who) + '">' + "{{ lang._('New volume') }}" + '</button>' : '') + '</td></tr>';
            }).join('') || '<tr><td colspan="6">' + "{{ lang._('nothing counted yet') }}" + '</td></tr>');
            $("#qu_more").text(rows.length > 200 ? rows.length - 200 + " {{ lang._('more, use the search') }}" : '');
        }

        function show() {
            clearTimeout(timer);
            $.get('/api/bergfried/quota/status').done(function (x) {
                data = x;
                const label = !x.enabled ? ['default', "{{ lang._('disabled') }}"] : x.running ? ['success', "{{ lang._('active') }}"] : ['danger', "{{ lang._('not active') }}"];
                $("#qu_state").attr('class', 'label label-' + label[0]).text(label[1]);
                const most = Math.max(1, ...x.days.map(y => y[1] + y[2]));
                $("#qu_days").html(x.days.map(y => '<div style="display: inline-block; width: 3%; padding: 0 1px; vertical-align: bottom;" title="' + esc(new Date(y[0] + 'T00:00:00').toLocaleDateString() + ': ' + size(y[1] + y[2])) +
                    '"><div style="background: #337ab7; height: ' + Math.max(1, Math.round(80 * (y[1] + y[2]) / most)) + 'px;"></div></div>').join(''));
                table();
                timer = setTimeout(show, 60000);
            });
        }

        mapDataToFormUI({'frm_quota': '/api/bergfried/quota/get'}).done(show);
        bergfriedChoices({'item.users': ['users', 'groups', 'devices'], 'item.exempt': ['users', 'groups', 'devices'], 'item.networks': ['networks', 'hosts']});
        $("#{{ formGridQuota['table_id'] }}").UIBootgrid({
            search: '/api/bergfried/quota/searchItem/',
            get: '/api/bergfried/quota/getItem/',
            set: '/api/bergfried/quota/setItem/',
            add: '/api/bergfried/quota/addItem/',
            del: '/api/bergfried/quota/delItem/',
            toggle: '/api/bergfried/quota/toggleItem/'
        });
        bergfriedChoices({'time.users': ['users', 'groups', 'devices'], 'time.exempt': ['users', 'groups', 'devices'], 'time.networks': ['networks', 'hosts']});
        $("#{{ formGridTime['table_id'] }}").UIBootgrid({
            search: '/api/bergfried/quota/searchTime/',
            get: '/api/bergfried/quota/getTime/',
            set: '/api/bergfried/quota/setTime/',
            add: '/api/bergfried/quota/addTime/',
            del: '/api/bergfried/quota/delTime/',
            toggle: '/api/bergfried/quota/toggleTime/'
        });
        $("#qu_search").on('input', table);
        $("#qu_period").on('change', table);
        $("#qu_rows").on('click', '.qu_forgive', function () {
            $(this).prop('disabled', true);
            $.post('/api/bergfried/quota/forgive', {who: $(this).data('who')}).always(show);
        });
        $("#quotaApply").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/quota/set', 'frm_quota', dfObj.resolve, true, dfObj.reject);
                return dfObj;
            },
            onAction: function (answer) {
                if (answer.status !== 'ok') {
                    BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, message: $('<div/>').text(answer.message || "{{ lang._('failed') }}")});
                }
                show();
            }
        });
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('Who moves how much data over the internet connection? Quotas limit it per user and per device: for guests, children or a connection with a limited volume.') }}</p>
    <p><span class="label label-default" id="qu_state">...</span></p>
</div>
<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formQuota, 'id': 'frm_quota']) }}
</div>
<div class="content-box" style="padding-top: 10px;">
    <h2 style="padding-left: 10px;">{{ lang._('Quotas') }}</h2>
    {{ partial('layout_partials/base_bootgrid_table', formGridQuota) }}
</div>
<div class="content-box" style="padding-top: 10px;">
    <h2 style="padding-left: 10px;">{{ lang._('Time for applications') }}</h2>
    {{ partial('layout_partials/base_bootgrid_table', formGridTime) }}
</div>
<div class="content-box" style="padding: 10px;">
    <button class="btn btn-primary" id="quotaApply" data-endpoint="/api/bergfried/quota/reconfigure" data-label="{{ lang._('Apply') }}"
            data-error-title="{{ lang._('Error') }}" type="button"></button>
</div>
<div class="content-box" style="padding: 10px;">
    <h2>{{ lang._('Usage') }}</h2>
    <div id="qu_days" title="{{ lang._('the last 30 days') }}" style="margin-bottom: 10px;"></div>
    <div class="form-inline" style="margin-bottom: 10px;">
        <select id="qu_period" class="form-control">
            <option value="day">{{ lang._('today') }}</option>
            <option value="week">{{ lang._('this week') }}</option>
            <option value="month">{{ lang._('this month') }}</option>
        </select>
        <input type="text" class="form-control" id="qu_search" placeholder="{{ lang._('Search') }}"/>
    </div>
    <table class="table table-condensed table-hover">
        <thead><tr><th>{{ lang._('Who') }}</th><th class="text-right">{{ lang._('Received') }}</th><th class="text-right">{{ lang._('Sent') }}</th><th class="text-right">{{ lang._('Together') }}</th>
            <th>{{ lang._('Quotas') }}</th><th></th></tr></thead>
        <tbody id="qu_rows"></tbody>
    </table>
    <p class="text-muted" id="qu_more"></p>
    <p class="text-muted">{{ lang._('The volume of a user is also part of the volume of his devices. "New volume" makes everything used up to now not count for the quotas any more.') }}</p>
</div>
{{ partial("layout_partials/base_dialog", ['fields': formDialogQuota, 'id': formGridQuota['edit_dialog_id'], 'label': lang._('Quota')]) }}
{{ partial("layout_partials/base_dialog", ['fields': formDialogTime, 'id': formGridTime['edit_dialog_id'], 'label': lang._('Time for applications')]) }}
