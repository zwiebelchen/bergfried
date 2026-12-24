{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
{{ partial("OPNsense/Bergfried/choices") }}

<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const size = x => x >= 1073741824 ? (x / 1073741824).toFixed(1) + ' GB' : x >= 104858 ? (x / 1048576).toFixed(1) + ' MB' : x ? Math.ceil(x / 1024) + ' KB' : '';
        const when = x => x ? new Date(x * 1000).toLocaleString() : '';
        let timer = null, open = {};

        function updateStatus() {
            clearTimeout(timer);
            ajaxGet('/api/bergfried/cloud/status', {}, function (data) {
                const label = !data.enabled ? ['label-default', "{{ lang._('disabled') }}"] :
                    data.active ? ['label-success', "{{ lang._('active') }}"] : ['label-danger', "{{ lang._('not active') }}"];
                $("#cloud_state").attr('class', 'label ' + label[0]).text(label[1]);
                $("#cloud_problems").html((data.problems || []).map(x => '<li>' + esc(x) + '</li>').join(''));
                $("#cloud_notes").html((data.notes || []).map(x => '<li>' + esc(x) + '</li>').join(''));
                $("#cloud_used tbody").html((data.services || []).map(function (x) {
                    const shown = open[x.id] ? '' : ' style="display: none;"';
                    return '<tr class="cloud_service" data-id="' + esc(x.id) + '" style="cursor: pointer;"><td><i class="fa fa-fw ' + (open[x.id] ? 'fa-caret-down' : 'fa-caret-right') + '"></i> <b>' + esc(x.name) + '</b></td><td>' + esc(x.kind) + '</td><td>' +
                        (x.approved ? '<span class="label label-success">' + "{{ lang._('approved') }}" : '<span class="label label-default">' + "{{ lang._('not approved') }}") + '</span></td><td>' + Number(x.client_count) + '</td><td>' +
                        (Number(x.uploads) || '') + '</td><td>' + size(Number(x.bytes)) + '</td><td class="text-danger">' + (Number(x.blocked) || '') + '</td><td>' + esc(when(x.last)) + '</td></tr>' +
                        x.clients.map(y => '<tr class="cloud_client" data-of="' + esc(x.id) + '"' + shown + '><td style="padding-left: 3em;">' + esc(y.user ? y.user + ' (' + y.client + ')' : y.client) + '</td><td colspan="3" class="text-muted">' +
                            (y.dns ? "{{ lang._('only seen in the DNS, not decrypted') }}" : '') + '</td><td>' + (Number(y.uploads) || '') + '</td><td>' + size(Number(y.bytes)) + '</td><td class="text-danger">' +
                            (Number(y.blocked) || '') + '</td><td>' + esc(when(y.last)) + '</td></tr>').join('');
                }).join('') || '<tr><td colspan="8">' + "{{ lang._('no cloud service seen yet') }}" + '</td></tr>');
                timer = setTimeout(updateStatus, 30000);
            });
        }
        $("#cloud_used").on('click', '.cloud_service', function () {
            const id = $(this).data('id');
            open[id] = !open[id];
            $(this).find('i').toggleClass('fa-caret-down', open[id]).toggleClass('fa-caret-right', !open[id]);
            $("#cloud_used .cloud_client").filter(function () { return $(this).data('of') === id; }).toggle(open[id]);
        });

        mapDataToFormUI({'frm_cloud': '/api/bergfried/cloud/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
            updateStatus();
        });
        bergfriedChoices({'rule.users': ['networks', 'devices', 'users', 'groups']});
        $("#{{ formGridRule['table_id'] }}").UIBootgrid({
            search: '/api/bergfried/cloud/searchRule/',
            get: '/api/bergfried/cloud/getRule/',
            set: '/api/bergfried/cloud/setRule/',
            add: '/api/bergfried/cloud/addRule/',
            del: '/api/bergfried/cloud/delRule/',
            toggle: '/api/bergfried/cloud/toggleRule/'
        });
        $("#cloudApply").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/cloud/set', 'frm_cloud', dfObj.resolve, true, dfObj.reject);
                return dfObj;
            },
            onAction: function () {
                setTimeout(updateStatus, 1500);
            }
        });
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('Which cloud services are used, by whom, and what may be done there: for example read files on Dropbox, but not upload any.') }}</p>
    <p><span class="label label-default" id="cloud_state">...</span></p>
    <ul id="cloud_problems" class="text-danger"></ul>
    <ul id="cloud_notes"></ul>
</div>
<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formCloud, 'id': 'frm_cloud']) }}
</div>
<div class="content-box" style="padding-top: 10px;">
    <h2 style="padding-left: 10px;">{{ lang._('Rules') }}</h2>
    {{ partial('layout_partials/base_bootgrid_table', formGridRule) }}
</div>
<div class="content-box" style="padding: 10px;">
    <button class="btn btn-primary" id="cloudApply" data-endpoint="/api/bergfried/cloud/reconfigure" data-label="{{ lang._('Apply') }}"
            data-error-title="{{ lang._('Error') }}" type="button"></button>
</div>
<div class="content-box" style="padding: 10px;">
    <h2>{{ lang._('Services in use, last 30 days') }}</h2>
    <table class="table table-condensed" id="cloud_used">
        <thead><tr><th>{{ lang._('Service') }}</th><th>{{ lang._('Kind') }}</th><th></th><th>{{ lang._('Clients') }}</th><th>{{ lang._('Uploads') }}</th>
            <th>{{ lang._('Uploaded') }}</th><th>{{ lang._('Blocked') }}</th><th>{{ lang._('Last use') }}</th></tr></thead>
        <tbody></tbody>
    </table>
    <small class="text-muted">{{ lang._('The user is the one who is logged on there now.') }}</small>
</div>
{{ partial("layout_partials/base_dialog", ['fields': formDialogRule, 'id': formGridRule['edit_dialog_id'], 'label': lang._('Rule')]) }}
