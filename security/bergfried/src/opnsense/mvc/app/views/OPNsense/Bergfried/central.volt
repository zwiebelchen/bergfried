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

<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const when = t => t ? new Date(t * 1000).toLocaleString() : '';
        let timer = null;

        function failed(text) {
            BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, message: $('<div/>').text(text || "{{ lang._('failed') }}")});
        }

        function results(data) {
            return (data.results || []).map(x => '<li class="' + (x.ok ? 'text-success' : 'text-danger') + '"><b>' + esc(x.name) + '</b>: ' +
                (x.ok ? "{{ lang._('ok') }}" : (x.problems || []).map(esc).join('<br/>')) + '</li>').join('');
        }

        function update() {
            clearTimeout(timer);
            ajaxGet('/api/bergfried/central/status', {}, function (data) {
                if (!data || data.error) {
                    $("#central_message").text(data ? data.error : '');
                    timer = setTimeout(update, 30000);
                    return;
                }
                const push = data.push || {};
                $("#central_message").text('');
                $("#central_waiting").toggle(!!data.waiting && data.firewalls.length > 0);
                if (data.groups.length) {
                    const chosen = $("#central_groups").val() || '*';
                    $("#central_groups").html('<option value="*">' + "{{ lang._('all firewalls') }}" + '</option>' + data.groups.map(x => '<option>' + esc(x) + '</option>').join('')).val(chosen).show();
                }
                $("#centralPush").text(data.approval ? "{{ lang._('Ask for the distribution') }}" : "{{ lang._('Distribute') }}");
                $("#central_status tbody").html(data.firewalls.map(function (x) {
                    const state = !x.reachable ? ['danger', x.problem] : x.pending ? ['warning', "{{ lang._('waits for the confirmation') }}"] :
                        x.changed ? ['warning', "{{ lang._('changed there') }}"] : x.current ? ['success', "{{ lang._('up to date') }}"] :
                        x.version ? ['warning', "{{ lang._('older version') }}"] : ['default', "{{ lang._('nothing distributed yet') }}"];
                    const failures = x.failed || [];
                    return '<tr><td>' + esc(x.name) + '</td><td>' + esc((x.groups || []).join(', ')) + '</td><td><span class="text-' + state[0] + '">' + esc(state[1]) + '</span></td><td>' + esc(x.version) + '</td><td class="' +
                        (failures.length ? 'text-danger' : '') + '">' + (x.reachable ? esc(failures.join(', ') || "{{ lang._('all work') }}") : '') + '</td><td>' +
                        (x.reachable ? Number(x.summary.block || 0) + ' / ' + Number(x.summary.alert || 0) : '') + '</td></tr>';
                }).join('') || '<tr><td colspan="6">' + "{{ lang._('no firewall yet') }}" + '</td></tr>');
                $("#central_push").html(push.version ? '<p>' + (push.running ? '<i class="fa fa-spinner fa-pulse"></i> ' + "{{ lang._('Distributing version') }} " :
                    push.waiting ? '<i class="fa fa-hourglass-half"></i> ' + "{{ lang._('Another administrator has to approve version') }} " :
                    push.done ? "{{ lang._('Distributed version') }} " : "{{ lang._('Nothing was changed anywhere, not every firewall accepts version') }} ") +
                    esc(push.version) + (push.groups && push.groups !== '*' ? ' (' + esc(push.groups) + ')' : '') + ', ' + esc(when(push.time)) + '</p><ul>' + results(push) + '</ul>' : '');
                $("#centralPush, .central_again").prop('disabled', !!push.running);
                const rows = $("#central_versions tbody").empty();
                data.versions.forEach(function (x) {
                    rows.append($('<tr/>').append($('<td/>').text(x.id), $('<td/>').text(when(x.time)), $('<td/>').text(x.user + (x.approved && x.approved !== x.user ? ', ' + "{{ lang._('approved by') }} " + x.approved : '')), $('<td/>').text(x.comment), $('<td/>').append(
                        $('<button type="button" class="btn btn-xs btn-default"/>').text("{{ lang._('Compare') }}").on('click', () => compare(x.id)), ' ',
                        $('<button type="button" class="btn btn-xs btn-default central_again"/>').text(data.approval && !x.approved ? "{{ lang._('Approve and distribute') }}" : "{{ lang._('Distribute again') }}").prop('disabled', !!push.running)
                            .on('click', () => again(x.id)))));
                });
                timer = setTimeout(update, push.running ? 5000 : 30000);
            });
        }

        function start(version, comment) {
            ajaxCall('/api/bergfried/central/push', {version: version, comment: comment, groups: $("#central_groups").val() || '*'}, function (data) {
                if (!data || data.status !== 'started') {
                    failed(data && data.error);
                }
                setTimeout(update, 1500);
            });
        }

        function again(version) {
            BootstrapDialog.confirm({
                title: version,
                message: "{{ lang._('The firewalls get this version. The settings of this firewall stay as they are.') }}",
                callback: yes => yes && start(version, '')
            });
        }

        function compare(version) {
            ajaxGet('/api/bergfried/central/diff/' + version, {}, function (data) {
                const lines = (data.diff || []).filter(x => !/^(---|\+\+\+) /.test(x));
                BootstrapDialog.show({title: version + ' → ' + "{{ lang._('settings now') }}", size: BootstrapDialog.SIZE_WIDE, message: data.error ? esc(data.error) : lines.length ?
                    '<pre style="max-height: 60vh; overflow: auto;">' + lines.map(x => '<span class="' + (x[0] === '+' ? 'text-success' : 'text-danger') + '">' + esc(x) + '</span>').join('\n') + '</pre>' :
                    "{{ lang._('no difference') }}"});
            });
        }

        /* who may only distribute can not save */
        let changed = false;
        function save(then) {
            if (!changed) {
                then();
                return;
            }
            saveFormToEndpoint('/api/bergfried/central/set', 'frm_central', function () { changed = false; then(); }, true);
        }

        mapDataToFormUI({'frm_central': '/api/bergfried/central/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            update();
            setTimeout(() => $("#frm_central").on('change', 'input, select', () => changed = true), 500);
        });

        $("#{{ formGridFirewall['table_id'] }}").UIBootgrid({
            search: '/api/bergfried/central/searchFirewall/',
            get: '/api/bergfried/central/getFirewall/',
            set: '/api/bergfried/central/setFirewall/',
            add: '/api/bergfried/central/addFirewall/',
            del: '/api/bergfried/central/delFirewall/',
            toggle: '/api/bergfried/central/toggleFirewall/'
        });

        $("#firewall\\.fingerprint").after($('<button type="button" class="btn btn-default btn-xs" id="central_read"/>').text("{{ lang._('Read the certificate') }}").on('click', function () {
            ajaxCall('/api/bergfried/central/certificate', {url: $("#firewall\\.url").val()}, function (data) {
                if (data && data.fingerprint) {
                    $("#firewall\\.fingerprint").val(data.fingerprint);
                } else {
                    failed(data && data.error);
                }
            });
        }));

        $("#centralCheck").on('click', function () {
            const button = $(this).prop('disabled', true);
            save(() => ajaxCall('/api/bergfried/central/check', {}, function (data) {
                button.prop('disabled', false);
                BootstrapDialog.show({title: "{{ lang._('Check') }}", message: data.error ? esc(data.error) : '<ul>' + results(data) + '</ul>'});
            }));
        });
        $("#centralPush").on('click', () => save(function () {
            start('new', $("#central_comment").val());
            $("#central_comment").val('');
        }));
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('This firewall gives its policies to other firewalls. Every one of them checks the settings first; only when all accept them they are used. A firewall that can not be reached any more with the new settings goes back to the previous ones by itself.') }}</p>
    <p class="text-danger" id="central_message"></p>
    <table class="table table-condensed table-striped" id="central_status">
        <thead><tr><th>{{ lang._('Firewall') }}</th><th>{{ lang._('Groups') }}</th><th>{{ lang._('State') }}</th><th>{{ lang._('Version') }}</th><th>{{ lang._('Protections') }}</th>
            <th>{{ lang._('Blocked / reported in 24 hours') }}</th></tr></thead>
        <tbody></tbody>
    </table>
</div>
<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formCentral, 'id': 'frm_central']) }}
</div>
<div class="content-box" style="padding: 10px;">
    <div class="alert alert-info" id="central_waiting" style="display: none;">{{ lang._('The settings of this firewall were changed since the last distribution.') }}</div>
    <div class="form-inline">
        <input type="text" class="form-control" id="central_comment" maxlength="200" style="width: 24em;" placeholder="{{ lang._('What was changed (optional)') }}"/>
        <select class="form-control" id="central_groups" style="display: none;"></select>
        <button class="btn btn-primary" id="centralPush" type="button">{{ lang._('Distribute') }}</button>
        <button class="btn btn-default" id="centralCheck" type="button">{{ lang._('Only check') }}</button>
    </div>
    <div id="central_push" style="padding-top: 10px;"></div>
</div>
<div class="content-box" style="padding-top: 10px;">
    <h2 style="padding-left: 10px;">{{ lang._('Firewalls') }}</h2>
    {{ partial('layout_partials/base_bootgrid_table', formGridFirewall) }}
</div>
<div class="content-box" style="padding: 10px;">
    <h2>{{ lang._('Versions') }}</h2>
    <table class="table table-condensed table-striped" id="central_versions">
        <thead><tr><th>{{ lang._('Version') }}</th><th>{{ lang._('Time') }}</th><th>{{ lang._('User') }}</th><th>{{ lang._('Comment') }}</th><th></th></tr></thead>
        <tbody></tbody>
    </table>
</div>
{{ partial("layout_partials/base_dialog", ['fields': formDialogFirewall, 'id': formGridFirewall['edit_dialog_id'], 'label': lang._('Firewall')]) }}
