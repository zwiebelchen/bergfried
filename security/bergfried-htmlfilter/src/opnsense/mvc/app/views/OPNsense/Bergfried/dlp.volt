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

{{ partial("OPNsense/Bergfried/choices") }}

<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        let timer = null;

        function updateStatus() {
            clearTimeout(timer);
            ajaxGet('/api/bergfried/dlp/status', {}, function (data) {
                const label = !data.enabled ? ['label-default', "{{ lang._('disabled') }}"] :
                    data.active ? ['label-success', "{{ lang._('active') }}"] : ['label-danger', "{{ lang._('not active') }}"];
                const stats = data.stats || {};
                $("#dlp_state").attr('class', 'label ' + label[0]).text(label[1]);
                $("#dlp_problems").html((data.problems || []).map(x => '<li>' + esc(x) + '</li>').join(''));
                $("#dlp_notes").html((data.notes || []).map(x => '<li>' + esc(x) + '</li>').join(''));
                $("#dlp_stats").text(data.enabled ? "{{ lang._('Uploads checked') }}: " + Number(stats.uploads || 0) + ", {{ lang._('hits') }}: " + Number(stats.found || 0) +
                    ", {{ lang._('blocked') }}: " + Number(stats.blocked || 0) + ", {{ lang._('not or only partly checked') }}: " + Number(stats.unchecked || 0) : '');
                $("#dlp_hits tbody").html((data.hits || []).map(x => '<tr><td>' + esc(new Date(x.time * 1000).toLocaleString()) + '</td><td>' + esc(x.src) + (x.user ? ' (' + esc(x.user) + ')' : '') + '</td><td>' +
                    esc(x.host) + '</td><td>' + esc(x.rule) + '</td><td>' + esc(x.what) + '</td><td>' + esc(x.file) + '</td><td class="' + (x.blocked ? 'text-danger' : '') + '">' +
                    (x.blocked ? "{{ lang._('blocked') }}" : "{{ lang._('reported') }}") + '</td></tr>').join('') ||
                    '<tr><td colspan="7">' + "{{ lang._('no hits yet') }}" + '</td></tr>');
                timer = setTimeout(updateStatus, 15000);
            });
        }

        function failed(text) {
            BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, message: $('<div/>').text(text || "{{ lang._('failed') }}")});
        }

        mapDataToFormUI({'frm_dlp': '/api/bergfried/dlp/get'}).done(updateStatus);

        bergfriedChoices({
            'rule.users': ['users', 'groups', 'devices'],
            'rule.users_exempt': ['users', 'groups', 'devices'],
            'rule.clients': ['networks', 'hosts'],
            'rule.clients_exempt': ['networks', 'hosts']
        });
        $("#{{ formGridRule['table_id'] }}").UIBootgrid({
            search: '/api/bergfried/dlp/searchRule/',
            get: '/api/bergfried/dlp/getRule/',
            set: '/api/bergfried/dlp/setRule/',
            add: '/api/bergfried/dlp/addRule/',
            del: '/api/bergfried/dlp/delRule/',
            toggle: '/api/bergfried/dlp/toggleRule/'
        });
        $("#grid-documents").UIBootgrid({
            search: '/api/bergfried/dlp/searchDocument/',
            del: '/api/bergfried/dlp/delDocument/'
        });

        $("#dlp_file").on('change', function () {
            const file = this.files[0];
            this.value = '';
            if (!file) {
                return;
            }
            if (file.size > 20 * 1024 * 1024) {
                failed("{{ lang._('The document is larger than 20 MB.') }}");
                return;
            }
            const reader = new FileReader();
            reader.onload = function () {
                $("#dlp_add").prop('disabled', true);
                ajaxCall('/api/bergfried/dlp/uploadDocument', {name: file.name, data: reader.result.split(',')[1] || ''}, function (data) {
                    $("#dlp_add").prop('disabled', false);
                    if (data && data.result === 'saved') {
                        $("#grid-documents").bootgrid('reload');
                    } else {
                        failed(data && data.message);
                    }
                });
            };
            reader.readAsDataURL(file);
        });
        $("#dlp_add").on('click', () => $("#dlp_file").trigger('click'));

        $("#dlpApply").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/dlp/set', 'frm_dlp', dfObj.resolve, true, dfObj.reject);
                return dfObj;
            },
            onAction: function (data) {
                if (data.status !== 'ok') {
                    failed(data.message);
                }
                updateStatus();
            }
        });
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('Looks for data that must not leave the network: in uploads, forms and chats of web sites, also inside of office files, PDF files and archives. The log says how much was found, never what.') }}</p>
    <p><span class="label label-default" id="dlp_state">...</span> <span id="dlp_stats"></span></p>
    <ul id="dlp_problems" class="text-danger"></ul>
    <ul id="dlp_notes"></ul>
</div>
<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formDlp, 'id': 'frm_dlp']) }}
</div>
<div class="content-box" style="padding-top: 10px;">
    <h2 style="padding-left: 10px;">{{ lang._('Rules') }}</h2>
    {{ partial('layout_partials/base_bootgrid_table', formGridRule) }}
</div>
<div class="content-box" style="padding: 10px;">
    <h2>{{ lang._('Documents') }}</h2>
    <p>{{ lang._('Documents to recognise, whole or in parts. Only a fingerprint is kept: the text can not be read from it, and no document stays on the firewall.') }}</p>
    <input type="file" id="dlp_file" style="display: none;"/>
    <button class="btn btn-default btn-sm" id="dlp_add" type="button">{{ lang._('Add a document') }}</button>
    <table id="grid-documents" class="table table-condensed table-hover table-striped">
        <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                <th data-column-id="name" data-type="string">{{ lang._('Name') }}</th>
                <th data-column-id="words" data-type="string">{{ lang._('Words') }}</th>
                <th data-column-id="added" data-type="string">{{ lang._('Added') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
        </thead>
        <tbody></tbody>
    </table>
</div>
<div class="content-box" style="padding: 10px;">
    <button class="btn btn-primary" id="dlpApply" data-endpoint="/api/bergfried/dlp/reconfigure" data-label="{{ lang._('Apply') }}"
            data-error-title="{{ lang._('Error') }}" type="button"></button>
</div>
<div class="content-box" style="padding: 10px;">
    <h2>{{ lang._('Hits') }}</h2>
    <table class="table table-condensed table-striped" id="dlp_hits">
        <thead><tr><th>{{ lang._('Time') }}</th><th>{{ lang._('Client') }}</th><th>{{ lang._('Server') }}</th><th>{{ lang._('Rule') }}</th>
            <th>{{ lang._('Found') }}</th><th>{{ lang._('File') }}</th><th>{{ lang._('Action') }}</th></tr></thead>
        <tbody></tbody>
    </table>
</div>
{{ partial("layout_partials/base_dialog", ['fields': formDialogRule, 'id': formGridRule['edit_dialog_id'], 'label': lang._('Rule')]) }}
