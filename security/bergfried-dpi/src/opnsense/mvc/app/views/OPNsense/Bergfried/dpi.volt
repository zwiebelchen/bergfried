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

        function updateStatus() {
            ajaxGet('/api/bergfried/dpi/status', {}, function (data) {
                const labels = {
                    running: ['label-success', "{{ lang._('running') }}"],
                    stopped: ['label-danger', "{{ lang._('stopped') }}"],
                    idle: ['label-info', "{{ lang._('idle, no policy uses protocol selectors') }}"],
                    disabled: ['label-default', "{{ lang._('disabled') }}"]
                };
                const l = labels[data.status] || labels.disabled;
                $("#dpi_status").attr('class', 'label ' + l[0]).text(l[1]);
            });
        }

        function updateStats() {
            ajaxGet('/api/bergfried/dpi/stats', {}, function (data) {
                const clients = data.clients || [];
                if (!data.updated) {
                    $("#dpi_summary").text("{{ lang._('No data yet.') }}");
                } else {
                    $("#dpi_summary").text(
                        "{{ lang._('Since') }} " + new Date(data.started * 1000).toLocaleString() + ": " +
                        data.flows + " {{ lang._('connections recognised') }}, " + data.blocked + " {{ lang._('blocked') }}, " +
                        data.active_flows + " {{ lang._('active') }} ({{ lang._('mode') }} " + data.license + ")" +
                        (data.inline ? ". {{ lang._('In the data path') }}: " + data.inline.packets + " {{ lang._('packets') }}, " +
                            data.inline.dropped + " {{ lang._('dropped') }}" : '')
                    );
                }
                const protocols = {};
                clients.forEach(function (c) {
                    const p = protocols[c.protocol] || (protocols[c.protocol] = {flows: 0, blocked: 0, clients: 0});
                    p.flows += c.flows; p.blocked += c.blocked; p.clients += 1;
                });
                const rows = Object.entries(protocols).sort((a, b) => b[1].flows - a[1].flows).slice(0, 50).map(
                    ([name, p]) => '<tr><td>' + esc(name) + '</td><td>' + p.clients + '</td><td>' + p.flows +
                        '</td><td>' + (p.blocked ? '<span class="text-danger">' + p.blocked + '</span>' : 0) + '</td></tr>'
                );
                $("#dpi_protocols tbody").html(rows.join('') ||
                    '<tr><td colspan="4"><i>{{ lang._('No data yet.') }}</i></td></tr>');
                const top = clients.slice().sort((a, b) => b.flows - a.flows).slice(0, 50).map(
                    c => '<tr><td>' + esc(c.client) + '</td><td>' + esc(c.protocol) + '</td><td>' + c.flows +
                        '</td><td>' + (c.blocked ? '<span class="text-danger">' + c.blocked + '</span>' : 0) + '</td></tr>'
                );
                $("#dpi_clients tbody").html(top.join('') ||
                    '<tr><td colspan="4"><i>{{ lang._('No data yet.') }}</i></td></tr>');
            });
        }

        mapDataToFormUI({'frm_dpi': '/api/bergfried/dpi/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
        });
        updateStatus();
        updateStats();
        setInterval(updateStats, 30000);

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/dpi/set', 'frm_dpi', function () {
                    dfObj.resolve();
                });
                return dfObj;
            },
            onAction: function (data, status) {
                if (data && data.status === 'failed') {
                    BootstrapDialog.show({
                        type: BootstrapDialog.TYPE_DANGER,
                        title: "{{ lang._('Deep packet inspection') }}",
                        message: $('<pre/>').text(data.message || ''),
                        buttons: [{label: "{{ lang._('Close') }}", action: function (d) { d.close(); }}]
                    });
                }
                updateStatus();
            }
        });
        $("#flushAct").SimpleActionButton({onAction: updateStats});
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formDpi, 'id': 'frm_dpi']) }}
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/dpi/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying deep packet inspection') }}"
                    type="button"
            ></button>
            <button class="btn btn-default" id="flushAct"
                    data-endpoint="/api/bergfried/dpi/flush"
                    data-label="{{ lang._('Unblock all addresses') }}"
                    data-error-title="{{ lang._('Error') }}"
                    type="button"
            ></button>
            &nbsp; {{ lang._('Service') }}: <span id="dpi_status" class="label label-default"></span>
            <br/><br/>
        </div>
    </div>
</section>

<div class="content-box" style="padding: 10px;">
    <h3 style="font-size: 16px;">{{ lang._('Recognised protocols') }}</h3>
    <p id="dpi_summary" class="text-muted"></p>
    <div class="row">
        <div class="col-md-6">
            <table id="dpi_protocols" class="table table-condensed table-striped">
                <thead><tr><th>{{ lang._('Protocol') }}</th><th>{{ lang._('Clients') }}</th><th>{{ lang._('Connections') }}</th><th>{{ lang._('Blocked') }}</th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
        <div class="col-md-6">
            <table id="dpi_clients" class="table table-condensed table-striped">
                <thead><tr><th>{{ lang._('Client') }}</th><th>{{ lang._('Protocol') }}</th><th>{{ lang._('Connections') }}</th><th>{{ lang._('Blocked') }}</th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
    <p class="text-muted">
        {{ lang._('Statistics only cover the interfaces of policies with protocol selectors. nDPI recognises a protocol after a few packets: the first packets of a connection pass, then the connection is cut. When nDPI only sees a copy, the remote address is blocked as well.') }}
    </p>
</div>
