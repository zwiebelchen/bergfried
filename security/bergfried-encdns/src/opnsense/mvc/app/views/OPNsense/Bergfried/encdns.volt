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
        const esc = s => $('<div/>').text(s ?? '').html();

        function updateStatus() {
            ajaxGet('/api/bergfried/encdns/status', {}, function (data) {
                const labels = {
                    running: ['label-success', "{{ lang._('running') }}"],
                    stopped: ['label-danger', "{{ lang._('stopped') }}"],
                    disabled: ['label-default', "{{ lang._('disabled') }}"]
                };
                const l = labels[data.status] || labels.disabled;
                $("#encdns_status").attr('class', 'label ' + l[0]).text(l[1]);
            });
        }

        function updateHelp() {
            const host = esc(window.location.hostname);
            const v = id => $("#encdns\\." + id).val();
            const on = id => $("#encdns\\." + id).is(':checked');
            let rows = '';
            if (on('dot')) {
                rows += '<tr><td>DoT</td><td><code>' + host + (v('dot_port') !== '853' ? ':' + esc(v('dot_port')) : '') +
                    '</code></td><td>{{ lang._('Android: Settings, Network, Private DNS: host name only (port 853)') }}</td></tr>';
            }
            if (on('doh')) {
                rows += '<tr><td>DoH</td><td><code>https://' + host + ':' + esc(v('doh_port')) + esc(v('doh_path')) +
                    '</code></td><td>{{ lang._('Browsers (secure DNS, custom provider), Windows 11 (DNS over HTTPS template)') }}</td></tr>';
            }
            if (on('doq')) {
                rows += '<tr><td>DoQ</td><td><code>quic://' + host + (v('doq_port') !== '853' ? ':' + esc(v('doq_port')) : '') +
                    '</code></td><td>{{ lang._('AdGuard apps and other DoQ clients') }}</td></tr>';
            }
            $("#encdns_clients tbody").html(rows || '<tr><td colspan="3"><i>{{ lang._('No protocol enabled.') }}</i></td></tr>');
        }

        mapDataToFormUI({'frm_encdns': '/api/bergfried/encdns/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            updateHelp();
        });
        $("#frm_encdns").on('change', 'input, select', updateHelp);
        updateStatus();

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/encdns/set', 'frm_encdns', function () {
                    dfObj.resolve();
                });
                return dfObj;
            },
            onAction: function (data, status) {
                if (data && data.status === 'failed') {
                    BootstrapDialog.show({
                        type: BootstrapDialog.TYPE_DANGER,
                        title: "{{ lang._('Encrypted DNS') }}",
                        message: $('<pre/>').text(data.message || ''),
                        buttons: [{label: "{{ lang._('Close') }}", action: function (d) { d.close(); }}]
                    });
                }
                updateStatus();
            }
        });
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formEncdns, 'id': 'frm_encdns']) }}
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/encdns/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying encrypted DNS') }}"
                    type="button"
            ></button>
            &nbsp; {{ lang._('Service') }}: <span id="encdns_status" class="label label-default"></span>
            <br/><br/>
        </div>
    </div>
</section>

<div class="content-box" style="padding: 10px;">
    <h3 style="font-size: 16px;">{{ lang._('Client setup') }}</h3>
    <table id="encdns_clients" class="table table-condensed">
        <thead><tr><th>{{ lang._('Protocol') }}</th><th>{{ lang._('Address') }}</th><th>{{ lang._('Where to enter it') }}</th></tr></thead>
        <tbody></tbody>
    </table>
    <p class="text-muted">
        {{ lang._('Use the host name of the certificate. Encrypted DNS queries are answered by Unbound with the real client address, so blocklists, Bergfried policies (ad blocking, applications, categories) and the statistics apply to them as well.') }}
    </p>
</div>
