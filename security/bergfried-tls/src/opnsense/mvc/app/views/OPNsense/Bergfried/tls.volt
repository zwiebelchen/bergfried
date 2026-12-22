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
            ajaxGet('/api/bergfried/tls/status', {}, function (data) {
                let label = ['label-default', "{{ lang._('disabled') }}"];
                if (data.active) {
                    label = ['label-success', "{{ lang._('active') }}"];
                } else if (data.enabled) {
                    label = ['label-danger', "{{ lang._('not active') }}"];
                }
                $("#tls_status").attr('class', 'label ' + label[0]).text(label[1]);
                let html = '';
                (data.problems || []).forEach(p => html += '<div class="text-danger"><i class="fa fa-times-circle fa-fw"></i> ' + esc(p) + '</div>');
                (data.notes || []).forEach(p => html += '<div class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' + esc(p) + '</div>');
                if (data.active) {
                    html += '<div class="text-muted">' + data.sources + " {{ lang._('networks inspected') }}, " + data.exceptions +
                        " {{ lang._('exceptions') }}, " + data.bypass + " {{ lang._('sites never decrypted') }}" +
                        (data.blocked_types ? ', ' + data.blocked_types + " {{ lang._('file types blocked') }}" : '') + '</div>';
                    html += data.malware_scan ? '<div class="text-success"><i class="fa fa-shield fa-fw"></i> ' +
                        "{{ lang._('Downloads are scanned for malware (c-icap, ClamAV).') }}</div>" : '';
                }
                $("#tls_messages").html(html);
            });
            ajaxGet('/api/bergfried/tls/ca_info', {}, function (data) {
                if (data.available) {
                    $("#tls_ca").html('<a class="btn btn-default btn-xs" href="/api/bergfried/tls/ca"><i class="fa fa-download fa-fw"></i> ' +
                        "{{ lang._('Download CA certificate') }}</a> &nbsp;<b>" + esc(data.name) + '</b>, {{ lang._('valid until') }} ' +
                        esc(data.valid_to) + '<br/><small class="text-muted">SHA-256 ' + esc(data.sha256) + '</small>');
                } else {
                    $("#tls_ca").html('<span class="text-danger">' +
                        "{{ lang._('No CA selected in the web proxy (Services: Squid Web Proxy: Forward Proxy: SSL inspection).') }}</span>");
                }
            });
        }

        mapDataToFormUI({'frm_tls': '/api/bergfried/tls/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        updateStatus();

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/tls/set', 'frm_tls', function () {
                    dfObj.resolve();
                });
                return dfObj;
            },
            onAction: function (data, status) {
                if (data && data.status === 'failed') {
                    BootstrapDialog.show({
                        type: BootstrapDialog.TYPE_DANGER,
                        title: "{{ lang._('TLS inspection') }}",
                        message: $('<pre/>').text(data.message || ''),
                        buttons: [{label: "{{ lang._('Close') }}", action: function (d) { d.close(); }}]
                    });
                }
                updateStatus();
            }
        });
    });
</script>

<div class="alert alert-warning" role="alert" style="margin-bottom: 0;">
    <b>{{ lang._('Legal notes (no legal advice)') }}</b>
    <ul style="margin: 5px 0 0 0;">
        <li>{{ lang._('Decrypting traffic gives the firewall access to passwords, messages and health or banking data. Only inspect what you need and keep the logs short.') }}</li>
        <li>{{ lang._('Germany: if private use of the internet is allowed, the employer may count as a telecommunications provider and must respect the secrecy of telecommunications (section 3 TDDDG). Without a clear ban on private use or written consent, decryption can be a criminal offence (section 206 StGB).') }}</li>
        <li>{{ lang._('Technical monitoring of employees requires the consent of the works council (section 87 (1) no. 6 BetrVG), usually a works agreement.') }}</li>
        <li>{{ lang._('GDPR: you need a legal basis (Art. 6, Art. 88 with section 26 BDSG), must inform users (Art. 13) and usually carry out a data protection impact assessment (Art. 35). Involve your data protection officer.') }}</li>
        <li>{{ lang._('Exclude confidential communication: banking, health, works council, lawyers. Professional secrets (doctors, lawyers, tax advisers) are protected by section 203 StGB.') }}</li>
    </ul>
</div>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formTls, 'id': 'frm_tls']) }}
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/tls/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying TLS inspection') }}"
                    type="button"
            ></button>
            &nbsp; {{ lang._('Status') }}: <span id="tls_status" class="label label-default"></span>
            <div id="tls_messages" style="margin-top: 8px;"></div>
            <br/>
        </div>
    </div>
</section>

<div class="content-box" style="padding: 10px;">
    <h3 style="font-size: 16px;">{{ lang._('CA certificate for the clients') }}</h3>
    <p id="tls_ca"></p>
    <table class="table table-condensed">
        <thead><tr><th>{{ lang._('Clients') }}</th><th>{{ lang._('How to trust the CA') }}</th></tr></thead>
        <tbody>
            <tr><td>Windows ({{ lang._('domain') }})</td><td>{{ lang._('Group policy: Computer configuration, Windows settings, Security settings, Public key policies, Trusted root certification authorities: import the certificate.') }}</td></tr>
            <tr><td>Windows</td><td>{{ lang._('Open the file, Install certificate, Local machine, store "Trusted Root Certification Authorities".') }}</td></tr>
            <tr><td>macOS</td><td>{{ lang._('Keychain Access, System keychain: import, then set "Always trust" (or a configuration profile via MDM).') }}</td></tr>
            <tr><td>iOS / iPadOS</td><td>{{ lang._('Install the profile, then enable full trust in Settings, General, About, Certificate Trust Settings.') }}</td></tr>
            <tr><td>Android</td><td>{{ lang._('Settings, Security, Install certificate, CA certificate. Most apps ignore user CAs since Android 7: exclude Android devices or manage them (MDM).') }}</td></tr>
            <tr><td>Firefox</td><td>{{ lang._('Uses its own store: set security.enterprise_roots.enabled or the policy "Certificates: ImportEnterpriseRoots".') }}</td></tr>
            <tr><td>Linux</td><td>{{ lang._('Copy to /usr/local/share/ca-certificates/ (Debian, Ubuntu) and run update-ca-certificates.') }}</td></tr>
        </tbody>
    </table>
    <p class="text-muted">
        {{ lang._('Devices without the CA see certificate errors: add them to "Never inspect these hosts". Malware scanning of decrypted downloads: install os-c-icap and os-clamav and enable ICAP in the web proxy.') }}
    </p>
</div>
