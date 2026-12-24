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
                    (data.browsers || []).forEach(x => html += '<div class="text-muted">' + "{{ lang._('Only browsers') }}" + ': ' + esc(x.label) + ', ' + Number(x.browser) + " {{ lang._('connections of browsers') }}, " +
                        Number(x.other) + " {{ lang._('of apps passed since yesterday') }}" + '</div>');
                    html += data.malware_scan ? '<div class="text-success"><i class="fa fa-shield fa-fw"></i> ' +
                        "{{ lang._('Downloads are scanned for malware (c-icap, ClamAV).') }}</div>" : '';
                }
                const setup = data.setup || {};
                if (setup.running) {
                    html += '<div class="text-info"><i class="fa fa-spinner fa-pulse fa-fw"></i> ' + "{{ lang._('Malware scan') }}: " + esc(setup.text) + '</div>';
                    timer = setTimeout(updateStatus, 4000);
                } else if (setup.error && !data.malware_scan) {
                    html += '<div class="text-danger"><i class="fa fa-times-circle fa-fw"></i> ' + "{{ lang._('Malware scan') }}: " + esc(setup.text) + '</div>';
                }
                $("#tls_messages").html(html);
                proxyReady = !!data.proxy_ready && !!data.active;
                const missing = [];
                if (!proxyReady) {
                    missing.push("{{ lang._('Set up TLS inspection now') }}");
                } else if (!data.malware_scan && !setup.running) {
                    missing.push("{{ lang._('Set up the malware scan now') }}");
                }
                $("#tls_setup").toggle(missing.length > 0).find('span').text(missing[0] || '');
                if (location.hash === '#setup' && missing.length) {
                    history.replaceState(null, '', location.pathname);
                    showSetup();
                }
            });
            ajaxGet('/api/bergfried/tls/ca_info', {}, function (data) {
                if (data.available) {
                    $("#tls_ca").html('<a class="btn btn-default btn-xs" href="/api/bergfried/tls/ca"><i class="fa fa-download fa-fw"></i> ' +
                        "{{ lang._('Download CA certificate') }}</a> &nbsp;<b>" + esc(data.name) + '</b>, {{ lang._('valid until') }} ' +
                        esc(data.valid_to) + '<br/><small class="text-muted">SHA-256 ' + esc(data.sha256) + '</small>');
                } else {
                    $("#tls_ca").html('<span class="text-danger">' +
                        "{{ lang._('No CA yet, the button above creates one.') }}</span>");
                }
            });
        }

        let proxyReady = false;

        /* intrusion prevention in decrypted traffic: runs in the service of os-bergfried-htmlfilter */
        const quiet = (url, data) => $.ajax({
            url: url, type: data === undefined ? 'GET' : 'POST', dataType: 'json', timeout: 600000, global: false,
            contentType: 'application/json', data: data === undefined ? undefined : JSON.stringify(data)
        });
        let ipsOn = false;
        function updateInspection() {
            quiet('/api/bergfried/htmlfilter/status').done(function (data) {
                const ips = data.inspection || {};
                ipsOn = !!ips.enabled;
                const label = ips.active ? ['label-success', "{{ lang._('active') }}"] : ipsOn ? ['label-warning', "{{ lang._('not active') }}"] :
                    ['label-default', "{{ lang._('disabled') }}"];
                $("#ips_status").attr('class', 'label ' + label[0]).text(label[1]);
                $("#ips_text").text(ips.active ? Number(ips.rules) + " {{ lang._('rules') }}, " + Number(ips.blocking) + " {{ lang._('of them block') }}, " +
                    Number(ips.alerts) + " {{ lang._('alerts') }}, " + Number(ips.blocked) + " {{ lang._('transfers cut') }}" : ({
                    tls: "{{ lang._('TLS inspection is not active, nothing is decrypted.') }}",
                    rules: "{{ lang._('No rules yet: choose a protection profile for these devices, in the assistant under Rules for a group or in a security policy.') }}",
                    service: "{{ lang._('The service does not run (yet). After switching on it needs up to a minute, else see the log file.') }}"
                })[ips.problem] || '');
                $("#ips_policy").toggle(ips.problem === 'rules');
                $("#ips_switch").text(ipsOn ? "{{ lang._('Switch off') }}" : "{{ lang._('Switch on') }}").attr('class', 'btn btn-sm ' + (ipsOn ? 'btn-default' : 'btn-success'));
                $("#ips_box").show();
            });
        }
        $("#ips_switch").click(function () {
            const button = $(this).prop('disabled', true);
            const spin = $('<i class="fa fa-spinner fa-pulse fa-fw"/>').insertAfter(button);
            const failed = text => $("#ips_error").text(text);
            failed('');
            quiet('/api/bergfried/htmlfilter/set', {htmlfilter: {ips: ipsOn ? '0' : '1'}}).then(function (data) {
                if (data.result !== 'saved') {
                    return $.Deferred().reject({statusText: Object.values(data.validations || {}).join(' ') || 'not saved'});
                }
                return quiet('/api/bergfried/htmlfilter/reconfigure', {});
            }).done(function (data) {
                if (data.status !== 'ok') {
                    failed(data.message || data.status);
                }
            }).fail(xhr => failed(xhr.statusText || 'error')).always(function () {
                button.prop('disabled', false);
                spin.remove();
                updateInspection();
                setTimeout(updateInspection, 20000);
            });
        });

        function showSetup() {
            const box = (id, checked, text) => '<div class="checkbox"><label><input type="checkbox" id="' + id + '"' +
                (checked ? ' checked' : '') + '> ' + text + '</label></div>';
            const legal = $('[id="tls.legal_ack"]').prop('checked');
            const dialog = $('<div/>').html(
                (proxyReady ? '' : '<p>' + "{{ lang._('This sets up the web proxy (Squid) with everything the inspection needs:') }}" + '</p><ul>' +
                    '<li>' + "{{ lang._('transparent proxy and SSL inspection on') }}" + '</li>' +
                    '<li>' + "{{ lang._('an own CA, unless one is selected already') }}" + '</li>' +
                    '<li>' + "{{ lang._('interfaces as selected on this page (LAN when none is)') }}" + '</li></ul>') +
                box('setup_malware', true, "{{ lang._('Scan downloads for malware: ClamAV and c-icap. Needs about 2 GB of memory; the signatures are downloaded in the background.') }}") +
                box('setup_legal', legal, "{{ lang._('I have read the legal notes on this page and checked them for this network.') }}") +
                (proxyReady ? '' : '<p class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' +
                    "{{ lang._('Clients that do not trust the CA yet will see certificate errors. For a first test enter a single device under Inspected networks.') }}" + '</p>') +
                '<div id="setup_error" class="text-danger" style="white-space: pre-wrap;"></div>');
            BootstrapDialog.show({
                title: proxyReady ? "{{ lang._('Malware scan') }}" : "{{ lang._('Set up TLS inspection') }}",
                message: dialog,
                closable: false,
                buttons: [{
                    label: "{{ lang._('Set up') }}",
                    cssClass: 'btn-primary',
                    autospin: true,
                    action: function (ref) {
                        const failed = function (text) {
                            ref.$modalBody.find('#setup_error').text(text);
                            ref.enableButtons(true);
                            ref.getModalFooter().find('.btn-primary i, .btn-primary .icon-spin').remove();
                        };
                        if (!ref.$modalBody.find('#setup_legal').prop('checked')) {
                            return failed("{{ lang._('Confirm the legal notes first.') }}");
                        }
                        ref.enableButtons(false);
                        const malware = ref.$modalBody.find('#setup_malware').prop('checked') ? '1' : '0';
                        const run = () => $.ajax({
                            url: '/api/bergfried/tls/setup', type: 'POST', dataType: 'json', timeout: 600000,
                            data: {legal: '1', proxy: proxyReady ? '0' : '1', malware: malware}
                        }).done(function (data) {
                            if (data.status !== 'ok') {
                                return failed(data.message || "{{ lang._('failed') }}");
                            }
                            ref.close();
                            loadForm();
                            setTimeout(updateStatus, 1000);
                        }).fail(() => failed("{{ lang._('no answer from the firewall') }}"));
                        if (proxyReady) {
                            return run();
                        }
                        /* what was changed on the page counts too */
                        $('[id="tls.enabled"], [id="tls.legal_ack"]').prop('checked', true);
                        const interfaces = $('[id="tls.interfaces"]');
                        if (!(interfaces.val() || []).length) {
                            interfaces.selectpicker('val', ['lan']);
                        }
                        saveFormToEndpoint('/api/bergfried/tls/set', 'frm_tls', run, true,
                            () => failed("{{ lang._('Check the settings on the page.') }}"));
                    }
                }, {
                    label: "{{ lang._('Cancel') }}",
                    action: ref => ref.close()
                }]
            });
        }
        $("#tls_setup").click(showSetup);

        bergfriedChoices({'tls.sources': ['networks', 'hosts'], 'tls.exclude_sources': ['networks', 'hosts'], 'tls.browsers_only': ['users', 'groups', 'devices', 'networks']});
        const loadForm = () => mapDataToFormUI({'frm_tls': '/api/bergfried/tls/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        loadForm().done(updateStatus);
        updateInspection();

        function updateRefused() {
            quiet('/api/bergfried/tls/refused').done(function (data) {
                const hosts = refusedRows = data.hosts || [];
                $("#refused_none").toggle(!hosts.length);
                $("#refused_table, #refused_all, #refused_some").toggle(hosts.length > 0);
                $("#refused_table tbody").html(hosts.map(x => '<tr><td>' + (/[a-z]/i.test(x.host) && !x.host.includes(':') ? '<input type="checkbox" class="refused_pick" value="' + esc(x.host) + '"/>' : '') + '</td><td><b>' + esc(x.host) +
                    '</b></td><td>' + esc((x.who || []).map(w => w.label).filter((w, i, all) => all.indexOf(w) === i).join(', ')) + '</td><td class="text-right">' + Number(x.count) + '</td><td>' + esc(new Date(x.last * 1000).toLocaleString()) +
                    '</td><td>' + (x.sure ? "{{ lang._('does not accept the certificate') }}" : "{{ lang._('hung up when it saw the certificate') }}") + '</td></tr>').join(''));
            });
        }
        let refusedRows = [];
        $("#refused_all, #refused_some").click(function () {
            const hosts = $(".refused_pick:checked").map(function () { return $(this).val(); }).get();
            const some = this.id === 'refused_some';
            const pairs = refusedRows.filter(x => hosts.includes(x.host)).flatMap(x => (x.who || []).map(w => x.host + '=' + w.value));
            const note = text => $("#refused_error").text(text);
            note(hosts.length ? '' : "{{ lang._('Tick the servers first.') }}");
            if (!hosts.length) {
                return;
            }
            const button = $(this).prop('disabled', true);
            button.find('i').attr('class', 'fa fa-spinner fa-pulse fa-fw');
            $.ajax({url: '/api/bergfried/tls/' + (some ? 'except' : 'exempt'), type: 'POST', dataType: 'json', global: false, data: some ? {pairs: pairs.join(',')} : {hosts: hosts.join(',')}}).then(function (data) {
                if (data.result !== 'saved') {
                    return $.Deferred().reject({statusText: Object.values(data.validations || {}).join(' ') || 'not saved'});
                }
                return quiet('/api/bergfried/tls/reconfigure', {});
            }).fail(xhr => note(xhr.statusText || 'error')).always(function () {
                button.prop('disabled', false).find('i').attr('class', 'fa fa-unlock-alt fa-fw');
                loadForm().done(updateStatus);
                updateRefused();
            });
        });
        $("#refused_refresh").click(updateRefused);
        updateRefused();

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
            &nbsp; <button class="btn btn-success" id="tls_setup" type="button" style="display: none;">
                <i class="fa fa-magic fa-fw"></i> <span></span>
            </button>
            <div id="tls_messages" style="margin-top: 8px;"></div>
            <br/>
        </div>
    </div>
</section>

<div class="content-box" id="ips_box" style="padding: 10px; display: none;">
    <h3 style="font-size: 16px;">{{ lang._('Look for attacks in decrypted traffic') }}</h3>
    <p>
        <span id="ips_status" class="label label-default"></span> <span id="ips_text"></span>
        <a id="ips_policy" href="/ui/bergfried/assistant" style="display: none;">{{ lang._('Open the assistant') }}</a>
    </p>
    <p><button type="button" class="btn btn-sm btn-default" id="ips_switch"></button></p>
    <div id="ips_error" class="text-danger"></div>
    <p class="text-muted">{{ lang._('The decrypted requests and answers go through a second Suricata, with the profiles of the security policies. Works on OpenVPN and WireGuard too. Content only arrives after it was permitted. Needs 0.5 to 1 GB of memory.') }}</p>
</div>

<div class="content-box" style="padding: 10px;" id="refused">
    <button class="btn btn-default btn-sm pull-right" id="refused_refresh" type="button"><i class="fa fa-refresh fa-fw"></i></button>
    <h3 style="font-size: 16px;">{{ lang._('An app does not work? Programs that refuse the certificate') }}</h3>
    <p>{{ lang._('Many apps, on Android nearly all, do not accept a CA that you installed yourself, although the browser does. The firewall does not block them, they hang up themselves. Try the app, press the button at the top right, tick its servers and exempt them. The browser is still inspected at all other servers.') }}</p>
    <p id="refused_none" class="text-muted">{{ lang._('Nobody refused the certificate within the last seven days.') }}</p>
    <div style="overflow-x: auto;">
        <table class="table table-condensed table-striped" id="refused_table" style="display: none;">
            <thead><tr><th></th><th>{{ lang._('Server') }}</th><th>{{ lang._('Devices') }}</th><th class="text-right">{{ lang._('How often') }}</th><th>{{ lang._('Last') }}</th><th>{{ lang._('What happened') }}</th></tr></thead>
            <tbody></tbody>
        </table>
    </div>
    <button type="button" class="btn btn-primary btn-sm" id="refused_some" style="display: none;"><i class="fa fa-unlock-alt fa-fw"></i> {{ lang._('Do not decrypt them for these users and devices') }}</button>
    <button type="button" class="btn btn-default btn-sm" id="refused_all" style="display: none;"><i class="fa fa-unlock-alt fa-fw"></i> {{ lang._('Do not decrypt them for anybody') }}</button>
    <span id="refused_error" class="text-danger"></span>
    <p class="text-muted" style="margin-top: 8px;">{{ lang._('Is nearly everything of one device in the list? Then the CA certificate is missing on it, see below.') }}</p>
</div>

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
        {{ lang._('Devices without the CA see certificate errors: add them to "Never inspect these hosts".') }}
    </p>
</div>
