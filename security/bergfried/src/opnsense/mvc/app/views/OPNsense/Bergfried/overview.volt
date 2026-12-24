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

<style>
    #ov_networks td, #ov_devices td { vertical-align: top; }
    #ov_networks small, #ov_devices small { display: block; color: #777; }
    .ov_scroll { overflow-x: auto; }
</style>

<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const parts = {
            ads: ["{{ lang._('Advertisements (DNS)') }}", '/ui/bergfried/#adblock'],
            apps: ["{{ lang._('Applications') }}", '/ui/bergfried/#applications'],
            threat: ["{{ lang._('Known attackers') }}", '/ui/bergfried/#threat'],
            dns: ["{{ lang._('DNS enforcement') }}", '/ui/bergfried/#enforce'],
            decrypt: ["{{ lang._('Decryption') }}", '/ui/bergfried/tls'],
            html: ["{{ lang._('HTML filter, cookie notices') }}", '/ui/bergfried/htmlfilter'],
            malware: ["{{ lang._('Malware scan') }}", '/ui/bergfried/tls'],
            attacks: ["{{ lang._('Attacks (IPS)') }}", '/ui/bergfried/#security'],
            dlp: ["{{ lang._('Data loss prevention') }}", '/ui/bergfried/dlp'],
            search: ["{{ lang._('SafeSearch') }}", '/ui/bergfried/#security']
        };
        const icons = {
            on: ['fa-check-circle text-success', "{{ lang._('active') }}", "{{ lang._('decided before anything passes') }}"],
            partial: ['fa-adjust text-warning', "{{ lang._('partly') }}", "{{ lang._('works, but something passes without a look at it') }}"],
            report: ['fa-eye text-info', "{{ lang._('only reports') }}", "{{ lang._('is seen and logged, not stopped') }}"],
            broken: ['fa-exclamation-triangle text-danger', "{{ lang._('does not work') }}", "{{ lang._('switched on, but without effect') }}"],
            exempt: ['fa-share text-muted', "{{ lang._('left out') }}", "{{ lang._('by an exception in the settings') }}"],
            off: ['fa-minus text-muted', "{{ lang._('off') }}", "{{ lang._('or not for this network') }}"]
        };
        const cell = item => '<td><i class="fa fa-fw ' + icons[item[0]][0] + '" title="' + icons[item[0]][1] + '"></i><small>' + esc(item[1] || icons[item[0]][1]) + '</small></td>';
        const mark = item => '<td class="text-center"><i class="fa fa-fw ' + icons[item[0]][0] + '" title="' + esc(icons[item[0]][1] + (item[1] ? ': ' + item[1] : '')) + '"></i></td>';
        const names = {};
        $("#ov_legend").html(Object.values(icons).map(x => '<span style="margin-right: 1.5em; white-space: nowrap;"><i class="fa fa-fw ' + x[0] + '"></i> <b>' + x[1] + '</b>: ' + x[2] + '</span>').join(' '));

        function load() {
            ajaxGet('/api/bergfried/service/overview', {}, function (data) {
                $("#ov_loading").hide();
                const keys = (data.keys || []).filter(x => parts[x]);
                const head = keys.map(x => '<th><a href="' + parts[x][1] + '">' + parts[x][0] + '</a></th>').join('');
                $("#ov_off").toggle(data.enabled === false);
                $("#ov_unapplied").toggle((data.unapplied || []).length > 0).find('b').text((data.unapplied || []).join(', '));
                $("#ov_networks thead").html('<tr><th>' + "{{ lang._('Network') }}" + '</th>' + head + '</tr>');
                $("#ov_networks tbody").html((data.networks || []).map(x => '<tr><td><b>' + esc(names[x.interface] || x.interface) + '</b><small>' + esc(x.network) +
                    '</small></td>' + keys.map(k => cell(x.protection[k])).join('') + '</tr>').join('') ||
                    '<tr><td colspan="' + (keys.length + 1) + '">' + "{{ lang._('no internal network found') }}" + '</td></tr>');
                $("#ov_devices thead").html('<tr><th>' + "{{ lang._('Device') }}" + '</th><th>' + "{{ lang._('Last seen') }}" + '</th><th>' +
                    "{{ lang._('Pages filtered') }}" + '</th><th>' + "{{ lang._('Advertisements blocked') }}" + '</th>' + head + '</tr>');
                $("#ov_devices tbody").html((data.devices || []).map(x => '<tr><td><b>' + esc(x.name || x.address) + '</b><small>' +
                    esc([x.name ? x.address : '', names[x.interface] || x.interface, x.user, x.mac, x.maker, x.type ? x.type + ' (' + x.why + ')' : ''].filter(y => y).join(', ')) + '</small>' +
                    approval(data.approval || {}, x) + '</td><td>' + esc(new Date(x.last * 1000).toLocaleString()) +
                    '</td><td>' + Number(x.pages) + '</td><td>' + (Number(x.blocked) + Number(x.denied)) + '</td>' + keys.map(k => mark(x.protection[k])).join('') +
                    '</tr>').join('') || '<tr><td colspan="' + (keys.length + 4) + '">' + "{{ lang._('No device yet. OPNsense is asked for the devices in the network every five minutes.') }}" + '</td></tr>');
                const a = data.approval || {};
                $("#ov_approval").toggle(!!a.mode && a.mode !== 'off').toggleClass('alert-warning', a.approved === 0 || a.waiting > 0)
                    .toggleClass('alert-info', a.approved > 0 && !a.waiting);
                $("#ov_approval_text").text(a.approved === 0 ? "{{ lang._('New devices are not restricted yet: first approve the devices you know, your own computer included.') }}" :
                    a.waiting + " {{ lang._('devices wait for your approval') }}, " + a.approved + " {{ lang._('approved') }}");
                $("#ov_checks tbody").html((data.checks || []).map(x => '<tr><td><i class="fa fa-fw ' + icons[x.failed ? 'broken' : 'on'][0] + '"></i> <b>' +
                    (pages[x.name] ? '<a href="' + pages[x.name][0] + '">' + esc(x.name) + '</a>' : esc(x.name)) + '</b></td><td>' + (x.failed ? '<span class="text-danger">' + "{{ lang._('does not work') }}" + '</span>' : "{{ lang._('works') }}") +
                    ' <small>' + "{{ lang._('since') }} " + esc(new Date(x.since * 1000).toLocaleString()) + '</small></td><td>' + esc(x.detail) + '</td><td>' +
                    (x.passes === true ? "{{ lang._('traffic passes without it') }}" : x.passes === false ? "{{ lang._('connections are blocked') }}" : esc((pages[x.name] || [])[1] || '')) +
                    (choices[x.name] ? ' <button type="button" class="btn btn-default btn-xs ov_fail" data-name="' + esc(x.name) + '" data-passes="' + (x.passes ? 1 : 0) + '">' +
                        "{{ lang._('change') }}" + '</button>' : '') +
                    '</td></tr>').join('') || '<tr><td colspan="4">' + "{{ lang._('not checked yet, comes within a minute') }}" + '</td></tr>');
                $("#ov_refused").toggle(data.refused > 0).find('b').text(Number(data.refused));
                const m = data.memory || {};
                $("#ov_memory tbody").html((m.services || []).map(x => '<tr><td>' + esc(x.name) + '</td><td class="text-right">' + Number(x.mb) + ' MB</td><td>' +
                    esc(x.advice) + '</td></tr>').join('') || '<tr><td colspan="3">' + "{{ lang._('The processes could not be read.') }}" + '</td></tr>');
                $("#ov_total").text(m.total ? Number(m.total) + ' MB' : '');
                $("#ov_checked").text(data.checked ? "{{ lang._('last checked') }} " + new Date(data.checked * 1000).toLocaleString() : '');
                $("#ov_bypassed").toggle(!!data.bypassed);
                $("#ov_since").text(data.since ? "{{ lang._('counted since') }} " + new Date(data.since * 1000).toLocaleString() : '');
            });
        }
        /* page of a check; what happens when it fails, where there is no choice */
        const pages = {
            'TLS inspection': ['/ui/bergfried/tls'], 'Malware scan': ['/ui/bergfried/tls'], 'HTML filter': ['/ui/bergfried/htmlfilter'],
            'Intrusion prevention in decrypted traffic': ['/ui/bergfried/tls'], 'Data loss prevention': ['/ui/bergfried/dlp'], 'Web application firewall': ['/ui/bergfried/waf'],
            'Deep packet inspection': ['/ui/bergfried/dpi'],
            'Encrypted DNS': ['/ui/bergfried/encdns', "{{ lang._('devices with encrypted DNS find no names') }}"],
            'dnsdist (DoQ/DoH3, ECH filter)': ['/ui/bergfried/encdns', "{{ lang._('devices with encrypted DNS find no names') }}"],
            'Users': ['/ui/bergfried/identity', "{{ lang._('rules for users do not apply, the others do') }}"],
            'Users (Active Directory)': ['/ui/bergfried/identity', "{{ lang._('rules for users do not apply, the others do') }}"],
            'Groups (LDAP)': ['/ui/bergfried/identity', "{{ lang._('the groups known last go on') }}"],
            'DNS policies': ['/ui/bergfried/', "{{ lang._('without Unbound no device finds names') }}"],
            'TLS/QUIC layer': ['/ui/bergfried/', "{{ lang._('blocking by DNS goes on') }}"],
            'Intrusion prevention': ['/ui/bergfried/#security', "{{ lang._('depends on Suricata: usually connections pass without it') }}"]
        };
        /* where there is a choice: the name in the settings of the TLS inspection */
        const choices = {
            'TLS inspection': 'proxy', 'Malware scan': 'malware', 'Intrusion prevention in decrypted traffic': 'attacks', 'HTML filter': 'urls',
            'Data loss prevention': 'data', 'Web application firewall': 'waf'
        };
        const post = (url, data) => $.ajax({url: url, type: 'POST', dataType: 'json', timeout: 600000, global: false, contentType: 'application/json', data: JSON.stringify(data)});
        function store(name, pass) {
            const key = choices[name];
            const saved = answer => answer.result === 'saved' ? answer : $.Deferred().reject({statusText: Object.values(answer.validations || {}).join(' ') || 'not saved'});
            if (key === 'waf') {
                return post('/api/bergfried/waf/set', {waf: {fail_open: pass ? '1' : '0'}}).then(saved).then(() => post('/api/bergfried/waf/reconfigure', {}));
            }
            return $.ajax({url: '/api/bergfried/tls/get', dataType: 'json', global: false}).then(function (data) {
                const all = data.tls.fail_closed;
                const blocked = Object.keys(all).filter(x => x && Number(all[x].selected) === 1 && x !== key).concat(pass ? [] : [key]);
                return post('/api/bergfried/tls/set', {tls: {fail_closed: blocked.join(',')}});
            }).then(saved).then(() => post('/api/bergfried/tls/reconfigure', {}));
        }
        $(document).on('click', '.ov_fail', function () {
            const name = $(this).data('name'), passes = Number($(this).data('passes')) === 1;
            const choice = (value, title, text) => '<div class="radio"><label><input type="radio" name="ov_choice" value="' + value + '"' + ((value === 'pass') === passes ? ' checked' : '') +
                '/> <b>' + title + '</b><br/>' + text + '</label></div>';
            BootstrapDialog.show({
                title: esc(name) + ': ' + "{{ lang._('what shall happen when it fails?') }}",
                message: $('<div/>').html(choice('block', "{{ lang._('Block the connections') }}", "{{ lang._('Nothing passes without this protection. Until it works again pages do not open.') }}") +
                    choice('pass', "{{ lang._('Let the traffic pass without it') }}", "{{ lang._('Nobody is disturbed. The other protections go on.') }}") +
                    '<p class="text-muted">' + "{{ lang._('Either way you see the failure here and among the events after two to three minutes, and Bergfried tries to start it again.') }}" + '</p>' +
                    '<div class="text-danger ov_fail_error"></div>'),
                buttons: [{
                    label: "{{ lang._('Save') }}", cssClass: 'btn-primary', autospin: true,
                    action: function (dialog) {
                        dialog.enableButtons(false);
                        store(name, dialog.$modalBody.find('input[name=ov_choice]:checked').val() === 'pass').done(function () {
                            dialog.close();
                            load();
                        }).fail(function (xhr) {
                            dialog.enableButtons(true);
                            dialog.getModalFooter().find('.icon-spin').remove();
                            dialog.$modalBody.find('.ov_fail_error').text(xhr.statusText || 'error');
                        });
                    }
                }, {label: "{{ lang._('Cancel') }}", action: dialog => dialog.close()}]
            });
        });
        function approval(settings, x) {
            if (!settings.mode || settings.mode === 'off' || !x.mac || !(settings.interfaces || []).includes(x.interface)) {
                return '';
            }
            const button = (action, text, style) => ' <button type="button" class="btn btn-xs ' + style + ' ov_change" data-action="' + action +
                '" data-mac="' + esc(x.mac) + '">' + text + '</button>';
            return x.approved ? button('revoke', "{{ lang._('Withdraw approval') }}", 'btn-default') :
                (x.waiting ? ' <span class="label label-warning">' + "{{ lang._('new') }}" + '</span>' : '') +
                button('approve', "{{ lang._('Approve') }}", 'btn-primary');
        }
        function change(action, data) {
            $(".ov_change, #ov_approve_all").prop('disabled', true);
            ajaxCall('/api/bergfried/devices/' + action, data, function (result) {
                if ((result || {}).result !== 'saved') {
                    BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, message: "{{ lang._('The change could not be saved.') }}"});
                }
                $("#ov_approve_all").prop('disabled', false);
                load();
            });
        }
        $(document).on('click', '.ov_change', function () {
            change($(this).data('action'), {mac: $(this).data('mac')});
        });
        $("#ov_approve_all").click(function () {
            BootstrapDialog.confirm({
                title: "{{ lang._('Approve all known devices?') }}",
                message: "{{ lang._('Every device seen so far gets full access, also those that wait at the moment.') }}",
                callback: yes => { if (yes) { change('approve_all', {}); } }
            });
        });
        /* names of the interfaces, as on every other page */
        ajaxGet('/api/bergfried/policy/get_policy', {}, function (data) {
            const all = ((data || {}).policy || {}).interfaces || {};
            Object.keys(all).forEach(k => { names[k] = all[k].value; });
            load();
        });
        $("#ov_refresh").click(load);
    });
</script>

<div class="content-box" style="padding: 10px 15px;">
    <button class="btn btn-default btn-sm pull-right" id="ov_refresh" type="button"><i class="fa fa-refresh fa-fw"></i></button>
    <h2 style="font-size: 18px; margin-top: 5px;">{{ lang._('Which protection applies where?') }}</h2>
    <div class="alert alert-warning" id="ov_off" style="display: none;">{{ lang._('Bergfried is switched off (Policies, Settings).') }}</div>
    <div class="alert alert-warning" id="ov_unapplied" style="display: none;">
        {{ lang._('Settings were changed but not applied, the previous ones are still in use:') }} <b></b>.
        {{ lang._('Press Apply on the page concerned. On the second node of a cluster: System: High Availability: Status, Synchronize and reconfigure all.') }}
    </div>
    <div id="ov_loading"><i class="fa fa-spinner fa-pulse fa-fw"></i></div>
    <div class="ov_scroll">
        <table class="table table-condensed table-striped" id="ov_networks"><thead></thead><tbody></tbody></table>
    </div>
    <p class="text-muted">
<span id="ov_legend"></span><br/>
        {{ lang._('Click a heading to change it.') }}
    </p>
</div>

<div class="content-box" style="padding: 10px 15px; margin-top: 15px;">
    <h2 style="font-size: 18px; margin-top: 5px;">{{ lang._('Does it really work?') }}</h2>
    <div class="alert alert-danger" id="ov_bypassed" style="display: none;">
        {{ lang._('The web proxy does not answer. Traffic passes without inspection until it does, as chosen on the page TLS inspection.') }}
    </div>
    <div class="ov_scroll">
        <table class="table table-condensed table-striped" id="ov_checks">
            <thead><tr><th>{{ lang._('Protection') }}</th><th>{{ lang._('State') }}</th><th>{{ lang._('Test result') }}</th>
                <th>{{ lang._('If it fails') }}</th></tr></thead>
            <tbody></tbody>
        </table>
    </div>
    <p id="ov_refused" class="text-warning" style="display: none;"><i class="fa fa-exclamation-triangle fa-fw"></i>
        {{ lang._('An app does not work? Programs refused the certificate of the firewall today, servers:') }} <b></b>. <a href="/ui/bergfried/tls#refused">{{ lang._('Show and exempt') }}</a></p>
    <p class="text-muted" id="ov_checked"></p>
</div>

<div class="content-box" style="padding: 10px 15px; margin-top: 15px;">
    <h2 style="font-size: 18px; margin-top: 5px;">{{ lang._('Who needs the memory?') }}</h2>
    <div class="ov_scroll">
        <table class="table table-condensed table-striped" id="ov_memory">
            <thead><tr><th>{{ lang._('Service') }}</th><th class="text-right">{{ lang._('Memory') }}</th><th>{{ lang._('Can it be less?') }}</th></tr></thead>
            <tbody></tbody>
        </table>
    </div>
    <p class="text-muted">{{ lang._('This firewall has') }} <span id="ov_total"></span>. {{ lang._('Memory shared by several processes of a service is counted for each of them.') }}</p>
</div>

<div class="content-box" style="padding: 10px 15px; margin-top: 15px;">
    <h2 style="font-size: 18px; margin-top: 5px;">{{ lang._('Devices') }}</h2>
    <div class="alert" id="ov_approval" style="display: none;">
        <span id="ov_approval_text"></span>
        <button class="btn btn-default btn-xs" id="ov_approve_all" type="button">{{ lang._('Approve all known devices') }}</button>
    </div>
    <div class="ov_scroll">
        <table class="table table-condensed table-striped" id="ov_devices"><thead></thead><tbody></tbody></table>
    </div>
    <p class="text-muted" id="ov_since"></p>
</div>
