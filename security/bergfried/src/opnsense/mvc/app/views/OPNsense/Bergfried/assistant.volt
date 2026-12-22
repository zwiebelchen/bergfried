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
    #as_steps { display: flex; flex-wrap: wrap; list-style: none; margin: 0; padding: 15px; gap: 6px 22px; }
    #as_steps li { opacity: .5; }
    #as_steps li.current { opacity: 1; font-weight: bold; }
    #as_steps li.done { opacity: .85; }
    .as_page { display: none; padding: 5px 20px 10px 20px; max-width: 900px; }
    .as_page h2 { font-size: 20px; margin-top: 5px; }
    .as_choice { margin: 14px 0; }
    .as_choice > label { font-weight: bold; margin-bottom: 0; cursor: pointer; }
    .as_choice .as_text { margin: 2px 0 0 22px; }
    .as_more { margin: 8px 0 0 22px; }
    .as_field { margin: 14px 0; max-width: 520px; }
</style>

<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html();
        /* settings of the pages this assistant fills in, null: plugin not installed */
        const have = {settings: null, adblock: null, tls: null, html: null, ids: null, policies: [], tlsStatus: {}};
        const pages = ['networks', 'basics', 'ips', 'tls', 'summary'];
        let current = 0;

        const call = (url, data) => new Promise((resolve, reject) => $.ajax({
            url: url, type: data === undefined ? 'GET' : 'POST', dataType: 'json', timeout: 900000,
            contentType: 'application/json', data: data === undefined ? undefined : JSON.stringify(data)
        }).done(resolve).fail(xhr => reject(new Error((xhr.responseJSON || {}).errorMessage || xhr.statusText || 'error'))));
        /* model APIs answer with "saved" or a list of messages */
        const store = (url, data) => call(url, data).then(function (answer) {
            if (answer.result !== 'saved') {
                throw new Error(Object.values(answer.validations || {}).join(' ') || answer.message || 'not saved');
            }
            return answer;
        });
        const chosen = options => Object.keys(options || {}).filter(x => Number(options[x].selected) === 1 && x !== '');
        const picked = id => $(id).val() || [];
        const on = id => $(id).prop('checked');
        const names = {};
        const isTunnel = x => ['openvpn', 'wireguard', 'enc0'].includes(x);

        function fill(id, options, selected) {
            $(id).html(Object.keys(options || {}).filter(x => x !== '').map(x => '<option value="' + esc(x) + '"' +
                (selected.includes(x) ? ' selected' : '') + '>' + esc(options[x].value) + '</option>').join('')).selectpicker('refresh');
        }

        Promise.all([
            call('/api/bergfried/settings/get').then(x => { have.settings = x.bergfried; }),
            call('/api/bergfried/adblock/get').then(x => { have.adblock = x.adblock; }).catch(() => {}),
            call('/api/bergfried/tls/get').then(x => { have.tls = x.tls || null; }).catch(() => {}),
            call('/api/bergfried/tls/status').then(x => { have.tlsStatus = x; }).catch(() => {}),
            call('/api/bergfried/htmlfilter/get').then(x => { have.html = x.htmlfilter || null; }).catch(() => {}),
            call('/api/ids/settings/get').then(x => { have.ids = (x.ids || {}).general || null; }).catch(() => {}),
            call('/api/bergfried/security/search_policy', {}).then(x => { have.policies = x.rows || []; }).catch(() => {})
        ]).then(function () {
            const s = have.settings;
            const all = s.enforce.interfaces;
            Object.keys(all).forEach(x => { names[x] = all[x].value; });
            const wan = chosen(s.threat.inbound_interfaces);
            let clients = chosen(s.enforce.interfaces);
            clients = clients.length ? clients : chosen(s.threat.outbound_interfaces);
            const internet = wan.length ? wan : Object.keys(s.threat.inbound_interfaces).filter(x => x === 'wan');
            fill('#as_clients', all, clients.length ? clients : Object.keys(all).filter(x => x === 'lan' || isTunnel(x)));
            fill('#as_wan', s.threat.inbound_interfaces, internet);
            $("#as_forwarders").val(chosen(s.general.dns_forwarders).join(', '));
            $("#as_threat").prop('checked', true);
            $("#as_enforce").prop('checked', true);
            $("#as_quarantine").prop('checked', s.quarantine.enabled === '1');
            if (have.adblock && have.adblock.installed === '1') {
                $("#as_ads").prop('checked', true);
                fill('#as_level', have.adblock.level, chosen(have.adblock.level));
            } else {
                $("#as_ads").prop('disabled', true).closest('.as_choice').addClass('text-muted')
                    .append('<p class="as_text">' + "{{ lang._('Needs the plugin os-bergfried-webfilter.') }}" + '</p>');
                $("#as_level_box").hide();
            }
            const old = have.policies.find(x => x.ips);
            if (old) {
                $("#as_ips_existing").show().find('b').text(old.name);
                $('input[name="as_ips"][value="keep"]').prop('checked', true).closest('.as_choice').show();
            } else {
                $('input[name="as_ips"][value="off"]').prop('checked', true);
            }
            $("#as_tls_missing").toggle(!have.tls);
            $("#as_tls_questions").toggle(!!have.tls);
            if (have.tls) {
                $("#as_tls").prop('checked', have.tls.enabled === '1');
                $("#as_legal").prop('checked', have.tls.legal_ack === '1');
                const sources = chosen(have.tls.sources);
                $("#as_test").val(sources.join(', '));
                $('input[name="as_scope"][value="' + (have.tls.enabled === '1' && !sources.length ? 'all' : 'test') + '"]').prop('checked', true);
                $("#as_malware").prop('checked', true);
                $("#as_html").prop('checked', !!have.html).closest('.as_choice').toggle(!!have.html);
            }
            refresh();
            $("#as_loading").hide();
            $("#as_body").show();
            show(0);
        }).catch(e => $("#as_loading").html('<span class="text-danger">' + esc(e.message) + '</span>'));

        function refresh() {
            $("#as_level_box").toggle(on('#as_ads'));
            $("#as_enforce_more").toggle(on('#as_enforce'));
            const ips = $('input[name="as_ips"]:checked').val();
            $("#as_ips_more").toggle(ips === 'detect' || ips === 'protect');
            const tunnels = picked('#as_clients').filter(isTunnel);
            $("#as_ips_tunnel").toggle(tunnels.length > 0).find('b').text(tunnels.map(x => names[x]).join(', '));
            $("#as_tls_more").toggle(on('#as_tls'));
            $("#as_test_box").toggle($('input[name="as_scope"]:checked').val() === 'test');
        }
        $("#as_body").on('change', 'input, select', refresh);

        /* what keeps us from going on */
        function complaint(page) {
            if (page === 'networks' && !picked('#as_clients').length) {
                return "{{ lang._('Select the networks of your devices.') }}";
            }
            if (page === 'networks' && picked('#as_clients').some(x => picked('#as_wan').includes(x))) {
                return "{{ lang._('An interface is either the internet or a network of your devices.') }}";
            }
            if (page === 'tls' && have.tls && on('#as_tls')) {
                if (!on('#as_legal')) {
                    return "{{ lang._('Confirm the legal notes, or leave decryption off.') }}";
                }
                if ($('input[name="as_scope"]:checked').val() === 'test' && !$("#as_test").val().trim()) {
                    return "{{ lang._('Enter the address of the test device.') }}";
                }
            }
            return '';
        }

        function show(index) {
            current = index;
            $(".as_page").hide();
            $("#as_page_" + pages[index]).show();
            $("#as_steps li").each(function (i) {
                $(this).toggleClass('current', i === index).toggleClass('done', i < index);
            });
            $("#as_back").toggle(index > 0);
            $("#as_next").toggle(index < pages.length - 1);
            $("#as_start").toggle(index === pages.length - 1);
            $("#as_error").text('');
            if (pages[index] === 'summary') {
                $("#as_plan").html(plan().map(x => '<li>' + esc(x.title) + '</li>').join(''));
                $("#as_note").toggle(!!have.tls && on('#as_tls'));
            }
        }
        $("#as_next").click(function () {
            const text = complaint(pages[current]);
            $("#as_error").text(text);
            if (!text) {
                show(current + 1);
            }
        });
        $("#as_back").click(() => show(current - 1));

        const list = value => value.split(/[\s,;]+/).filter(x => x).join(',');

        /* the work, step by step; every step is one the single pages do as well */
        function plan() {
            const clients = picked('#as_clients');
            const wan = picked('#as_wan');
            const ips = $('input[name="as_ips"]:checked').val();
            const inspect = ips === 'detect' || ips === 'protect';
            const wired = clients.filter(x => !isTunnel(x));
            const steps = [{
                title: "{{ lang._('Basic settings') }}" + (on('#as_threat') ? ", {{ lang._('protection from known attackers') }}" : '') +
                    (on('#as_enforce') ? ", {{ lang._('DNS enforcement') }}" : '') + (on('#as_quarantine') ? ", {{ lang._('quarantine') }}" : ''),
                run: () => store('/api/bergfried/settings/set', {bergfried: {
                    general: Object.assign({enabled: '1', dns_forwarders: list($("#as_forwarders").val())}, inspect && wired.length ? {sni_layer: '1'} : {}),
                    threat: Object.assign({enabled: on('#as_threat') ? '1' : '0'},
                        on('#as_threat') ? {inbound_interfaces: wan.join(','), outbound_interfaces: clients.join(',')} : {}),
                    enforce: Object.assign({enabled: on('#as_enforce') ? '1' : '0'}, on('#as_enforce') ? {
                        interfaces: clients.join(','),
                        exclude: chosen(have.settings.enforce.exclude).concat(list($("#as_exclude").val() || '').split(','))
                            .concat(list($("#as_forwarders").val()).split(',')).filter((x, i, a) => x && a.indexOf(x) === i).join(',')
                    } : {}),
                    quarantine: Object.assign({enabled: on('#as_quarantine') ? '1' : '0'}, on('#as_quarantine') ? {interfaces: clients.join(',')} : {})
                }})
            }];
            if (have.adblock && have.adblock.installed === '1') {
                steps.push({
                    title: on('#as_ads') ? "{{ lang._('Ad blocking') }}: " + $("#as_level option:selected").text() : "{{ lang._('Ad blocking off') }}",
                    run: () => store('/api/bergfried/adblock/set', {adblock: {
                        enabled: on('#as_ads') ? '1' : '0', level: $("#as_level").val(), extras: chosen(have.adblock.extras).join(','),
                        network: have.adblock.network || 'any', allowlist: chosen(have.adblock.allowlist).join(',')
                    }})
                });
            }
            if (inspect && wired.length) {
                const before = have.ids.enabled === '1' ? chosen(have.ids.interfaces) : [];
                steps.push({
                    title: "{{ lang._('Intrusion detection (Suricata) in IPS mode on') }} " + wired.map(x => names[x]).join(', '),
                    run: () => store('/api/ids/settings/set', {ids: {general: {
                        enabled: '1', mode: 'netmap', interfaces: before.concat(wired.filter(x => !before.includes(x))).join(',')
                    }}}).then(() => call('/api/ids/service/reconfigure', {})).then(function (answer) {
                        if (!/ok/i.test(String(answer.status))) {
                            throw new Error('Suricata: ' + answer.status);
                        }
                    })
                }, {
                    title: "{{ lang._('Security policy for the devices') }}: " + (ips === 'detect' ? "{{ lang._('report attacks') }}" : "{{ lang._('block attacks') }}"),
                    run: function () {
                        const old = have.policies.find(x => x.name === 'Clients (assistant)');
                        return store('/api/bergfried/security/' + (old ? 'set_policy/' + old.uuid : 'add_policy'), {security: {
                            enabled: '1', name: 'Clients (assistant)', sequence: '900', interfaces: wired.join(','), network: 'any',
                            log: '1', ips: 'clients', ips_mode: ips
                        }});
                    }
                });
            }
            steps.push({
                title: "{{ lang._('Download the lists and apply') }}",
                run: () => call('/api/bergfried/service/reconfigure', {}).then(function (answer) {
                    if (answer.status !== 'ok') {
                        throw new Error(answer.output || answer.status);
                    }
                })
            });
            if (have.tls && on('#as_tls')) {
                const test = $('input[name="as_scope"]:checked').val() === 'test';
                steps.push({
                    title: "{{ lang._('Decryption (TLS inspection)') }}: " + (test ? list($("#as_test").val()) : clients.map(x => names[x]).join(', ')) +
                        (on('#as_malware') ? ", {{ lang._('malware scan') }}" : ''),
                    run: () => store('/api/bergfried/tls/set', {tls: {
                        enabled: '1', legal_ack: '1', interfaces: clients.join(','), sources: test ? list($("#as_test").val()) : ''
                    }}).then(() => $.ajax({url: '/api/bergfried/tls/setup', type: 'POST', dataType: 'json', timeout: 900000,
                        data: {legal: '1', proxy: '1', malware: on('#as_malware') && !have.tlsStatus.malware_scan ? '1' : '0'}})
                    ).then(function (answer) {
                        if (answer.status !== 'ok') {
                            throw new Error(answer.message || answer.status);
                        }
                    })
                });
                if (have.html && on('#as_html')) {
                    steps.push({
                        title: "{{ lang._('HTML filter: advertisements and cookie notices') }}",
                        run: () => store('/api/bergfried/htmlfilter/set', {htmlfilter: {enabled: '1', ads: '1', cookies: '1'}})
                            .then(() => call('/api/bergfried/htmlfilter/reconfigure', {})).then(function (answer) {
                                if (answer.status !== 'ok') {
                                    throw new Error(answer.message || answer.status);
                                }
                            })
                    });
                }
            }
            if (have.tls && have.tls.enabled === '1' && !on('#as_tls')) {
                steps.push({
                    title: "{{ lang._('Decryption off') }}",
                    run: () => store('/api/bergfried/tls/set', {tls: {enabled: '0'}}).then(() => call('/api/bergfried/tls/reconfigure', {}))
                });
            }
            return steps;
        }

        $("#as_start").click(function () {
            const steps = plan();
            const icons = {wait: 'fa-circle-o text-muted', run: 'fa-spinner fa-pulse', ok: 'fa-check text-success', fail: 'fa-times text-danger'};
            const state = steps.map(() => ['wait', '']);
            const draw = () => $("#as_plan").css('list-style', 'none').html(steps.map((x, i) => '<li><i class="fa fa-fw ' + icons[state[i][0]] + '"></i> ' +
                esc(x.title) + (state[i][1] ? '<div class="text-danger" style="margin-left: 22px; white-space: pre-wrap;">' + esc(state[i][1]) + '</div>' : '') +
                '</li>').join(''));
            $("#as_back, #as_start").prop('disabled', true);
            $("#as_result").html('');
            /* one failed step does not stop the others, they are independent protections */
            steps.reduce((chain, step, i) => chain.then(function () {
                state[i][0] = 'run';
                draw();
                return Promise.resolve().then(step.run).then(() => { state[i][0] = 'ok'; }, function (e) {
                    state[i] = ['fail', e.message || (e.statusText || 'error')];
                });
            }), Promise.resolve()).then(function () {
                draw();
                $("#as_back, #as_start").prop('disabled', false);
                $("#as_start span").text("{{ lang._('Run again') }}");
                const failed = state.some(x => x[0] === 'fail');
                let html = '<p class="' + (failed ? 'text-danger' : 'text-success') + '"><b>' + (failed ?
                    "{{ lang._('Not everything worked, see above. The rest is active.') }}" : "{{ lang._('Done.') }}") + '</b></p>';
                if (have.tls && on('#as_tls')) {
                    html += '<p><a class="btn btn-default" href="/api/bergfried/tls/ca"><i class="fa fa-download fa-fw"></i> ' +
                        "{{ lang._('Download the CA certificate for the devices') }}</a> <a class=\"btn btn-default\" href=\"/ui/bergfried/tls\">" +
                        "{{ lang._('How to install it, progress of the malware scan') }}</a></p>";
                }
                html += '<p><a class="btn btn-default" href="/ui/bergfried/report">' + "{{ lang._('Dashboard') }}</a> " +
                    '<a class="btn btn-default" href="/ui/bergfried/events">' + "{{ lang._('Events') }}</a> " +
                    '<a class="btn btn-default" href="/ui/bergfried/#security">' + "{{ lang._('Rules per application (security policies)') }}</a></p>";
                $("#as_result").html(html);
                call('/api/bergfried/security/search_policy', {}).then(x => { have.policies = x.rows || []; }).catch(() => {});
                call('/api/bergfried/service/selftest').then(function (data) {
                    const bad = (data.checks || []).filter(x => x.status === 'fail' || x.status === 'warn');
                    $("#as_result").append('<p><b>' + "{{ lang._('Self test') }}: </b>" + (bad.length ? '' : "{{ lang._('everything is active') }}") + '</p>' +
                        bad.map(x => '<div class="' + (x.status === 'fail' ? 'text-danger' : 'text-warning') + '"><i class="fa fa-fw fa-exclamation-triangle"></i> ' +
                            esc(x.name) + ': ' + esc(x.detail) + '</div>').join(''));
                }).catch(() => {});
            });
        });
    });
</script>

<div class="content-box">
    <p id="as_loading" style="padding: 20px;"><i class="fa fa-spinner fa-pulse"></i></p>
    <div id="as_body" style="display: none;">
        <ol id="as_steps">
            <li>1. {{ lang._('Networks') }}</li>
            <li>2. {{ lang._('Basic protection') }}</li>
            <li>3. {{ lang._('Attacks') }}</li>
            <li>4. {{ lang._('Encrypted traffic') }}</li>
            <li>5. {{ lang._('Start') }}</li>
        </ol>

        <div class="as_page" id="as_page_networks">
            <h2>{{ lang._('Where are your devices?') }}</h2>
            <p>{{ lang._('This assistant sets up the protection in five steps. Nothing changes until you press Start at the end.') }}</p>
            <div class="as_field">
                <label for="as_clients">{{ lang._('Networks of your devices') }}</label>
                <select id="as_clients" class="selectpicker" multiple data-width="100%"></select>
                <small class="text-muted">{{ lang._('LAN, guests, VPN: everything the firewall shall protect.') }}</small>
            </div>
            <div class="as_field">
                <label for="as_wan">{{ lang._('Internet') }}</label>
                <select id="as_wan" class="selectpicker" multiple data-width="100%"></select>
            </div>
            <div class="as_field">
                <label for="as_forwarders">{{ lang._('Another DNS server between devices and firewall (optional)') }}</label>
                <input type="text" class="form-control" id="as_forwarders" placeholder="192.168.1.5"/>
                <small class="text-muted">{{ lang._('Address of a domain controller, AdGuard Home or Pi-hole that the devices ask.') }}</small>
            </div>
        </div>

        <div class="as_page" id="as_page_basics">
            <h2>{{ lang._('Basic protection') }}</h2>
            <p>{{ lang._('Works for every device, nothing has to be installed on them.') }}</p>
            <div class="as_choice">
                <label><input type="checkbox" id="as_threat"/> {{ lang._('Block known attackers') }}</label>
                <p class="as_text">{{ lang._('Botnet servers, hijacked networks, malware and phishing sites. The lists are updated daily.') }}</p>
            </div>
            <div class="as_choice">
                <label><input type="checkbox" id="as_ads"/> {{ lang._('Block advertisements and trackers') }}</label>
                <div class="as_more" id="as_level_box"><select id="as_level" class="selectpicker"></select></div>
            </div>
            <div class="as_choice">
                <label><input type="checkbox" id="as_enforce"/> {{ lang._('Only allow the DNS of this firewall') }}</label>
                <p class="as_text">{{ lang._('Otherwise devices get around the filters with a DNS server of their own.') }}</p>
                <div class="as_more" id="as_enforce_more">
                    <label for="as_exclude">{{ lang._('Except for (e.g. domain controllers)') }}</label>
                    <input type="text" class="form-control" id="as_exclude" style="max-width: 400px;" placeholder="192.168.1.5"/>
                </div>
            </div>
            <div class="as_choice">
                <label><input type="checkbox" id="as_quarantine"/> {{ lang._('Isolate infected devices automatically') }}</label>
                <p class="as_text">{{ lang._('A device that contacts a botnet server loses its connections for an hour. Better switch this on after some days without false alarms.') }}</p>
            </div>
        </div>

        <div class="as_page" id="as_page_ips">
            <h2>{{ lang._('Detect attacks in the traffic') }}</h2>
            <p>{{ lang._('Suricata compares the traffic with the rules of Emerging Threats Open.') }}</p>
            <div class="as_choice" style="display: none;">
                <label><input type="radio" name="as_ips" value="keep"/> {{ lang._('Leave as it is') }}</label>
                <p class="as_text" id="as_ips_existing">{{ lang._('There is a security policy with intrusion prevention already') }}: <b></b></p>
            </div>
            <div class="as_choice">
                <label><input type="radio" name="as_ips" value="off"/> {{ lang._('No change') }}</label>
            </div>
            <div class="as_choice">
                <label><input type="radio" name="as_ips" value="detect"/> {{ lang._('Only report') }}</label>
                <p class="as_text">{{ lang._('Recommended for the first days: look at the events before anything is blocked.') }}</p>
            </div>
            <div class="as_choice">
                <label><input type="radio" name="as_ips" value="protect"/> {{ lang._('Block attacks') }}</label>
            </div>
            <div id="as_ips_more" class="alert alert-warning">
                {{ lang._('Suricata runs in IPS mode (netmap) for this. The connections of these interfaces are interrupted for a moment, and it needs several GB of memory. Do not use it on interfaces that Zenarmor already protects: both need netmap. For VLANs choose the parent interface under Services: Intrusion Detection.') }}
                <span id="as_ips_tunnel"><br/>{{ lang._('Not possible for tunnels, they are left out') }}: <b></b></span>
            </div>
        </div>

        <div class="as_page" id="as_page_tls">
            <h2>{{ lang._('Look into encrypted traffic?') }}</h2>
            <p>{{ lang._('Almost everything on the web is encrypted. Without decryption the firewall only sees server names: enough to block sites and applications, not to scan downloads or to filter within pages.') }}</p>
            <div id="as_tls_missing" class="alert alert-info">{{ lang._('Needs the plugin os-bergfried-tls (System: Firmware: Plugins).') }}</div>
            <div id="as_tls_questions">
                <div class="as_choice">
                    <label><input type="checkbox" id="as_tls"/> {{ lang._('Decrypt and inspect') }}</label>
                    <p class="as_text">{{ lang._('Sets up the web proxy and a CA of its own. Banks, finance and software updates are never decrypted.') }}</p>
                </div>
                <div class="as_more" id="as_tls_more">
                    <div class="as_choice">
                        <label><input type="radio" name="as_scope" value="test"/> {{ lang._('One test device first (recommended)') }}</label>
                        <div class="as_more" id="as_test_box"><input type="text" class="form-control" id="as_test" style="max-width: 300px;" placeholder="192.168.1.50"/></div>
                    </div>
                    <div class="as_choice">
                        <label><input type="radio" name="as_scope" value="all"/> {{ lang._('All networks from step 1') }}</label>
                        <p class="as_text">{{ lang._('Only when the devices already trust the CA.') }}</p>
                    </div>
                    <div class="as_choice">
                        <label><input type="checkbox" id="as_malware"/> {{ lang._('Scan downloads for malware (ClamAV)') }}</label>
                        <p class="as_text">{{ lang._('Needs about 2 GB of memory. The signatures are downloaded in the background.') }}</p>
                    </div>
                    <div class="as_choice">
                        <label><input type="checkbox" id="as_html"/> {{ lang._('Remove advertisements and cookie notices from pages') }}</label>
                    </div>
                    <div class="as_choice">
                        <label><input type="checkbox" id="as_legal"/> {{ lang._('I have checked the legal side') }}</label>
                        <p class="as_text">{{ lang._('In companies: users informed, works council and data protection officer involved, private use settled.') }}
                            <a href="/ui/bergfried/tls" target="_blank">{{ lang._('Legal notes') }}</a></p>
                    </div>
                </div>
            </div>
        </div>

        <div class="as_page" id="as_page_summary">
            <h2>{{ lang._('Ready') }}</h2>
            <p>{{ lang._('This will be set up:') }}</p>
            <ol id="as_plan" style="line-height: 1.9;"></ol>
            <p id="as_note" class="text-warning">{{ lang._('Devices whose traffic is decrypted need the CA certificate of the firewall, else they show certificate errors. You can download it here afterwards.') }}</p>
            <div id="as_result"></div>
        </div>

        <div style="padding: 10px 20px 20px 20px;">
            <p id="as_error" class="text-danger"></p>
            <button type="button" class="btn btn-default" id="as_back">{{ lang._('Back') }}</button>
            <button type="button" class="btn btn-primary" id="as_next">{{ lang._('Next') }}</button>
            <button type="button" class="btn btn-primary" id="as_start"><span>{{ lang._('Start') }}</span></button>
        </div>
    </div>
</div>
