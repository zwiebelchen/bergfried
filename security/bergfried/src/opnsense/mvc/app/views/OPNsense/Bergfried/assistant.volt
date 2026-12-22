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
    #as_topics { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; margin: 15px 0; }
    #as_topics button { text-align: left; white-space: normal; padding: 14px; height: 100%; }
    #as_topics b { font-size: 15px; }
    #as_topics .label { float: right; margin-left: 8px; }
    #as_topics small { display: block; margin-top: 6px; }
    .as_page table td { vertical-align: middle; }
</style>

<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html();
        /* settings of the pages this assistant fills in, null: plugin not installed */
        const have = {settings: null, adblock: null, tls: null, html: null, yara: null, ids: null, dpi: null, identity: null, misp: null,
                      encdns: null, countries: {}, single: [], options: {}, apps: [], policies: [], tlsStatus: {}};
        /* a topic: its pages, then the summary */
        const topics = {
            basics: ['profile', 'networks', 'basics', 'ips', 'tls'],
            group: ['who', 'apps', 'extras'],
            users: ['users'],
            countries: ['countries'],
            encdns: ['encdns'],
            misp: ['misp']
        };
        const titles = {
            profile: "{{ lang._('Starting point') }}", networks: "{{ lang._('Networks') }}", basics: "{{ lang._('Basic protection') }}",
            ips: "{{ lang._('Attacks') }}", tls: "{{ lang._('Encrypted traffic') }}", who: "{{ lang._('Who') }}",
            apps: "{{ lang._('Applications') }}", extras: "{{ lang._('Web and attacks') }}", users: "{{ lang._('Users') }}",
            countries: "{{ lang._('Countries') }}", encdns: "{{ lang._('Encrypted DNS') }}", misp: 'MISP', summary: "{{ lang._('Start') }}"
        };
        /* pages of plugins that can be installed later: package, name */
        const plugins = {
            webfilter: ['os-bergfried-webfilter', "{{ lang._('Ad blocking and web categories') }}"],
            appcontrol: ['os-bergfried-appcontrol', "{{ lang._('Applications') }}"],
            geoblock: ['os-geoblock', "{{ lang._('Countries') }}"],
            tls: ['os-bergfried-tls', "{{ lang._('TLS inspection') }}"],
            htmlfilter: ['os-bergfried-htmlfilter', "{{ lang._('HTML filter') }}"],
            yara: ['os-bergfried-yara', 'YARA'],
            dpi: ['os-bergfried-dpi', "{{ lang._('Deep packet inspection') }}"],
            identity: ['os-bergfried-identity', "{{ lang._('Users') }}"],
            misp: ['os-bergfried-misp', 'MISP'],
            encdns: ['os-bergfried-encdns', "{{ lang._('Encrypted DNS') }}"]
        };
        let absent = [];
        let topic = '';
        let pages = [];
        let current = 0;

        const call = (url, data) => new Promise((resolve, reject) => $.ajax({
            /* not global: a missing plugin is no reason for the error dialog of OPNsense */
            url: url, type: data === undefined ? 'GET' : 'POST', dataType: 'json', timeout: 900000, global: false,
            contentType: 'application/json', data: data === undefined ? undefined : JSON.stringify(data)
        }).done(resolve).fail(xhr => reject(Object.assign(new Error((xhr.responseJSON || {}).errorMessage || xhr.statusText || 'error'), {status: xhr.status}))));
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

        function load() {
            absent = [];
            const get = (url, use, data) => call(url, data).then(use).catch(function (error) {
                const plugin = url.split('/')[3];
                if (error.status === 404 && plugins[plugin] && !absent.includes(plugin)) {
                    absent.push(plugin);
                }
            });
            return Promise.all([
                call('/api/bergfried/settings/get').then(x => { have.settings = x.bergfried; }),
                get('/api/bergfried/adblock/get', x => { have.adblock = x.adblock; }),
                get('/api/bergfried/tls/get', x => { have.tls = x.tls || null; }),
                get('/api/bergfried/tls/status', x => { have.tlsStatus = x; }),
                get('/api/bergfried/htmlfilter/get', x => { have.html = x.htmlfilter || null; }),
                get('/api/bergfried/yara/get', x => { have.yara = x.yara || null; }),
                get('/api/bergfried/dpi/get', x => { have.dpi = x.dpi || null; }),
                get('/api/bergfried/identity/get', x => { have.identity = x.identity || null; }),
                get('/api/bergfried/misp/get', x => { have.misp = x.misp || null; }),
                get('/api/bergfried/encdns/get', x => { have.encdns = x.encdns || null; }),
                get('/api/ids/settings/get', x => { have.ids = (x.ids || {}).general || null; }),
                get('/api/bergfried/applications/get', x => { have.apps = x.apps || []; }),
                get('/api/bergfried/security/options', x => { have.options = x.selectors || {}; }),
                get('/api/bergfried/policy/get_policy', function (x) {
                    const all = (x.policy || {}).selectors || {};
                    have.countries = {};
                    Object.keys(all).filter(k => k.startsWith('country:')).forEach(k => { have.countries[k] = all[k]; });
                }),
                get('/api/bergfried/policy/search_policy', x => { have.single = x.rows || []; }, {}),
                get('/api/bergfried/security/search_policy', x => { have.policies = x.rows || []; }, {})
            ]);
        }

        function home() {
            topic = '';
            $("#as_body").hide();
            $("#as_home").show();
            const s = have.settings;
            const badge = {on: ['success', "{{ lang._('active') }}"], off: ['default', "{{ lang._('not set up') }}"], missing: ['warning', "{{ lang._('plugin missing') }}"]};
            const state = (model, active) => !model ? 'missing' : active ? 'on' : 'off';
            if (have.adblock && have.adblock.installed !== '1') {
                absent.push('webfilter');
            }
            if (!(have.apps || []).length) {
                absent.push('appcontrol');
            }
            if (!Object.keys(have.countries || {}).length) {
                absent.push('geoblock');
            }
            absent = Object.keys(plugins).filter(x => absent.includes(x));
            $("#as_absent").toggle(absent.length > 0);
            $("#as_absent_names").text(absent.map(x => plugins[x][1]).join(', '));
            const cards = [
                ['basics', 'fa-shield', "{{ lang._('Basic protection') }}", s.general.enabled === '1' ? 'on' : 'off',
                 "{{ lang._('Start here: known attackers, advertisements, DNS, attacks, encrypted traffic. With recommended settings for home, company and strict protection.') }}"],
                ['group', 'fa-users', "{{ lang._('Rules for a group') }}", have.policies.some(x => x.entries) ? 'on' : 'off',
                 "{{ lang._('Employees, children, guests, servers: which applications they may use, how fast, SafeSearch, protection from attacks.') }}"],
                ['users', 'fa-user', "{{ lang._('Recognise users') }}", state(have.identity, (have.identity || {}).enabled === '1'),
                 "{{ lang._('Rules for users and groups of the Active Directory or of the VPN instead of addresses.') }}"],
                ['countries', 'fa-globe', "{{ lang._('Block countries') }}", state(Object.keys(have.countries).length, have.single.some(x => x.description === countryPolicy)),
                 "{{ lang._('No connections from certain countries to services you offer on the internet.') }}"],
                ['encdns', 'fa-lock', "{{ lang._('Encrypted DNS') }}", state(have.encdns, (have.encdns || {}).enabled === '1'),
                 "{{ lang._('Private DNS of Android, DNS over HTTPS of browsers: answered by this firewall, with all filters.') }}"],
                ['misp', 'fa-database', "{{ lang._('Threat data from MISP') }}", state(have.misp, (have.misp || {}).enabled === '1'),
                 "{{ lang._('Block what your own MISP server knows, and report hits back.') }}"]
            ];
            $("#as_topics").html(cards.map(x => '<button type="button" class="btn btn-default" data-topic="' + x[0] + '"' +
                (x[3] === 'missing' ? ' disabled' : '') + '><span class="label label-' + badge[x[3]][0] + '">' + badge[x[3]][1] + '</span><i class="fa fa-fw ' + x[1] +
                '"></i> <b>' + esc(x[2]) + '</b><small>' + esc(x[4]) + '</small></button>').join(''));
        }
        /* the same call as on System: Firmware: Plugins, one after the other */
        $("#as_install").click(async function () {
            const note = text => $("#as_install_note").text(text);
            const pause = time => new Promise(resolve => setTimeout(resolve, time));
            $(this).prop('disabled', true).find('i').attr('class', 'fa fa-spinner fa-pulse fa-fw');
            let log = '';
            try {
                for (const plugin of absent) {
                    note("{{ lang._('Installing') }} " + plugins[plugin][1] + ' ...');
                    const answer = await call('/api/core/firmware/install/' + plugins[plugin][0], {});
                    if (answer.status !== 'ok') {
                        throw new Error("{{ lang._('the installation could not be started') }}");
                    }
                    for (let i = 0; i < 450; i++) {
                        await pause(2000);
                        /* the web interface may be busy for a moment */
                        const state = await call('/api/core/firmware/upgradestatus').catch(() => ({}));
                        log = state.log || log;
                        if (state.status === 'done' || state.status === 'reboot') {
                            break;
                        }
                    }
                }
                const before = absent.length;
                await load();
                home();
                if (absent.length) {
                    const lines = log.split('\n').filter(x => x.trim() && !x.startsWith('***')).slice(-4).join(' / ');
                    throw new Error((absent.length < before ? "{{ lang._('not all plugins could be installed') }}: " : "{{ lang._('the installation failed') }}: ") + lines);
                }
                /* new entries in the menu */
                location.reload();
            } catch (error) {
                note(error.message);
            }
            $(this).prop('disabled', false).find('i').attr('class', 'fa fa-download fa-fw');
        });
        $("#as_topics").on('click', 'button', function () {
            topic = $(this).data('topic');
            pages = topics[topic].concat('summary');
            $("#as_steps").html(pages.map((x, i) => '<li>' + (i + 1) + '. ' + esc(titles[x]) + '</li>').join(''));
            $("#as_result").html('');
            $("#as_start span").text("{{ lang._('Start') }}");
            prepare();
            $("#as_home").hide();
            $("#as_body").show();
            show(0);
        });

        /* the answers start with what is active now, on a new installation with the recommendation */
        const profiles = {
            home: {threat: 1, ads: 'multi', enforce: 1, quarantine: 0, ips: 'off', tls: 0},
            company: {threat: 1, ads: 'light', enforce: 1, quarantine: 0, ips: 'detect', tls: 0},
            strict: {threat: 1, ads: 'pro', enforce: 1, quarantine: 1, ips: 'protect', tls: 1}
        };
        function applyProfile(name) {
            const p = profiles[name];
            if (!p) {
                return fillCurrent();
            }
            $("#as_threat").prop('checked', !!p.threat);
            $("#as_enforce").prop('checked', !!p.enforce);
            $("#as_quarantine").prop('checked', !!p.quarantine);
            if (!$("#as_ads").prop('disabled')) {
                $("#as_ads").prop('checked', true);
                $("#as_level").selectpicker('val', p.ads);
            }
            if (!have.policies.some(x => x.ips)) {
                $('input[name="as_ips"][value="' + p.ips + '"]').prop('checked', true);
            }
            $("#as_tls").prop('checked', !!p.tls && !!have.tls);
            refresh();
        }
        function fillCurrent() {
            const s = have.settings;
            $("#as_threat").prop('checked', s.threat.enabled === '1');
            $("#as_enforce").prop('checked', s.enforce.enabled === '1');
            $("#as_quarantine").prop('checked', s.quarantine.enabled === '1');
            if (have.adblock && have.adblock.installed === '1') {
                $("#as_ads").prop('checked', have.adblock.enabled === '1');
                fill('#as_level', have.adblock.level, chosen(have.adblock.level));
            }
            $('input[name="as_ips"][value="' + (have.policies.some(x => x.ips) ? 'keep' : 'off') + '"]').prop('checked', true);
            $("#as_tls").prop('checked', !!have.tls && have.tls.enabled === '1');
            refresh();
        }
        $('input[name="as_profile"]').change(function () { applyProfile($(this).val()); });

        const countryPolicy = 'Countries (assistant)';

        function prepare() {
            const s = have.settings;
            const all = s.enforce.interfaces;
            Object.keys(all).forEach(x => { names[x] = all[x].value; });
            const wan = chosen(s.threat.inbound_interfaces);
            const internet = wan.length ? wan : Object.keys(s.threat.inbound_interfaces).filter(x => x === 'wan');
            let clients = chosen(s.enforce.interfaces);
            clients = clients.length ? clients : chosen(s.threat.outbound_interfaces);
            clients = clients.length ? clients : Object.keys(all).filter(x => x === 'lan' || isTunnel(x));
            fill('#as_clients', all, clients);
            fill('#as_wan', s.threat.inbound_interfaces, internet);
            $("#as_forwarders").val(chosen(s.general.dns_forwarders).join(', '));
            const ads = have.adblock && have.adblock.installed === '1';
            $("#as_ads").prop('disabled', !ads);
            $("#as_ads_missing").toggle(!ads);
            const old = have.policies.find(x => x.ips);
            $("#as_ips_existing").text(old ? old.name : '').closest('.as_choice').toggle(!!old);
            $("#as_tls_missing").toggle(!have.tls);
            $("#as_tls_questions").toggle(!!have.tls);
            if (have.tls) {
                $("#as_legal").prop('checked', have.tls.legal_ack === '1');
                const sources = chosen(have.tls.sources);
                $("#as_test").val(sources.join(', '));
                $('input[name="as_scope"][value="' + (have.tls.enabled === '1' && !sources.length ? 'all' : 'test') + '"]').prop('checked', true);
                $("#as_malware").prop('checked', true);
                $("#as_html").prop('checked', !!have.html).closest('.as_choice').toggle(!!have.html);
                $("#as_decrypted").prop('checked', !!have.html && have.html.ips === '1').closest('.as_choice').toggle(!!have.html && have.html.ips !== undefined);
                $("#as_yara").prop('checked', !!have.yara && have.yara.enabled === '1').closest('.as_choice').toggle(!!have.yara);
            }
            fillCurrent();
            const first = s.general.enabled !== '1';
            $("#as_profile_current").toggle(!first);
            $('input[name="as_profile"][value="' + (first ? 'home' : 'current') + '"]').prop('checked', true);
            if (first) {
                applyProfile('home');
            }

            /* rules for a group */
            fill('#as_who_interfaces', all, clients);
            $("#as_who_missing").toggle(!have.identity || have.identity.enabled !== '1');
            $('input[name="as_kind"][value="staff"]').prop('checked', true);
            applyKind('staff');

            if (have.identity) {
                $("#as_local").prop('checked', have.identity.local_users === '1');
                const servers = have.identity.ldap_server || {};
                $("#as_ldap").html('<option value="">' + "{{ lang._('none') }}" + '</option>' + Object.keys(servers).filter(x => x !== '').map(x =>
                    '<option value="' + esc(x) + '"' + (chosen(servers).includes(x) ? ' selected' : '') + '>' + esc(servers[x].value) + '</option>').join('')).selectpicker('refresh');
                const ignored = have.identity.ignore_users;
                $("#as_ignore").val((typeof ignored === 'object' ? chosen(ignored) : String(ignored || '').split(',')).join(', '));
            }
            const policy = have.single.find(x => x.description === countryPolicy);
            const selected = policy ? String(policy.selectors || '').split(',') : [];
            const options = {};
            Object.keys(have.countries).sort((a, b) => plain(have.countries[a].value).localeCompare(plain(have.countries[b].value)))
                .forEach(k => { options[k] = {value: plain(have.countries[k].value)}; });
            fill('#as_country_list', options, selected);
            fill('#as_country_wan', s.threat.inbound_interfaces, internet);
            if (have.encdns) {
                fill('#as_dns_interfaces', have.encdns.interfaces, chosen(have.encdns.interfaces).length ? chosen(have.encdns.interfaces) : clients);
                fill('#as_dns_cert', have.encdns.certificate, chosen(have.encdns.certificate));
                $("#as_dns_nocert").toggle(!Object.keys(have.encdns.certificate || {}).filter(x => x !== '').length);
            }
            if (have.misp) {
                $("#as_misp_url").val(have.misp.url);
                $("#as_misp_sightings").prop('checked', have.misp.sightings === '1');
                $("#as_misp_key").val('').attr('placeholder', have.misp.enabled === '1' ? "{{ lang._('stored, leave empty to keep it') }}" : '');
            }
            refresh();
        }
        const plain = x => String(x).replace(/^[^:]+: /, '');

        /* recommendations per kind of group: application groups and single protocols or categories */
        const kinds = {
            staff: {name: "{{ lang._('Employees') }}", safesearch: '', ips: 'clients', rules: {
                'Office and collaboration': 'allow', 'Conferencing': 'allow', 'Remote access': 'block', 'File sharing': 'block',
                'VPN and anonymizers': 'block', 'dpi:bittorrent': 'block', 'dpi:unknown': 'inspect', 'category:adult': 'block', 'category:gambling': 'block'}},
            children: {name: "{{ lang._('Children') }}", safesearch: 'strict', ips: 'clients', rules: {
                'VPN and anonymizers': 'block', 'dpi:bittorrent': 'block', 'category:adult': 'block', 'category:gambling': 'block',
                'category:dating': 'block', 'category:warez': 'block', 'category:drogue': 'block'}},
            guests: {name: "{{ lang._('Guests') }}", safesearch: '', ips: 'clients', rules: {
                'Streaming': 'limit', 'dpi:bittorrent': 'block', 'category:adult': 'block', 'category:warez': 'block'}},
            servers: {name: "{{ lang._('Servers') }}", safesearch: '', ips: 'servers', rules: {
                'Social media': 'block', 'Messaging': 'block', 'Streaming': 'block', 'Gaming': 'block', 'File sharing': 'block', 'Remote access': 'block',
                'VPN and anonymizers': 'block', 'dpi:bittorrent': 'block', 'dpi:unknown': 'inspect'}},
            own: {name: '', safesearch: '', ips: '', rules: {}}
        };
        const single = {
            'dpi:bittorrent': 'BitTorrent', 'dpi:unknown': "{{ lang._('Unknown applications') }}", 'category:adult': "{{ lang._('Adult content') }}",
            'category:gambling': "{{ lang._('Gambling') }}", 'category:dating': "{{ lang._('Dating') }}", 'category:warez': "{{ lang._('Illegal downloads') }}",
            'category:drogue': "{{ lang._('Drugs') }}", 'category:games': "{{ lang._('Games in the browser') }}"
        };
        const offered = selector => (have.options[selector.split(':')[0]] || []).some(x => x.key === selector);
        function applyKind(kind) {
            const k = kinds[kind];
            $("#as_name").val(k.name);
            $("#as_safesearch").selectpicker('val', k.safesearch);
            $("#as_profile_ips").selectpicker('val', k.ips);
            $("#as_profile_mode").selectpicker('val', 'detect');
            const groups = {};
            have.apps.forEach(x => { (groups[x.group] = groups[x.group] || []).push(x); });
            const row = (key, name, info) => '<tr data-key="' + esc(key) + '"><td><b>' + esc(name) + '</b><br/><small class="text-muted">' + esc(info) + '</small></td>' +
                '<td style="width: 170px;"><select class="form-control as_action">' + [['', "{{ lang._('no rule') }}"], ['allow', "{{ lang._('allow') }}"],
                    ['block', "{{ lang._('block') }}"], ['limit', "{{ lang._('limit') }}"], ['inspect', "{{ lang._('allow and log') }}"]].filter(x =>
                    /* protocols are recognised too late for a limit of the first connection, categories have too many names */
                    !(key.includes(':') && x[0] === 'limit')).map(x => '<option value="' + x[0] + '"' + ((k.rules[key] || '') === x[0] ? ' selected' : '') + '>' + x[1] + '</option>').join('') +
                '</select></td></tr>';
            $("#as_rules tbody").html(Object.keys(groups).sort().map(x => row(x, x, groups[x].map(y => y.name).slice(0, 7).join(', ') +
                (groups[x].length > 7 ? ' …' : ''))).join('') + Object.keys(single).filter(offered).map(x => row(x, single[x], '')).join(''));
            refresh();
        }
        $('input[name="as_kind"]').change(function () { applyKind($(this).val()); });

        load().then(function () {
            $("#as_loading").hide();
            home();
        }).catch(e => $("#as_loading").html('<span class="text-danger">' + esc(e.message) + '</span>'));

        /* what the profiles are for */
        const guards = {
            clients: "{{ lang._('For devices that people use: finds malware, phishing and attacks on browsers and applications.') }}",
            servers: "{{ lang._('For computers that offer services: finds attacks on web, mail, file and database servers.') }}",
            dmz: "{{ lang._('Both sets of rules, blocks at medium severity too. More false alarms.') }}",
            patch: "{{ lang._('Only rules for known security holes (CVE). Bridges the time until the update.') }}"
        };
        /* tunnels: only the second Suricata behind the web proxy sees their traffic */
        const decrypts = () => !!have.html && have.html.ips !== undefined && !!have.tls && have.tls.enabled === '1';

        function refresh() {
            $("#as_level_box").toggle(on('#as_ads'));
            const actions = $(".as_action").map(function () { return $(this).val(); }).get();
            $("#as_limit_box").toggle(actions.includes('limit'));
            const guard = $("#as_profile_ips").val();
            $("#as_mode_box").toggle(!!guard);
            $("#as_profile_help").text(guards[guard] || '');
            const through = picked('#as_who_interfaces').filter(isTunnel);
            $("#as_profile_tunnel").toggle(!!guard && through.length > 0).text(through.map(x => names[x]).join(', ') + ': ' + (decrypts()
                ? "{{ lang._('checked in decrypted traffic. Needs 0.5 to 1 GB of memory.') }}"
                : "{{ lang._('Suricata can not look into tunnels. Set up TLS inspection first (Basic protection, Encrypted traffic), then this works there too.') }}"));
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
            if (page === 'who') {
                const name = $("#as_name").val().trim();
                if (!/^[\p{L}\p{N}_\-. ]{1,64}$/u.test(name)) {
                    return "{{ lang._('Enter a name: letters, digits, spaces.') }}";
                }
                if (!picked('#as_who_interfaces').length) {
                    return "{{ lang._('Select the interfaces.') }}";
                }
                if (users($("#as_users").val()).split(',').some(x => x && !/^(user|group):/.test(x))) {
                    return "{{ lang._('Write users as user:name and groups as group:name.') }}";
                }
            }
            if (page === 'users' && !on('#as_local') && !$("#as_ldap").val()) {
                return "{{ lang._('Select at least one source of users.') }}";
            }
            if (page === 'countries' && (!picked('#as_country_list').length || !picked('#as_country_wan').length)) {
                return "{{ lang._('Select countries and the interface to the internet.') }}";
            }
            if (page === 'encdns' && (!$("#as_dns_cert").val() || !picked('#as_dns_interfaces').length)) {
                return "{{ lang._('A certificate and an interface are needed.') }}";
            }
            if (page === 'misp' && (!/^https?:\/\//.test($("#as_misp_url").val()) || (have.misp.enabled !== '1' && !$("#as_misp_key").val()))) {
                return "{{ lang._('Enter address and key of the MISP server.') }}";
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
            $("#as_next").toggle(index < pages.length - 1);
            $("#as_start").toggle(index === pages.length - 1);
            $("#as_error").text('');
            if (pages[index] === 'summary') {
                $("#as_plan").html(plan().map(x => '<li>' + esc(x.title) + '</li>').join(''));
                $("#as_note").toggle(topic === 'basics' && !!have.tls && on('#as_tls'));
            }
        }
        $("#as_next").click(function () {
            const text = complaint(pages[current]);
            $("#as_error").text(text);
            if (!text) {
                show(current + 1);
            }
        });
        $("#as_back").click(() => current ? show(current - 1) : home());

        const list = value => String(value || '').split(/[\s,;]+/).filter(x => x).join(',');
        /* names of users and groups may contain spaces */
        const users = value => String(value || '').split(',').map(x => x.trim()).filter(x => x).join(',');
        const good = function (answer) {
            if (answer.status !== 'ok') {
                throw new Error(answer.message || answer.output || answer.status || 'error');
            }
        };
        const applyAll = () => ({
            title: "{{ lang._('Download the lists and apply') }}",
            run: () => call('/api/bergfried/service/reconfigure', {}).then(good)
        });
        /* Suricata in IPS mode on more interfaces, what is there stays */
        function suricata(interfaces) {
            const before = have.ids && have.ids.enabled === '1' ? chosen(have.ids.interfaces) : [];
            if (have.ids && have.ids.enabled === '1' && chosen(have.ids.mode).join() === 'netmap' && interfaces.every(x => before.includes(x))) {
                return [];
            }
            return [{
                title: "{{ lang._('Intrusion detection (Suricata) in IPS mode on') }} " + interfaces.map(x => names[x]).join(', '),
                run: () => store('/api/ids/settings/set', {ids: {general: {
                    enabled: '1', mode: 'netmap', interfaces: before.concat(interfaces.filter(x => !before.includes(x))).join(',')
                }}}).then(() => call('/api/ids/service/reconfigure', {})).then(function (answer) {
                    if (!/ok/i.test(String(answer.status))) {
                        throw new Error('Suricata: ' + answer.status);
                    }
                })
            }];
        }

        /* after the policies: the compiler takes the rules from their profiles */
        function inspectDecrypted() {
            return {
                title: "{{ lang._('Intrusion prevention in decrypted traffic') }}",
                run: () => store('/api/bergfried/htmlfilter/set', {htmlfilter: {ips: '1'}})
                    .then(() => call('/api/bergfried/htmlfilter/reconfigure', {})).then(function (answer) {
                        if (answer.status !== 'ok') {
                            throw new Error(answer.message || answer.status);
                        }
                    })
            };
        }

        /* the work, step by step; every step is one the single pages do as well */
        const plan = () => plans[topic]();
        const plans = {};
        plans.basics = function () {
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
            /* tunnels: only what the web proxy decrypts can be inspected */
            const guarded = on('#as_tls') && have.html && on('#as_decrypted') ? clients : wired;
            if (inspect && guarded.length) {
                steps.push(...(wired.length ? suricata(wired) : []), {
                    title: "{{ lang._('Security policy for the devices') }}: " + (ips === 'detect' ? "{{ lang._('report attacks') }}" : "{{ lang._('block attacks') }}"),
                    run: function () {
                        const old = have.policies.find(x => x.name === 'Devices');
                        return store('/api/bergfried/security/' + (old ? 'set_policy/' + old.uuid : 'add_policy'), {security: {
                            enabled: '1', name: 'Devices', sequence: '900', interfaces: guarded.join(','), network: 'any',
                            log: '1', ips: 'clients', ips_mode: ips
                        }});
                    }
                });
            }
            steps.push(applyAll());
            if (have.tls && on('#as_tls')) {
                const test = $('input[name="as_scope"]:checked').val() === 'test';
                steps.push({
                    title: "{{ lang._('Decryption (TLS inspection)') }}: " + (test ? list($("#as_test").val()) : clients.map(x => names[x]).join(', ')) +
                        (on('#as_malware') ? ", {{ lang._('malware scan') }}" : ''),
                    run: () => store('/api/bergfried/tls/set', {tls: {
                        enabled: '1', legal_ack: '1', interfaces: clients.join(','), sources: test ? list($("#as_test").val()) : ''
                    }}).then(() => $.ajax({url: '/api/bergfried/tls/setup', type: 'POST', dataType: 'json', timeout: 900000, global: false,
                        data: {legal: '1', proxy: '1', malware: on('#as_malware') && !have.tlsStatus.malware_scan ? '1' : '0'}})
                    ).then(function (answer) {
                        if (answer.status !== 'ok') {
                            throw new Error(answer.message || answer.status);
                        }
                    })
                });
                const hidden = have.html && on('#as_html'), decrypted = have.html && on('#as_decrypted');
                if (hidden || decrypted || (have.html && have.html.enabled === '1')) {
                    steps.push({
                        title: [hidden ? "{{ lang._('HTML filter: advertisements and cookie notices') }}" : '',
                            decrypted ? "{{ lang._('Intrusion prevention in decrypted traffic') }}" : ''].filter(x => x).join(', ') || "{{ lang._('HTML filter off') }}",
                        run: () => store('/api/bergfried/htmlfilter/set', {htmlfilter: Object.assign({ips: decrypted ? '1' : '0'}, hidden ? {enabled: '1', ads: '1', cookies: '1'} : {enabled: '0'})})
                            .then(() => call('/api/bergfried/htmlfilter/reconfigure', {})).then(function (answer) {
                                if (answer.status !== 'ok') {
                                    throw new Error(answer.message || answer.status);
                                }
                            })
                    });
                }
                if (have.yara && on('#as_yara')) {
                    steps.push({
                        title: "{{ lang._('YARA rules for the malware scan (takes some minutes)') }}",
                        run: () => store('/api/bergfried/yara/set', {yara: {enabled: '1', public: '1'}})
                            .then(() => call('/api/bergfried/yara/reconfigure', {})).then(good)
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
        };

        plans.group = function () {
            const name = $("#as_name").val().trim();
            const interfaces = picked('#as_who_interfaces');
            const ips = $("#as_profile_ips").val();
            const wired = interfaces.filter(x => !isTunnel(x));
            const hidden = wired.length < interfaces.length && decrypts();
            const guarded = wired.length > 0 || hidden;
            const rate = Math.max(1, Math.round(Number(String($("#as_rate").val()).replace(',', '.')) * 1000) || 5000);
            const lines = {allow: [], block: [], limit: [], inspect: []};
            $("#as_rules tbody tr").each(function () {
                const key = $(this).data('key');
                const action = $(this).find('.as_action').val();
                if (action) {
                    lines[action].push(...(String(key).includes(':') ? [key] : have.apps.filter(x => x.group === key).map(x => 'app:' + x.key)));
                }
            });
            /* exceptions first, "unknown" last: the first match wins */
            const entries = lines.allow.map(x => x + '=allow').concat(lines.block.map(x => x + '=block'),
                lines.limit.map(x => x + '=limit:' + rate + ':client'), lines.inspect.map(x => x + '=inspect'));
            const steps = [];
            if (entries.some(x => x.startsWith('dpi')) && have.dpi && have.dpi.enabled !== '1') {
                steps.push({title: "{{ lang._('Deep packet inspection on') }}", run: () => store('/api/bergfried/dpi/set', {dpi: {enabled: '1'}})});
            }
            if (ips && wired.length) {
                steps.push(...suricata(wired));
            }
            const old = have.policies.find(x => x.name === name);
            steps.push({
                title: (old ? "{{ lang._('Replace the security policy') }}" : "{{ lang._('New security policy') }}") + ' ' + name + ': ' +
                    ['allow', 'block', 'limit', 'inspect'].filter(x => lines[x].length).map(x => lines[x].length + ' ' +
                        {allow: "{{ lang._('allowed') }}", block: "{{ lang._('blocked') }}", limit: "{{ lang._('limited') }}", inspect: "{{ lang._('logged') }}"}[x])
                        .concat(ips && guarded ? [$("#as_profile_ips option:selected").text() + ' (' + ($("#as_profile_mode").val() === 'protect' ?
                            "{{ lang._('blocks attacks') }}" : "{{ lang._('reports attacks') }}") + ')'] : [],
                            ips && !guarded ? ["{{ lang._('no protection from attacks, see the step before') }}"] : [],
                            $("#as_safesearch").val() ? ['SafeSearch'] : []).join(', '),
                run: () => store('/api/bergfried/security/' + (old ? 'set_policy/' + old.uuid : 'add_policy'), {security: {
                    enabled: '1', name: name, sequence: old ? old.sequence : '50', interfaces: interfaces.join(','),
                    network: $("#as_network").val().trim() || 'any', users: users($("#as_users").val()), entries: entries.join(','), log: '1',
                    safesearch: $("#as_safesearch").val(), ips: guarded ? ips : '', ips_mode: $("#as_profile_mode").val()
                }}).then(() => have.settings.general.enabled === '1' ? null : store('/api/bergfried/settings/set', {bergfried: {general: {enabled: '1'}}}))
            }, applyAll());
            if (ips && hidden) {
                steps.push(inspectDecrypted());
            }
            return steps;
        };

        plans.users = () => [{
            title: "{{ lang._('Recognise users') }}: " + [on('#as_local') ? "{{ lang._('VPN and captive portal') }}" : '',
                $("#as_ldap").val() ? $("#as_ldap option:selected").text() : ''].filter(x => x).join(', '),
            run: () => store('/api/bergfried/identity/set', {identity: {
                enabled: '1', local_users: on('#as_local') ? '1' : '0', ldap_server: $("#as_ldap").val(), ignore_users: list($("#as_ignore").val())
            }}).then(() => call('/api/bergfried/identity/reconfigure', {})).then(good)
        }];

        plans.countries = function () {
            const selected = picked('#as_country_list');
            const others = $('input[name="as_country_mode"]:checked').val() === 'others';
            const keys = others ? Object.keys(have.countries).filter(x => !selected.includes(x)) : selected;
            const old = have.single.find(x => x.description === countryPolicy);
            return [{
                title: "{{ lang._('Block connections from') }} " + keys.length + " {{ lang._('countries') }}" +
                    (keys.length < 12 ? ': ' + keys.map(x => plain(have.countries[x].value)).join(', ') : ''),
                run: () => store('/api/bergfried/policy/' + (old ? 'set_policy/' + old.uuid : 'add_policy'), {policy: {
                    enabled: '1', sequence: old ? old.sequence : '20', action: 'block', traffic: 'inbound', interfaces: picked('#as_country_wan').join(','),
                    ipprotocol: 'inet46', network: 'any', selectors: keys.join(','), log: '0', description: countryPolicy
                }}).then(() => have.settings.general.enabled === '1' ? null : store('/api/bergfried/settings/set', {bergfried: {general: {enabled: '1'}}}))
            }, applyAll()];
        };

        plans.encdns = () => [{
            title: "{{ lang._('Encrypted DNS') }}: " + $("#as_dns_cert option:selected").text(),
            run: () => store('/api/bergfried/encdns/set', {encdns: {
                enabled: '1', interfaces: picked('#as_dns_interfaces').join(','), certificate: $("#as_dns_cert").val()
            }}).then(() => call('/api/bergfried/encdns/reconfigure', {})).then(good)
        }];

        plans.misp = () => [{
            title: 'MISP: ' + $("#as_misp_url").val(),
            run: () => store('/api/bergfried/misp/set', {misp: Object.assign({
                enabled: '1', url: $("#as_misp_url").val().trim(), sightings: on('#as_misp_sightings') ? '1' : '0'
            }, $("#as_misp_key").val() ? {api_key: $("#as_misp_key").val().trim()} : {})})
                .then(() => call('/api/bergfried/misp/reconfigure', {})).then(good)
        }];

        const after = {
            group: ['/ui/bergfried/#security', "{{ lang._('Show the policy') }}"], users: ['/ui/bergfried/identity', "{{ lang._('Logged on users, script for the domain controllers') }}"],
            countries: ['/ui/bergfried/', "{{ lang._('Show the policy') }}"], encdns: ['/ui/bergfried/encdns', "{{ lang._('Addresses for the devices') }}"],
            misp: ['/ui/bergfried/misp', "{{ lang._('Status of MISP') }}"]
        };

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
                if (after[topic]) {
                    html += '<p><a class="btn btn-default" href="' + after[topic][0] + '">' + after[topic][1] + '</a></p>';
                }
                if (topic === 'basics' && have.tls && on('#as_tls')) {
                    html += '<p><a class="btn btn-default" href="/api/bergfried/tls/ca"><i class="fa fa-download fa-fw"></i> ' +
                        "{{ lang._('Download the CA certificate for the devices') }}</a> <a class=\"btn btn-default\" href=\"/ui/bergfried/tls\">" +
                        "{{ lang._('How to install it, progress of the malware scan') }}</a></p>";
                }
                html += '<p><a class="btn btn-default" href="/ui/bergfried/report">' + "{{ lang._('Dashboard') }}</a> " +
                    '<a class="btn btn-default" href="/ui/bergfried/events">' + "{{ lang._('Events') }}</a> " +
                    '<button type="button" class="btn btn-primary" id="as_more">' + "{{ lang._('Set up something else') }}</button></p>";
                $("#as_result").html(html);
                load().catch(() => {});
                call('/api/bergfried/service/selftest').then(function (data) {
                    const bad = (data.checks || []).filter(x => x.status === 'fail' || x.status === 'warn');
                    $("#as_result").append('<p><b>' + "{{ lang._('Self test') }}: </b>" + (bad.length ? '' : "{{ lang._('everything is active') }}") + '</p>' +
                        bad.map(x => '<div class="' + (x.status === 'fail' ? 'text-danger' : 'text-warning') + '"><i class="fa fa-fw fa-exclamation-triangle"></i> ' +
                            esc(x.name) + ': ' + esc(x.detail) + '</div>').join(''));
                }).catch(() => {});
            });
        });
        $("#as_result").on('click', '#as_more', () => load().then(home, home));
    });
</script>

<div class="content-box">
    <p id="as_loading" style="padding: 20px;"><i class="fa fa-spinner fa-pulse"></i></p>
    <div id="as_home" style="display: none; padding: 15px 20px;">
        <h2 style="font-size: 20px; margin-top: 5px;">{{ lang._('What do you want to set up?') }}</h2>
        <p>{{ lang._('Every topic asks a few questions, shows what it will do and starts only when you say so. You can come back at any time.') }}</p>
        <div id="as_absent" class="alert alert-warning" style="display: none;" role="alert">
            <b>{{ lang._('Not installed') }}:</b> <span id="as_absent_names"></span>
            <button type="button" class="btn btn-default btn-sm" id="as_install" style="margin-left: 10px;"><i class="fa fa-download fa-fw"></i> {{ lang._('Install now') }}</button>
            <div id="as_install_note" style="margin-top: 5px;"></div>
        </div>
        <div id="as_topics"></div>
    </div>
    <div id="as_body" style="display: none;">
        <ol id="as_steps"></ol>

        <div class="as_page" id="as_page_profile">
            <h2>{{ lang._('What fits best?') }}</h2>
            <p>{{ lang._('The choice fills in the next steps with recommended settings. You can change every one of them, and nothing changes until you press Start.') }}</p>
            <div class="as_choice" id="as_profile_current">
                <label><input type="radio" name="as_profile" value="current"/> {{ lang._('Keep my settings') }}</label>
                <p class="as_text">{{ lang._('Start from what is active now.') }}</p>
            </div>
            <div class="as_choice">
                <label><input type="radio" name="as_profile" value="home"/> {{ lang._('Home') }}</label>
                <p class="as_text">{{ lang._('Known attackers, advertisements and foreign DNS servers are blocked. Hardly ever in the way, runs on small hardware.') }}</p>
            </div>
            <div class="as_choice">
                <label><input type="radio" name="as_profile" value="company"/> {{ lang._('Company') }}</label>
                <p class="as_text">{{ lang._('Light ad blocking that breaks no web application, attacks are reported first. Decryption stays off until the legal side is settled.') }}</p>
            </div>
            <div class="as_choice">
                <label><input type="radio" name="as_profile" value="strict"/> {{ lang._('Strict') }}</label>
                <p class="as_text">{{ lang._('Attacks are blocked, infected devices isolated, encrypted traffic is inspected for a test device. Needs 8 GB of memory and some care in the first days.') }}</p>
            </div>
        </div>

        <div class="as_page" id="as_page_networks">
            <h2>{{ lang._('Where are your devices?') }}</h2>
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
                <p class="as_text" id="as_ads_missing">{{ lang._('Needs the plugin os-bergfried-webfilter.') }}</p>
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
                <p class="as_text">{{ lang._('There is a security policy with intrusion prevention already') }}: <b id="as_ips_existing"></b></p>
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
                        <label><input type="checkbox" id="as_yara"/> {{ lang._('Additional YARA rules for malware families') }}</label>
                    </div>
                    <div class="as_choice">
                        <label><input type="checkbox" id="as_html"/> {{ lang._('Remove advertisements and cookie notices from pages') }}</label>
                    </div>
                    <div class="as_choice">
                        <label><input type="checkbox" id="as_decrypted"/> {{ lang._('Look for attacks in decrypted traffic') }}</label>
                        <p class="as_text">{{ lang._('A second Suricata with the profiles of your group rules. Needs about 1 GB of memory more.') }}</p>
                    </div>
                    <div class="as_choice">
                        <label><input type="checkbox" id="as_legal"/> {{ lang._('I have checked the legal side') }}</label>
                        <p class="as_text">{{ lang._('In companies: users informed, works council and data protection officer involved, private use settled.') }}
                            <a href="/ui/bergfried/tls" target="_blank">{{ lang._('Legal notes') }}</a></p>
                    </div>
                </div>
            </div>
        </div>

        <div class="as_page" id="as_page_who">
            <h2>{{ lang._('Who are the rules for?') }}</h2>
            <p>{{ lang._('The kind of group fills in recommended rules on the next pages.') }}</p>
            <div class="as_choice">
                <label class="radio-inline"><input type="radio" name="as_kind" value="staff"/> {{ lang._('Employees') }}</label>
                <label class="radio-inline"><input type="radio" name="as_kind" value="children"/> {{ lang._('Children') }}</label>
                <label class="radio-inline"><input type="radio" name="as_kind" value="guests"/> {{ lang._('Guests') }}</label>
                <label class="radio-inline"><input type="radio" name="as_kind" value="servers"/> {{ lang._('Servers') }}</label>
                <label class="radio-inline"><input type="radio" name="as_kind" value="own"/> {{ lang._('Start empty') }}</label>
            </div>
            <div class="as_field"><label for="as_name">{{ lang._('Name') }}</label><input type="text" class="form-control" id="as_name"/></div>
            <div class="as_field">
                <label for="as_who_interfaces">{{ lang._('Interfaces') }}</label>
                <select id="as_who_interfaces" class="selectpicker" multiple data-width="100%"></select>
            </div>
            <div class="as_field">
                <label for="as_network">{{ lang._('Only this network or address (optional)') }}</label>
                <input type="text" class="form-control" id="as_network" placeholder="192.168.1.0/24"/>
            </div>
            <div class="as_field">
                <label for="as_users">{{ lang._('Only these users and groups (optional)') }}</label>
                <input type="text" class="form-control" id="as_users" placeholder="group:Marketing, user:max"/>
                <small class="text-muted" id="as_who_missing">{{ lang._('First set up the topic "Recognise users".') }}</small>
            </div>
        </div>

        <div class="as_page" id="as_page_apps">
            <h2>{{ lang._('What may they use?') }}</h2>
            <p>{{ lang._('Without a rule the general settings apply. "Allow" is an exception from policies further down. Single applications can be changed in the policy afterwards.') }}</p>
            <div class="as_field" id="as_limit_box">
                <label for="as_rate">{{ lang._('Limit per device and application (Mbit/s)') }}</label>
                <input type="text" class="form-control" id="as_rate" value="10" style="max-width: 120px;"/>
            </div>
            <table class="table table-condensed" id="as_rules"><tbody></tbody></table>
        </div>

        <div class="as_page" id="as_page_extras">
            <h2>{{ lang._('Web search and protection from attacks') }}</h2>
            <div class="as_field">
                <label for="as_safesearch">{{ lang._('SafeSearch at Google, Bing, YouTube and others') }}</label>
                <select id="as_safesearch" class="selectpicker" data-width="100%">
                    <option value="">{{ lang._('not set') }}</option>
                    <option value="moderate">{{ lang._('on, YouTube moderate') }}</option>
                    <option value="strict">{{ lang._('on, YouTube strict') }}</option>
                    <option value="off">{{ lang._('off, exception from later policies') }}</option>
                </select>
                <small class="text-muted">{{ lang._('Works for networks, not for single users.') }}</small>
            </div>
            <div class="as_field">
                <label for="as_profile_ips">{{ lang._('Protection from attacks (Suricata)') }}</label>
                <select id="as_profile_ips" class="selectpicker" data-width="100%">
                    <option value="">{{ lang._('none') }}</option>
                    <option value="clients" data-subtext="{{ lang._('PCs, phones, tablets') }}">{{ lang._('Clients') }}</option>
                    <option value="servers" data-subtext="{{ lang._('web, mail, files, databases') }}">{{ lang._('Servers') }}</option>
                    <option value="dmz" data-subtext="{{ lang._('servers reachable from the internet') }}">{{ lang._('DMZ (strict)') }}</option>
                    <option value="patch" data-subtext="{{ lang._('devices without current updates') }}">{{ lang._('Virtual patching') }}</option>
                </select>
                <small class="text-muted" id="as_profile_help"></small>
                <div class="text-warning" id="as_profile_tunnel" style="display: none;"></div>
            </div>
            <div class="as_field" id="as_mode_box">
                <select id="as_profile_mode" class="selectpicker" data-width="100%">
                    <option value="detect">{{ lang._('only report (recommended for the first days)') }}</option>
                    <option value="protect">{{ lang._('block attacks') }}</option>
                </select>
                <small class="text-muted">{{ lang._('Runs Suricata in IPS mode (netmap): not together with Zenarmor on the same interface, not on tunnels, several GB of memory.') }}</small>
            </div>
        </div>

        <div class="as_page" id="as_page_users">
            <h2>{{ lang._('Where do users log on?') }}</h2>
            <div class="as_choice">
                <label><input type="checkbox" id="as_local"/> {{ lang._('VPN and captive portal of this firewall') }}</label>
                <p class="as_text">{{ lang._('Users of OpenVPN, IPsec and the captive portal are known while they are connected. Nothing else to do.') }}</p>
            </div>
            <div class="as_field">
                <label for="as_ldap">{{ lang._('Active Directory (LDAP server)') }}</label>
                <select id="as_ldap" class="selectpicker" data-width="100%"></select>
                <small class="text-muted">{{ lang._('Not in the list?') }} <a href="/system_authservers.php?act=new" target="_blank">{{ lang._('Add the domain controller as LDAP server') }}</a>,
                    {{ lang._('a read-only account is enough. Then start this topic again. Afterwards a small script reports the logons from every domain controller, see the page at the end.') }}</small>
            </div>
            <div class="as_field">
                <label for="as_ignore">{{ lang._('Ignore these accounts (services, backup)') }}</label>
                <input type="text" class="form-control" id="as_ignore" placeholder="svc-backup, scanner"/>
            </div>
        </div>

        <div class="as_page" id="as_page_countries">
            <h2>{{ lang._('Which countries have no business here?') }}</h2>
            <p>{{ lang._('Useful when you offer services on the internet: VPN, mail, web server. Without open ports the firewall drops these connections anyway. Your own connections to these countries still work.') }}</p>
            <div class="as_choice">
                <label class="radio-inline"><input type="radio" name="as_country_mode" value="these" checked/> {{ lang._('Block the selected ones') }}</label>
                <label class="radio-inline"><input type="radio" name="as_country_mode" value="others"/> {{ lang._('Block all but the selected ones') }}</label>
            </div>
            <div class="as_field"><select id="as_country_list" class="selectpicker" multiple data-live-search="true" data-width="100%"></select></div>
            <div class="as_field">
                <label for="as_country_wan">{{ lang._('Internet') }}</label>
                <select id="as_country_wan" class="selectpicker" multiple data-width="100%"></select>
            </div>
            <p class="text-warning">{{ lang._('Do not lock yourself out: with "all but the selected ones" select the country you connect from.') }}</p>
        </div>

        <div class="as_page" id="as_page_encdns">
            <h2>{{ lang._('Encrypted DNS for your devices') }}</h2>
            <p>{{ lang._('Unbound of this firewall answers DNS over TLS and HTTPS itself, so all filters apply to encrypted queries too.') }}</p>
            <div class="as_field">
                <label for="as_dns_cert">{{ lang._('Certificate') }}</label>
                <select id="as_dns_cert" class="selectpicker" data-width="100%"></select>
                <small class="text-muted">{{ lang._('For the host name of the firewall, from a CA the devices trust, e.g. Let us Encrypt with the ACME plugin.') }}</small>
                <p id="as_dns_nocert" class="text-warning">{{ lang._('There is no certificate yet.') }} <a href="/ui/trust/cert" target="_blank">{{ lang._('Certificates') }}</a></p>
            </div>
            <div class="as_field">
                <label for="as_dns_interfaces">{{ lang._('Interfaces') }}</label>
                <select id="as_dns_interfaces" class="selectpicker" multiple data-width="100%"></select>
            </div>
        </div>

        <div class="as_page" id="as_page_misp">
            <h2>{{ lang._('Your MISP server') }}</h2>
            <div class="as_field"><label for="as_misp_url">{{ lang._('Address') }}</label><input type="text" class="form-control" id="as_misp_url" placeholder="https://misp.example.com"/></div>
            <div class="as_field">
                <label for="as_misp_key">{{ lang._('API key') }}</label>
                <input type="password" autocomplete="new-password" class="form-control" id="as_misp_key"/>
                <small class="text-muted">{{ lang._('Of a user of its own with the role "Read Only".') }}</small>
            </div>
            <div class="as_choice">
                <label><input type="checkbox" id="as_misp_sightings"/> {{ lang._('Report hits back (sightings)') }}</label>
                <p class="as_text">{{ lang._('Sends the indicator and the time, never the device. The role needs the permission to add sightings.') }}</p>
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
