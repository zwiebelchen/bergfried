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
        bergfriedChoices({'policy.users': ['users', 'groups', 'devices'], 'security.users': ['users', 'groups', 'devices']});
        $("#grid-policies").UIBootgrid({
            search: '/api/bergfried/policy/search_policy',
            get: '/api/bergfried/policy/get_policy/',
            set: '/api/bergfried/policy/set_policy/',
            add: '/api/bergfried/policy/add_policy/',
            del: '/api/bergfried/policy/del_policy/',
            toggle: '/api/bergfried/policy/toggle_policy/',
            options: {
                formatters: {
                    action: function (column, row) {
                        /* the grid delivers the key (block) or the label (Block), depending on the version */
                        const icons = {
                            'block': 'fa-times text-danger',
                            'reject': 'fa-times-circle text-danger',
                            'pass': 'fa-play text-success'
                        };
                        const icon = icons[String(row.action ?? '').toLowerCase()] ?? 'fa-question';
                        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
                        let html = '<i class="fa fa-fw ' + icon + '"></i> ' + esc(row.action);
                        if (row.gateway) {
                            html += '<br/><i class="fa fa-fw fa-random"></i> ' + esc(row.gateway);
                        }
                        if (row.shaper_up || row.shaper_down) {
                            html += '<br/><i class="fa fa-fw fa-tachometer"></i> ' + esc(row.shaper_down || row.shaper_up);
                        }
                        return html;
                    },
                    source: function (column, row) {
                        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
                        let html = esc(row.network);
                        if (row.users) {
                            html += '<br/><i class="fa fa-fw fa-users"></i> ' + esc(row.users.split(',').join(', '));
                            if (row.online !== null && row.online !== undefined) {
                                html += ' <span class="label label-' + (row.online ? 'success' : 'default') + '">' +
                                    row.online + ' {{ lang._('online') }}</span>';
                            }
                        }
                        return html;
                    },
                    warnings: function (column, row) {
                        let html = row.entries === '' ? '' : String(row.entries);
                        (row.layers ? row.layers.split(',') : []).forEach(function (layer) {
                            html += ' <span class="label label-default">' + $('<div/>').text(layer).html() + '</span>';
                        });
                        if (row.inactive) {
                            html += ' <i class="fa fa-fw fa-clock-o text-muted" data-toggle="tooltip" ' +
                                'title="' + escText(row.inactive) + '"></i>';
                        }
                        if (row.warnings) {
                            html += ' <i class="fa fa-fw fa-exclamation-triangle text-warning" data-toggle="tooltip" ' +
                                'title="' + escText(row.warnings) + '"></i>';
                        }
                        return html;
                    }
                }
            }
        });

        /* security policies: the lines are stored as "app:teams=allow,app:youtube=limit:5000:all" */
        const actionNames = {
            allow: ["{{ lang._('Allow') }}", 'success'], block: ["{{ lang._('Block') }}", 'danger'],
            reject: ["{{ lang._('Reject') }}", 'danger'], limit: ["{{ lang._('Limit') }}", 'warning'],
            route: ["{{ lang._('Route') }}", 'info'], inspect: ["{{ lang._('Inspect') }}", 'primary']
        };
        const escText = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        let selectorNames = {};
        let gatewayOptions = [];
        const parseLines = value => String(value || '').split(',').filter(x => x).map(function (item) {
            const pos = item.indexOf('=');
            const parts = item.substring(pos + 1).split(':');
            return {selector: item.substring(0, pos), action: parts[0], value: parts[1] || '', scope: parts[2] || 'all'};
        });
        const mbit = kbit => Number(kbit) / 1000 + ' Mbit/s';
        const plainName = selector => (selectorNames[selector] || selector).replace(/^(Application|Protocol \(DPI\)|Protocol category \(DPI\)|Category): /, '');

        $("#grid-security").UIBootgrid({
            search: '/api/bergfried/security/search_policy',
            get: '/api/bergfried/security/get_policy/',
            set: '/api/bergfried/security/set_policy/',
            add: '/api/bergfried/security/add_policy/',
            del: '/api/bergfried/security/del_policy/',
            toggle: '/api/bergfried/security/toggle_policy/',
            options: {
                formatters: {
                    who: function (column, row) {
                        return escText(row.interfaces) + '<br/>' + escText(row.network) + (row.users ?
                            '<br/><i class="fa fa-fw fa-users"></i> ' + escText(row.users.split(',').join(', ')) : '') + (row.schedule ?
                            '<br/><i class="fa fa-fw fa-clock-o"></i> ' + escText(row.schedule) : '');
                    },
                    apps: function (column, row) {
                        const states = {};
                        (row.lines || []).forEach(x => { states[x.entry.split('=')[0]] = x; });
                        return parseLines(row.entries).map(function (line) {
                            const name = actionNames[line.action] || [line.action, 'default'];
                            const extra = line.action === 'limit' ? ' ' + mbit(line.value) +
                                (line.scope === 'client' ? " {{ lang._('per client') }}" : '') : line.action === 'route' ? ' ' + line.value : '';
                            const warnings = (states[line.selector] || {}).warnings || [];
                            return '<span class="label label-' + name[1] + '">' + escText(name[0] + extra) + '</span> ' + escText(plainName(line.selector)) +
                                (warnings.length ? ' <i class="fa fa-exclamation-triangle text-warning" data-toggle="tooltip" title="' +
                                    escText(warnings.join(' / ')).replace(/"/g, '&quot;') + '"></i>' : '');
                        }).join('<br/>');
                    },
                    ips: function (column, row) {
                        const state = row.ips_status || {};
                        const warn = list => (list || []).length ?
                            ' <i class="fa fa-exclamation-triangle text-warning" data-toggle="tooltip" title="' +
                            escText(list.join(' / ')).replace(/"/g, '&quot;') + '"></i>' : '';
                        const parts = [];
                        if (row.ips) {
                            parts.push("{{ lang._('IPS') }}: " + escText(row['%ips'] || row.ips) + warn(state.warnings) + '<br/><small>' + escText(row['%ips_mode'] || row.ips_mode) +
                                (state.rules ? ', ' + Number(state.rules) + " {{ lang._('rules') }}, " + Number(state.blocking) +
                                " {{ lang._('block') }}" : '') + '</small>');
                        }
                        if (row.safesearch) {
                            parts.push("{{ lang._('SafeSearch') }}: " + escText(row['%safesearch'] || row.safesearch));
                        }
                        const urls = String(row.urls || '').split('\n').filter(x => x.trim()).length;
                        if (urls) {
                            parts.push(urls + " {{ lang._('URL rules') }}");
                        }
                        return parts.join('<br/>') + warn(row.notes);
                    }
                }
            }
        });

        /* editor of the lines, in place of the text field */
        const $entries = $('[id="security.entries"]');
        $entries.hide().after('<table class="table table-condensed" id="sec_lines" style="margin-bottom: 5px;"><tbody></tbody></table>' +
            '<select id="sec_add" class="selectpicker" data-live-search="true" data-size="12" data-width="348px" title="' +
            "{{ lang._('Add application …') }}" + '"></select>');
        function storeLines() {
            const lines = $("#sec_lines tbody tr").map(function () {
                const action = $(this).find('.sec-action').val();
                let line = $(this).data('selector') + '=' + action;
                if (action === 'limit') {
                    const rate = parseFloat(String($(this).find('.sec-rate').val()).replace(',', '.'));
                    line += ':' + (rate > 0 ? Math.max(1, Math.round(rate * 1000)) : '') + ':' + $(this).find('.sec-scope').val();
                } else if (action === 'route') {
                    line += ':' + ($(this).find('.sec-gateway').val() || '');
                }
                return line;
            }).get();
            $entries.val(lines.join(','));
        }
        function showParameters($row) {
            const action = $row.find('.sec-action').val();
            $row.find('.sec-limit').toggle(action === 'limit');
            $row.find('.sec-gateway').toggle(action === 'route');
        }
        function addLine(line) {
            const actions = Object.keys(actionNames).map(k => '<option value="' + k + '">' + actionNames[k][0] + '</option>').join('');
            const gateways = gatewayOptions.map(g => '<option value="' + escText(g.key) + '">' + escText(g.name) + '</option>').join('');
            const $row = $('<tr><td class="sec-name"></td><td style="white-space: nowrap;">' +
                '<select class="form-control sec-action" style="display: inline-block; width: 110px;">' + actions + '</select> ' +
                '<span class="sec-limit"><input type="text" class="form-control sec-rate" style="display: inline-block; width: 65px;"/> Mbit/s ' +
                '<select class="form-control sec-scope" style="display: inline-block; width: 130px;"><option value="all">' +
                "{{ lang._('all together') }}" + '</option><option value="client">' + "{{ lang._('per client') }}" + '</option></select></span>' +
                '<select class="form-control sec-gateway" style="display: inline-block; width: 200px;">' + gateways + '</select></td>' +
                '<td style="white-space: nowrap;"><button type="button" class="btn btn-xs btn-default sec-up"><i class="fa fa-arrow-up"></i></button> ' +
                '<button type="button" class="btn btn-xs btn-default sec-del"><i class="fa fa-trash-o"></i></button></td></tr>');
            $row.data('selector', line.selector);
            $row.find('.sec-name').text(plainName(line.selector));
            $row.find('.sec-action').val(line.action);
            if (line.action === 'limit') {
                $row.find('.sec-rate').val(line.value ? Number(line.value) / 1000 : '');
                $row.find('.sec-scope').val(line.scope);
            } else if (line.action === 'route') {
                $row.find('.sec-gateway').val(line.value);
            }
            showParameters($row);
            $("#sec_lines tbody").append($row);
        }
        $("#sec_lines").on('change keyup', 'select, input', function () {
            showParameters($(this).closest('tr'));
            storeLines();
        }).on('click', '.sec-del', function () {
            $(this).closest('tr').remove();
            storeLines();
        }).on('click', '.sec-up', function () {
            const $row = $(this).closest('tr');
            $row.prev().before($row);
            storeLines();
        });
        $("#sec_add").on('changed.bs.select', function () {
            const selector = $(this).val();
            if (!selector) {
                return;
            }
            if (!$("#sec_lines tbody tr").filter((i, x) => $(x).data('selector') === selector).length) {
                addLine({selector: selector, action: selector === 'dpi:unknown' ? 'inspect' : 'block'});
                storeLines();
            }
            $(this).selectpicker('val', '');
        });
        $("#DialogSecurity").on('opnsense_bootgrid_mapped', function () {
            $("#sec_lines tbody").empty();
            parseLines($entries.val()).forEach(addLine);
        });
        ajaxGet('/api/bergfried/security/options', {}, function (data) {
            const groups = {app: "{{ lang._('Applications') }}", dpi: "{{ lang._('Protocols (DPI)') }}", dpicat: "{{ lang._('Protocol categories (DPI)') }}",
                            category: "{{ lang._('Web categories') }}", custom: "{{ lang._('Objects') }}"};
            let html = '';
            Object.keys(groups).forEach(function (prefix) {
                const items = (data.selectors || {})[prefix] || [];
                items.forEach(x => { selectorNames[x.key] = x.name; });
                if (items.length) {
                    html += '<optgroup label="' + escText(groups[prefix]) + '">' + items.map(x => '<option value="' + escText(x.key) + '">' +
                        escText(x.name.replace(/^[^:]+: /, '')) + '</option>').join('') + '</optgroup>';
                }
            });
            gatewayOptions = data.gateways || [];
            $("#sec_add").html(html).selectpicker('refresh');
            $("#grid-security").bootgrid('reload');
        });

        $("#grid-objects").UIBootgrid({
            search: '/api/bergfried/policy/search_object',
            get: '/api/bergfried/policy/get_object/',
            set: '/api/bergfried/policy/set_object/',
            add: '/api/bergfried/policy/add_object/',
            del: '/api/bergfried/policy/del_object/',
            toggle: '/api/bergfried/policy/toggle_object/'
        });

        mapDataToFormUI({'frm_settings': '/api/bergfried/settings/get', 'frm_enforce': '/api/bergfried/settings/get',
                         'frm_threat': '/api/bergfried/settings/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });

        /* applications: tiles per category, saved together with Apply */
        const appIcons = {
            'Social media': 'fa-users', 'Messaging': 'fa-comments', 'Streaming': 'fa-film', 'Music': 'fa-music',
            'Gaming': 'fa-gamepad', 'AI': 'fa-magic', 'File sharing': 'fa-cloud', 'Conferencing': 'fa-video-camera',
            'Remote access': 'fa-desktop', 'VPN and anonymizers': 'fa-user-secret', 'Shopping': 'fa-shopping-cart',
            'Office and collaboration': 'fa-briefcase', 'Development': 'fa-code', 'Finance': 'fa-money'
        };
        let appsInstalled = false;
        let appsChanged = false;
        function loadApps() {
            ajaxGet('/api/bergfried/applications/get', {}, function (data) {
                appsInstalled = !!data.installed;
                appsChanged = false;
                $("#apps_missing").toggle(!appsInstalled);
                $("#apps_content").toggle(appsInstalled);
                $("#apps_network").val(data.network || 'any');
                const groups = {};
                (data.apps || []).forEach(function (app) {
                    (groups[app.group] = groups[app.group] || []).push(app);
                });
                let html = '';
                Object.keys(groups).sort().forEach(function (group) {
                    html += '<h4 style="margin: 15px 0 5px 0;"><i class="fa fa-fw ' + (appIcons[group] || 'fa-globe') +
                        '"></i> ' + $('<div/>').text(group).html() + '</h4><div>';
                    groups[group].forEach(function (app) {
                        html += '<button type="button" class="btn btn-sm bf-app ' + (app.blocked ? 'btn-danger' : 'btn-default') +
                            '" data-key="' + app.key + '" style="margin: 0 5px 5px 0; min-width: 150px; text-align: left;">' +
                            '<i class="fa fa-fw ' + (app.blocked ? 'fa-ban' : 'fa-check') + '"></i> ' +
                            $('<div/>').text(app.name).html() + '</button>';
                    });
                    html += '</div>';
                });
                $("#apps_tiles").html(html);
                updateAppCount();
            });
        }
        function updateAppCount() {
            const n = $(".bf-app.btn-danger").length;
            $("#apps_count").text(n + " {{ lang._('applications blocked') }}");
        }
        $(document).on('click', '.bf-app', function () {
            const blocked = $(this).hasClass('btn-default');
            $(this).toggleClass('btn-default', !blocked).toggleClass('btn-danger', blocked)
                .find('i').attr('class', 'fa fa-fw ' + (blocked ? 'fa-ban' : 'fa-check'));
            appsChanged = true;
            $("#bergfriedChangeMessage").show();
            updateAppCount();
        });
        $("#apps_network").on('change', function () {
            appsChanged = true;
            $("#bergfriedChangeMessage").show();
        });
        function saveApps(callback) {
            if (!appsInstalled || !appsChanged) {
                callback();
                return;
            }
            const keys = $(".bf-app.btn-danger").map(function () {
                return $(this).data('key');
            }).get();
            ajaxCall('/api/bergfried/applications/set', {blocked: keys.join(','), network: $("#apps_network").val()},
                function () {
                    callback();
                });
        }
        loadApps();

        let adblockInstalled = false;
        /* the tab only writes its policy when changed here, else Apply would undo a change in the policy list */
        let adblockChanged = false;
        let adblockLoading = false;
        function loadAdblock() {
            adblockLoading = true;
            mapDataToFormUI({'frm_adblock': '/api/bergfried/adblock/get'}).done(function (data) {
                formatTokenizersUI();
                $('.selectpicker').selectpicker('refresh');
                setTimeout(function () { adblockLoading = false; adblockChanged = false; }, 0);
                const info = data.frm_adblock?.adblock ?? {};
                adblockInstalled = info.installed === '1';
                $("#adblock_missing").toggle(!adblockInstalled);
                $("#frm_adblock").toggle(adblockInstalled);
                /* say plainly whether ads are blocked right now */
                let state;
                if (info.enabled !== '1') {
                    state = ['alert-default', 'fa-power-off', "{{ lang._('Off: ads are not blocked. Tick “Block ads and trackers” and press Apply.') }}"];
                } else if (!info.entries) {
                    state = ['alert-warning', 'fa-hourglass-half', "{{ lang._('Switched on, but not applied yet: press Apply to load the lists.') }}"];
                } else {
                    state = ['alert-success', 'fa-check', "{{ lang._('Active') }}: " + info.entries + " {{ lang._('domains blocked') }}"];
                }
                $("#adblock_status").attr('class', 'alert ' + state[0]).html('<i class="fa fa-fw ' + state[1] + '"></i> ')
                    .append(document.createTextNode(state[2])).toggle(adblockInstalled);
                $("#adblock_warnings").text(info.warnings || '').toggle(!!info.warnings);
            });
        }
        loadAdblock();
        $("#frm_adblock").on('change tokenize:tokens:change', 'input, select', function () {
            if (!adblockLoading) {
                adblockChanged = true;
                $("#bergfriedChangeMessage").show();
            }
        });

        function updateStatus() {
            ajaxGet('/api/bergfried/service/status', {}, function (data) {
                $("#assistant_hint").toggle(!data.enabled);
                if (data && data.compiled) {
                    $("#bergfried_status").text(
                        "{{ lang._('Last applied') }}: " + data.compiled + " — " +
                        data.active + " {{ lang._('active policies') }}" +
                        ((data.builtin || []).length ? " + " + data.builtin.join(', ') : '') + ", " +
                        data.entries + " {{ lang._('table entries') }}"
                    );
                } else {
                    $("#bergfried_status").text("{{ lang._('Not applied yet') }}");
                }
                /* DNS enforcement: port rules plus the virtual policy for names */
                const enforce = (data && data.enforce) || {};
                const names = ((data && data.policies) || {})['bergfried-enforce'] || {};
                const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
                let html = '';
                if (enforce.active) {
                    html += '<div class="text-success"><i class="fa fa-check fa-fw"></i> ' +
                        "{{ lang._('Active') }}" + (enforce.doh_ips ? ', ' + enforce.doh_ips + " {{ lang._('DoH server addresses blocked') }}" : '') +
                        (names.entries ? ', ' + names.entries + " {{ lang._('names blocked') }}" : '') +
                        (enforce.redirect_port && enforce.redirect_port != 53 ? ", {{ lang._('HTTPS records dropped') }}" : '') + '</div>';
                }
                (enforce.warnings || []).concat(names.warnings || []).forEach(function (w) {
                    html += '<div class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' + esc(w) + '</div>';
                });
                $("#enforce_status").html(html);
            });
        }
        updateStatus();

        /* self test */
        /* the settings on the page are saved first, the report uses them */
        $("#mailtestAct").click(function () {
            const icon = $("#mailtestAct i").attr('class', 'fa fa-spinner fa-pulse fa-fw');
            $("#mailtest").attr('class', 'text-muted').text('');
            saveFormToEndpoint('/api/bergfried/settings/set', 'frm_settings', function () {
                ajaxCall('/api/bergfried/service/mailtest', {}, function (data) {
                    icon.attr('class', 'fa fa-envelope-o fa-fw');
                    $("#mailtest").attr('class', (data || {}).status === 'ok' ? 'text-success' : 'text-danger').text((data || {}).message || "{{ lang._('no answer') }}");
                });
            }, true, function () { icon.attr('class', 'fa fa-envelope-o fa-fw'); });
        });

        $("#selftestAct").click(function () {
            const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
            const icons = {ok: 'fa-check text-success', warn: 'fa-exclamation-triangle text-warning',
                           fail: 'fa-times text-danger', info: 'fa-info-circle text-muted'};
            $("#selftestAct i").attr('class', 'fa fa-spinner fa-pulse fa-fw');
            ajaxGet('/api/bergfried/service/selftest', {}, function (data) {
                $("#selftestAct i").attr('class', 'fa fa-stethoscope fa-fw');
                $("#selftest").show().find('tbody').html((data.checks || []).map(c => '<tr><td><i class="fa fa-fw ' +
                    (icons[c.status] || '') + '"></i></td><td>' + esc(c.name) + '</td><td>' + esc(c.detail) + '</td></tr>').join(''));
            });
        });

        /* quarantine */
        function loadQuarantine() {
            ajaxGet('/api/bergfried/events/quarantine', {}, function (data) {
                const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
                const rows = (data.rows || []).map(r => '<tr><td>' + esc(r.address) + '</td><td>' + esc(r.user) + '</td><td>' +
                    esc(r.reason) + '</td><td>' + esc(r.since) + '</td><td>' + esc(r.until) +
                    '</td><td><button class="btn btn-xs btn-default release" data-address="' + esc(r.address) + '">' +
                    "{{ lang._('Release') }}</button></td></tr>");
                $("#quarantine tbody").html(rows.join('') || '<tr><td colspan="6"><i>{{ lang._('No client in quarantine.') }}</i></td></tr>');
            });
        }
        loadQuarantine();
        $(document).on('click', '.release', function () {
            ajaxCall('/api/bergfried/events/release', {address: $(this).data('address')}, loadQuarantine);
        });

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/settings/set', 'frm_settings', function () {
                  saveFormToEndpoint('/api/bergfried/settings/set', 'frm_enforce', function () {
                   saveFormToEndpoint('/api/bergfried/settings/set', 'frm_threat', function () {
                    const next = function () {
                        saveApps(function () {
                            dfObj.resolve();
                        });
                    };
                    if (!adblockInstalled || !adblockChanged) {
                        next();
                        return;
                    }
                    saveFormToEndpoint('/api/bergfried/adblock/set', 'frm_adblock', function () {
                        adblockChanged = false;
                        next();
                    });
                   });
                  });
                });
                return dfObj;
            },
            onAction: function (data, status) {
                updateStatus();
                loadAdblock();
                loadApps();
                $("#grid-policies").bootgrid('reload');
                $("#grid-security").bootgrid('reload');
            }
        });

        /* keep the active tab when reloading the page */
        if (window.location.hash !== "") {
            $('a[href="' + window.location.hash + '"]').click();
        }
        $('.nav-tabs a').on('shown.bs.tab', function (e) {
            history.pushState(null, null, e.target.hash);
            /* show what the policy list holds now (enabled or edited there), unless changed here */
            if (e.target.hash === '#adblock' && !adblockChanged) {
                loadAdblock();
            } else if (e.target.hash === '#applications' && !appsChanged) {
                loadApps();
            }
        });
    });
</script>

<div id="assistant_hint" class="alert alert-info" role="alert" style="display: none;">
    {{ lang._('New here? The setup assistant asks a few questions and does the rest.') }}
    &nbsp; <a class="btn btn-primary btn-xs" href="/ui/bergfried/assistant"><i class="fa fa-magic fa-fw"></i> {{ lang._('Setup assistant') }}</a>
</div>
<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#policies">{{ lang._('Policies') }}</a></li>
    <li><a data-toggle="tab" href="#security">{{ lang._('Security policies') }}</a></li>
    <li><a data-toggle="tab" href="#applications">{{ lang._('Applications') }}</a></li>
    <li><a data-toggle="tab" href="#adblock">{{ lang._('Ad blocking') }}</a></li>
    <li><a data-toggle="tab" href="#enforce">{{ lang._('DNS enforcement') }}</a></li>
    <li><a data-toggle="tab" href="#threat">{{ lang._('Threat protection') }}</a></li>
    <li><a data-toggle="tab" href="#objects">{{ lang._('Objects') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="policies" class="tab-pane fade in active">
        <table id="grid-policies" class="table table-condensed table-hover table-striped table-responsive"
               data-editDialog="DialogPolicy" data-editAlert="bergfriedChangeMessage">
            <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                <th data-column-id="sequence" data-width="6em" data-type="numeric">{{ lang._('Sequence') }}</th>
                <th data-column-id="action" data-width="7em" data-type="string" data-formatter="action">{{ lang._('Action') }}</th>
                <th data-column-id="traffic" data-type="string">{{ lang._('Traffic') }}</th>
                <th data-column-id="interfaces" data-type="string">{{ lang._('Interfaces') }}</th>
                <th data-column-id="network" data-type="string" data-formatter="source">{{ lang._('Local network') }}</th>
                <th data-column-id="selectors" data-type="string">{{ lang._('Selection') }}</th>
                <th data-column-id="entries" data-width="10em" data-type="string" data-formatter="warnings" data-sortable="false">{{ lang._('Entries') }}</th>
                <th data-column-id="schedule" data-type="string">{{ lang._('Schedule') }}</th>
                <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
            <tr>
                <td></td>
                <td>
                    <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                    <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                </td>
            </tr>
            </tfoot>
        </table>
    </div>
    <div id="security" class="tab-pane fade in">
        <p class="text-muted" style="padding: 10px 10px 0 10px;">
            {{ lang._('One policy for a group of clients: an action per application, SafeSearch, URL rules and a profile for intrusion prevention.') }}
        </p>
        <table id="grid-security" class="table table-condensed table-hover table-striped table-responsive"
               data-editDialog="DialogSecurity" data-editAlert="bergfriedChangeMessage">
            <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                <th data-column-id="sequence" data-width="6em" data-type="numeric">{{ lang._('Sequence') }}</th>
                <th data-column-id="name" data-type="string">{{ lang._('Name') }}</th>
                <th data-column-id="network" data-type="string" data-formatter="who">{{ lang._('Who') }}</th>
                <th data-column-id="entries" data-type="string" data-formatter="apps" data-sortable="false">{{ lang._('Applications') }}</th>
                <th data-column-id="ips" data-type="string" data-formatter="ips" data-sortable="false">{{ lang._('Protection') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
            <tr>
                <td></td>
                <td>
                    <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                    <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                </td>
            </tr>
            </tfoot>
        </table>
    </div>
    <div id="applications" class="tab-pane fade in">
        <div id="apps_missing" class="alert alert-info" style="display: none; margin: 10px;" role="alert">
            {{ lang._('Blocking applications needs the plugin os-bergfried-appcontrol (System: Firmware: Plugins).') }}
        </div>
        <div id="apps_content" style="display: none; padding: 10px;">
            <p>
                {{ lang._('Click an application to block it, click again to allow it. Changes take effect with Apply.') }}
                <span id="apps_count" class="label label-danger" style="margin-left: 10px;"></span>
            </p>
            <p>
                {{ lang._('Apply to') }}:
                <input type="text" id="apps_network" class="form-control" style="display: inline-block; width: 250px;" placeholder="any"/>
                <small class="text-muted">{{ lang._('any, a network, an interface net (e.g. lan) or an alias') }}</small>
            </p>
            <div id="apps_tiles"></div>
            <p class="text-muted" style="margin-top: 10px;">
                {{ lang._('Blocked applications are a regular policy named "Blocked applications" in the policy list. They are blocked by DNS; clients using another DNS server or encrypted DNS are not affected yet.') }}
            </p>
        </div>
    </div>
    <div id="adblock" class="tab-pane fade in">
        <div id="adblock_missing" class="alert alert-info" style="display: none; margin: 10px;" role="alert">
            {{ lang._('Ad blocking needs the plugin os-bergfried-webfilter (System: Firmware: Plugins).') }}
        </div>
        <div id="adblock_status" class="alert" style="display: none; margin: 10px;"></div>
        {{ partial("layout_partials/base_form", ['fields': formAdblock, 'id': 'frm_adblock']) }}
        <div style="padding: 0 10px 10px 10px;">
            <div id="adblock_warnings" class="alert alert-warning" style="display: none; margin-top: 10px;"></div>
            <p class="text-muted" style="margin-top: 10px;">
                {{ lang._('Ad blocking is a regular policy named "Ad blocking" in the policy list. Blocked queries are listed under') }}
                <a href="/ui/unbound/overview">{{ lang._('Reporting: Unbound DNS') }}</a>.
            </p>
        </div>
    </div>
    <div id="objects" class="tab-pane fade in">
        <table id="grid-objects" class="table table-condensed table-hover table-striped table-responsive"
               data-editDialog="DialogObject" data-editAlert="bergfriedChangeMessage">
            <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                <th data-column-id="name" data-type="string">{{ lang._('Name') }}</th>
                <th data-column-id="category" data-type="string">{{ lang._('Category') }}</th>
                <th data-column-id="networks" data-type="string">{{ lang._('Networks') }}</th>
                <th data-column-id="domains" data-type="string">{{ lang._('Domains') }}</th>
                <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
            <tr>
                <td></td>
                <td>
                    <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                    <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                </td>
            </tr>
            </tfoot>
        </table>
    </div>
    <div id="enforce" class="tab-pane fade in">
        <div id="enforce_status" style="padding: 10px 10px 0 10px;"></div>
        {{ partial("layout_partials/base_form", ['fields': formEnforce, 'id': 'frm_enforce']) }}
    </div>
    <div id="threat" class="tab-pane fade in">
        {{ partial("layout_partials/base_form", ['fields': formThreat, 'id': 'frm_threat']) }}
        <div style="padding: 10px;">
            <h3 style="font-size: 16px;">{{ lang._('Quarantined clients') }}</h3>
            <table id="quarantine" class="table table-condensed">
                <thead><tr><th>{{ lang._('Address') }}</th><th>{{ lang._('User') }}</th><th>{{ lang._('Reason') }}</th>
                    <th>{{ lang._('Since') }}</th><th>{{ lang._('Until') }}</th><th></th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
    <div id="settings" class="tab-pane fade in">
        {{ partial("layout_partials/base_form", ['fields': formSettings, 'id': 'frm_settings']) }}
        <div style="padding: 10px;">
            <h3 style="font-size: 16px;">{{ lang._('Self test') }}</h3>
            <p class="text-muted">{{ lang._('Checks that everything Bergfried generated is active: pf rules and tables, the Unbound blocklist, Suricata, the plugin services, list downloads, the event log and the domain controller agents.') }}</p>
            <button class="btn btn-default" id="selftestAct" type="button"><i class="fa fa-stethoscope fa-fw"></i> {{ lang._('Run self test') }}</button>
            <button class="btn btn-default" id="mailtestAct" type="button"><i class="fa fa-envelope-o fa-fw"></i> {{ lang._('Save and send a report now') }}</button>
            <span id="mailtest"></span>
            <table id="selftest" class="table table-condensed" style="margin-top: 10px; display: none;">
                <thead><tr><th style="width: 2em;"></th><th>{{ lang._('Check') }}</th><th>{{ lang._('Result') }}</th></tr></thead>
                <tbody></tbody>
            </table>
        </div>
    </div>
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <div id="bergfriedChangeMessage" class="alert alert-info" style="display: none" role="alert">
                {{ lang._('After changing settings, please remember to apply them with the button below') }}
            </div>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/service/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying Bergfried policies') }}"
                    type="button"
            ></button>
            <span id="bergfried_status" class="text-muted" style="margin-left: 1em;"></span>
            <br/><br/>
        </div>
    </div>
</section>

{{ partial("layout_partials/base_dialog", ['fields': formDialogPolicy, 'id': 'DialogPolicy', 'label': lang._('Edit policy')]) }}
{{ partial("layout_partials/base_dialog", ['fields': formDialogSecurity, 'id': 'DialogSecurity', 'label': lang._('Edit security policy')]) }}
{{ partial("layout_partials/base_dialog", ['fields': formDialogObject, 'id': 'DialogObject', 'label': lang._('Edit object')]) }}
