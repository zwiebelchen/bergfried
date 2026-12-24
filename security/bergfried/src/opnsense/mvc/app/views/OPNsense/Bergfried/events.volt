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
        const filters = () => ({hours: $("#f_hours").val(), layer: $("#f_layer").val(), action: $("#f_action").val(), firewall: $("#f_firewall").val()});
        const actionClass = {block: 'text-danger', alert: 'text-warning', quarantine: 'text-danger', release: 'text-success', pass: 'text-success'};

        const exceptionLayers = ['dns', 'sni', 'pf', 'dpi', 'url', 'ips', 'av', 'dlp', 'waf', 'cloud', 'sandbox'];
        const exceptionTexts = {
            domain: "{{ lang._('This domain is never blocked again, for all clients. It is added to the allowed domains (Policies, tab Ad blocking).') }}",
            address: "{{ lang._('No policy and no list blocks this address again, for all clients. Your other firewall rules still apply. It is added to the allowed addresses (Policies, tab Settings).') }}",
            site: "{{ lang._('The HTML filter leaves this site and all names below alone: no warning, no ad filter. It is added to the page HTML filter, Never filter these sites.') }}",
            none: "{{ lang._('There is no exception for this entry.') }}"
        };
        const exceptionHints = {
            url: "{{ lang._('Add a line that allows the address to the URL rules of the security policy, above the line that blocks it. Entries of a list of single addresses need it, too.') }}",
            ips: "{{ lang._('Enter the rule number from the detail at Rules switched off of the security policy (Policies, tab Security policies).') }}",
            av: "{{ lang._('Malware was found in the file. Check the file with a second scanner before you make an exception in the settings of the ClamAV and C-ICAP plugins.') }}",
            dlp: "{{ lang._('Change the rule on the page Data loss prevention, e.g. add the site or the user to its exceptions.') }}",
            cloud: "{{ lang._('Change the rule on the page Cloud services.') }}",
            waf: "{{ lang._('Switch the rule off for this website on the page Web application firewall.') }}",
            sandbox: "{{ lang._('The sandbox has found malware. Look at its report before you change the settings on the page Sandbox.') }}"
        };
        const exceptionAnswer = (dialog, kind, text) => dialog.getModalBody().empty().append($('<div class="alert"/>').addClass('alert-' + kind).text(text));

        $("#grid-events").on('click', '.event-exception', function (event) {
            event.stopPropagation();
            const url = '/api/bergfried/events/exception/' + $(this).data('event');
            $.get(url).fail(() => BootstrapDialog.alert("{{ lang._('This user may only look at the events.') }}")).done(function (plan) {
                const possible = !!exceptionTexts[plan.kind] && plan.kind !== 'none';
                const body = $('<div/>');
                if (possible) {
                    body.append($('<p/>').append($('<b/>').text(plan.value)));
                    if (plan.threat) {
                        body.append($('<div class="alert alert-warning"/>').text("{{ lang._('It was blocked as a danger. Only go on when you know this address and nobody has asked you to do this.') }}"));
                    }
                }
                body.append($('<p/>').text(plan.kind === 'hint' ? exceptionHints[plan.layer] : exceptionTexts[plan.kind] || exceptionTexts.none));
                if (plan.kind === 'domain') {
                    body.append($('<label/>').append($('<input type="checkbox" id="exception_wide"/>'), ' ', $('<span/>').text("{{ lang._('Also all names below:') }}" + ' *.' + plan.value)));
                }
                const buttons = [{label: "{{ lang._('Close') }}", action: dialog => dialog.close()}];
                if (possible) {
                    buttons.unshift({
                        label: "{{ lang._('Make an exception') }}", cssClass: 'btn-primary', action: function (dialog) {
                            const wide = $("#exception_wide").is(':checked') ? '1' : '0';
                            this.disable();
                            this.spin();
                            const button = this;
                            $.post(url, {wide: wide}).always(function (data, status) {
                                button.remove();
                                if (status === 'success' && data.result === 'saved' && data.applied) {
                                    exceptionAnswer(dialog, 'success', "{{ lang._('Saved and active for new connections. Devices may remember the block of a name for some minutes.') }}");
                                } else if (status === 'success' && data.result === 'saved') {
                                    exceptionAnswer(dialog, 'warning', "{{ lang._('Saved, but not active yet: press Apply on the page Policies.') }}");
                                } else {
                                    exceptionAnswer(dialog, 'danger', (data && data.message) || "{{ lang._('The exception could not be saved.') }}");
                                }
                            });
                        }
                    });
                }
                BootstrapDialog.show({title: "{{ lang._('This was harmless') }}", message: body, buttons: buttons});
            });
        });

        const start = () => $("#grid-events").UIBootgrid({
            search: '/api/bergfried/events/search',
            options: {
                rowCount: [50, 100, 500, -1],
                requestHandler: function (request) {
                    return Object.assign(request, filters());
                },
                formatters: {
                    action: (column, row) => '<span class="' + (actionClass[row.action] || '') + '">' + esc(row.action) + '</span>',
                    dst: (column, row) => esc(row.dst) + (row.dport ? ':' + row.dport : ''),
                    /* only for the log of this firewall: the settings of the others are theirs */
                    exception: (column, row) => $("#f_firewall").val() || !exceptionLayers.includes(row.layer) || row.action === 'pass' ? '' :
                        '<button type="button" class="btn btn-xs btn-default event-exception" data-event="' + Number(row.id) + '" title="' +
                        "{{ lang._('This was harmless') }}" + '"><i class="fa fa-check fa-fw"></i></button>',
                    detail: (column, row) => esc(row.detail) + (row.severity ? ' <span class="label label-default">' + row.severity + '</span>' : '')
                }
            }
        });
        /* the central management collects the events of other firewalls */
        $.get('/api/bergfried/events/firewalls').always(function (data) {
            const rows = (data && data.rows) || [];
            if (rows.length > 1) {
                $("#f_firewall").append($('<option value="*"/>').text("{{ lang._('all firewalls') }}"), rows.map(x => $('<option/>').val(x.name).text(x.name))).val('*');
                $("#firewall_box").show();
                $("#firewall_column").attr('data-visible', 'true');
                $("#firewall_problems").text(rows.filter(x => x.problem).map(x => x.name + ': ' + x.problem).join('; '));
            }
            start();
        });
        $(".event-filter").change(() => $("#grid-events").bootgrid('reload'));
        $("#exportAct").click(function () {
            const params = new URLSearchParams(Object.assign(filters(), {text: $('.search-field').val() || ''}));
            window.location = '/api/bergfried/events/export?' + params.toString();
        });
    });
</script>

<div class="content-box" style="padding: 10px;">
    <div class="row">
        <div class="col-md-2">
            <label for="f_hours">{{ lang._('Period') }}</label>
            <select id="f_hours" class="form-control event-filter">
                <option value="1">{{ lang._('last hour') }}</option>
                <option value="24" selected>{{ lang._('last 24 hours') }}</option>
                <option value="168">{{ lang._('last 7 days') }}</option>
                <option value="720">{{ lang._('last 30 days') }}</option>
                <option value="8760">{{ lang._('all') }}</option>
            </select>
        </div>
        <div class="col-md-2" id="firewall_box" style="display: none;">
            <label for="f_firewall">{{ lang._('Firewall') }}</label>
            <select id="f_firewall" class="form-control event-filter"><option value="">{{ lang._('only this one') }}</option></select>
        </div>
        <div class="col-md-2">
            <label for="f_layer">{{ lang._('Layer') }}</label>
            <select id="f_layer" class="form-control event-filter">
                <option value="">{{ lang._('all') }}</option>
                <option value="pf">{{ lang._('Firewall (pf)') }}</option>
                <option value="dns">DNS</option>
                <option value="sni">{{ lang._('TLS/QUIC server name') }}</option>
                <option value="url">{{ lang._('URL rules') }}</option>
                <option value="ips">IPS (Suricata)</option>
                <option value="dlp">{{ lang._('Data in uploads') }}</option>
                <option value="sandbox">{{ lang._('Sandbox') }}</option>
                <option value="cloud">{{ lang._('Cloud services') }}</option>
                <option value="waf">{{ lang._('Web application firewall') }}</option>
                <option value="dpi">{{ lang._('Deep packet inspection') }}</option>
                <option value="av">{{ lang._('Malware (ClamAV)') }}</option>
                <option value="quarantine">{{ lang._('Quarantine') }}</option>
                <option value="behavior">{{ lang._('Suspicious behaviour') }}</option>
                <option value="device">{{ lang._('New devices') }}</option>
                <option value="incident">{{ lang._('Incidents') }}</option>
                <option value="quota">{{ lang._('Data volume') }}</option>
                <option value="endpoint">{{ lang._('Endpoint health') }}</option>
                <option value="health">{{ lang._('Failure of a protection') }}</option>
            </select>
        </div>
        <div class="col-md-2">
            <label for="f_action">{{ lang._('Action') }}</label>
            <select id="f_action" class="form-control event-filter">
                <option value="">{{ lang._('all') }}</option>
                <option value="block">block</option>
                <option value="alert">alert</option>
                <option value="pass">pass</option>
                <option value="quarantine">quarantine</option>
                <option value="release">release</option>
            </select>
        </div>
        <div class="col-md-4 text-right">
            <br/>
            <button class="btn btn-default" id="exportAct" type="button"><i class="fa fa-download fa-fw"></i> CSV</button>
            <a class="btn btn-default" href="/ui/diagnostics/log/core/bergfried"><i class="fa fa-list fa-fw"></i> {{ lang._('Raw log') }}</a>
        </div>
    </div>
</div>
<div class="content-box">
    <table id="grid-events" class="table table-condensed table-hover table-striped">
        <thead>
        <tr>
            <th data-column-id="id" data-type="numeric" data-identifier="true" data-visible="false">ID</th>
            <th data-column-id="time" data-width="11em" data-type="string">{{ lang._('Time') }}</th>
            <th data-column-id="firewall" id="firewall_column" data-visible="false" data-width="10em" data-type="string">{{ lang._('Firewall') }}</th>
            <th data-column-id="layer" data-width="6em" data-type="string">{{ lang._('Layer') }}</th>
            <th data-column-id="action" data-width="7em" data-type="string" data-formatter="action">{{ lang._('Action') }}</th>
            <th data-column-id="src" data-type="string">{{ lang._('Source') }}</th>
            <th data-column-id="user" data-type="string">{{ lang._('User') }}</th>
            <th data-column-id="dst" data-type="string" data-formatter="dst">{{ lang._('Destination') }}</th>
            <th data-column-id="policy" data-type="string">{{ lang._('Policy') }}</th>
            <th data-column-id="detail" data-type="string" data-formatter="detail">{{ lang._('Detail') }}</th>
            <th data-column-id="exception" data-width="4em" data-sortable="false" data-formatter="exception"></th>
        </tr>
        </thead>
        <tbody></tbody>
    </table>
    <p class="text-danger" id="firewall_problems" style="padding: 0 10px;"></p>
    <p class="text-muted" style="padding: 0 10px;">
        {{ lang._('Collected every minute from all Bergfried layers. Forward to a SIEM: System: Settings: Logging, Remote, application "bergfried".') }}
    </p>
</div>
