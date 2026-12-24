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
        const ago = function (now, t) {
            const s = Math.max(0, Math.round(now - t));
            if (s < 120) return s + ' s';
            if (s < 7200) return Math.round(s / 60) + ' min';
            return Math.round(s / 3600) + ' h';
        };

        /* local users: logged on while connected */
        const sources = {openvpn: 'OpenVPN', ipsec: 'IPsec', captiveportal: "{{ lang._('Captive portal') }}", radius: '802.1X'};

        function load() {
            ajaxGet('/api/bergfried/identity/sessions', {}, function (data) {
                const now = data.now || Date.now() / 1000;
                const rows = (data.sessions || []).map(s => '<tr><td>' + esc(s.user) + '</td><td class="bf-ad">' + esc(s.domain) +
                    '</td><td>' + esc(s.address) + '</td><td class="bf-ad">' + esc(s.workstation) + '</td><td>' + esc((s.groups || []).join(', ')) +
                    '</td><td>' + (s.source ? esc(sources[s.source] || s.source) : esc(s.dc) + ' (' + esc(String(s.event)) + ')') +
                    '</td><td>' + ago(now, s.first) + '</td><td>' + ago(now, s.last) +
                    '</td><td><button class="btn btn-xs btn-default logoff" data-address="' + esc(s.address) +
                    '" title="{{ lang._('Log off') }}"><i class="fa fa-sign-out"></i></button></td></tr>');
                $("#sessions tbody").html(rows.join('') || '<tr><td colspan="9"><i>{{ lang._('No user logged on.') }}</i></td></tr>');
                $("#sessions_count").text((data.sessions || []).length);
                /* Active Directory columns and sections only when a directory or an agent is used */
                $(".bf-ad").toggle(!!data.directory);

                const agents = Object.entries(data.agents || {}).map(([dc, a]) => {
                    const late = now - (a.last_seen || 0) > 300;
                    return '<tr><td>' + esc(dc) + '</td><td>' + esc(a.address) + '</td><td>' + esc(a.version) + '</td><td class="' +
                        (late ? 'text-danger' : 'text-success') + '">' + ago(now, a.last_seen || 0) + '</td><td>' + (a.events || 0) + '</td></tr>';
                });
                $("#agents tbody").html(agents.join('') || '<tr><td colspan="5"><i>{{ lang._('No agent has reported yet.') }}</i></td></tr>');

                const groups = (data.groups || []).map(g => '<tr><td>' + esc(g.name) + '</td><td>' + g.members + '</td><td>' +
                    (g.local ? "{{ lang._('local group') }}" : (g.synced ? ago(now, g.synced) : '-')) + '</td><td class="text-danger">' + esc(g.error) + '</td></tr>');
                $("#groups tbody").html(groups.join('') || '<tr><td colspan="4"><i>{{ lang._('No policy uses a group yet.') }}</i></td></tr>');
            });
        }

        mapDataToFormUI({'frm_identity': '/api/bergfried/identity/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        load();
        setInterval(load, 15000);

        $(document).on('click', '.logoff', function () {
            ajaxCall('/api/bergfried/identity/logoff', {address: $(this).data('address')}, load);
        });

        $("#showGroups").click(function () {
            ajaxGet('/api/bergfried/identity/group_list', {}, function (data) {
                const list = (data.groups || []).map(g => '<code>group:' + esc(g) + '</code>').join(' ');
                BootstrapDialog.show({
                    title: "{{ lang._('Groups in the directories') }}",
                    message: (data.message ? '<p class="text-danger">' + esc(data.message) + '</p>' : '') + list || esc(data.message || "{{ lang._('No groups found, check the LDAP server.') }}"),
                    buttons: [{label: "{{ lang._('Close') }}", action: d => d.close()}]
                });
            });
        });

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/identity/set', 'frm_identity', () => dfObj.resolve());
                return dfObj;
            },
            onAction: function (data) {
                if (data && data.status === 'failed') {
                    BootstrapDialog.show({
                        type: BootstrapDialog.TYPE_DANGER,
                        title: "{{ lang._('Directory') }}",
                        message: $('<pre/>').text(data.message || ''),
                        buttons: [{label: "{{ lang._('Close') }}", action: d => d.close()}]
                    });
                }
                load();
            }
        });
    });
</script>

<ul class="nav nav-tabs" data-tabs="tabs">
    <li class="active"><a data-toggle="tab" href="#monitor">{{ lang._('Logged on users') }} (<span id="sessions_count">0</span>)</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
    <li><a data-toggle="tab" href="#agent">{{ lang._('Active Directory agent') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="monitor" class="tab-pane fade in active" style="padding: 10px;">
        <table id="sessions" class="table table-condensed table-striped">
            <thead><tr><th>{{ lang._('User') }}</th><th class="bf-ad">{{ lang._('Domain') }}</th><th>{{ lang._('Address') }}</th><th class="bf-ad">{{ lang._('Workstation') }}</th>
                <th>{{ lang._('Groups') }}</th><th>{{ lang._('Source') }}</th><th>{{ lang._('Logged on') }}</th><th>{{ lang._('Last event') }}</th><th></th></tr></thead>
            <tbody></tbody>
        </table>
        <div class="bf-ad">
        <h3 style="font-size: 16px;">{{ lang._('Active Directory: agents on the domain controllers') }}</h3>
        <table id="agents" class="table table-condensed">
            <thead><tr><th>{{ lang._('Domain controller') }}</th><th>{{ lang._('Address') }}</th><th>{{ lang._('Version') }}</th><th>{{ lang._('Last report') }}</th><th>{{ lang._('Events') }}</th></tr></thead>
            <tbody></tbody>
        </table>
        </div>
        <h3 style="font-size: 16px;">{{ lang._('Groups used by policies') }}</h3>
        <table id="groups" class="table table-condensed">
            <thead><tr><th>{{ lang._('Group') }}</th><th>{{ lang._('Members (nested)') }}</th><th>{{ lang._('Read') }}</th><th>{{ lang._('Error') }}</th></tr></thead>
            <tbody></tbody>
        </table>
        <button class="btn btn-default btn-xs bf-ad" id="showGroups" type="button"><i class="fa fa-list"></i> {{ lang._('Show all groups of the directories') }}</button>
        <p class="text-muted" style="margin-top: 10px;">{{ lang._('Local groups are managed under System: Access: Groups.') }}</p>
    </div>
    <div id="settings" class="tab-pane fade in">
        {{ partial("layout_partials/base_form", ['fields': formIdentity, 'id': 'frm_identity']) }}
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct" data-endpoint="/api/bergfried/identity/reconfigure"
                    data-label="{{ lang._('Apply') }}" data-error-title="{{ lang._('Error') }}" type="button"></button>
            <br/><br/>
        </div>
    </div>
    <div id="agent" class="tab-pane fade in" style="padding: 10px;">
        <p>{{ lang._('Like the DC agent of FortiGate FSSO: a PowerShell script on every domain controller reads the logon events (Kerberos 4768 and 4769, logon 4624) from the security log and sends them to this firewall. No third-party software, the script is plain text and can be read before it runs.') }}</p>
        <p><a class="btn btn-default" href="/api/bergfried/identity/agent"><i class="fa fa-download fa-fw"></i> {{ lang._('Download bergfried-agent.ps1') }}</a></p>
        <ol>
            <li>{{ lang._('System: Access: Users: create a user, e.g. "bergfried-agent", with only the privilege "Firewall: Bergfried: Users: domain controller agent (report logons only)", then create an API key for it.') }}</li>
            <li>{{ lang._('On each domain controller, as administrator:') }}<br/>
                <code>powershell -ExecutionPolicy Bypass -File bergfried-agent.ps1 -Install -Firewall https://firewall.example.com -ApiKey KEY -ApiSecret SECRET</code><br/>
                {{ lang._('HA cluster: list both nodes, comma separated (not the CARP address), so both know the users. The key and secret are stored encrypted for the computer (DPAPI). The script installs itself as a scheduled task running as SYSTEM at startup.') }}</li>
            <li>{{ lang._('Audit policy: "Audit Kerberos Authentication Service" and "Audit Logon" (success) must be on for the domain controllers, the default in Active Directory.') }}</li>
            <li>{{ lang._('Remove: bergfried-agent.ps1 -Uninstall. Test without installing: bergfried-agent.ps1 -Test.') }}</li>
        </ol>
        <p class="text-muted">{{ lang._('Use a certificate for the web interface that the domain controllers trust, or add -SkipCertificateCheck (not recommended).') }}</p>
    </div>
</div>
