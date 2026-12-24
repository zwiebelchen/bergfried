{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const states = {compromised: ['danger', "{{ lang._('reported an attack') }}"], attention: ['warning', "{{ lang._('needs attention') }}"], missing: ['default', "{{ lang._('agent does not answer') }}"], healthy: ['success', "{{ lang._('healthy') }}"]};

        function show() {
            $.get('/api/bergfried/endpoints/status').done(function (x) {
                $("#ep_off").toggle(!x.enabled);
                $("#ep_on").toggle(!!x.enabled);
                const rows = x.computers || [];
                $("#ep_sum").html(Object.keys(states).map(k => '<div class="col-xs-6 col-md-3"><strong style="font-size: 20px;">' + rows.filter(y => y.state === k).length + '</strong><br/>' + states[k][1] + '</div>').join(''));
                $("#ep_time").text(x.updated ? "{{ lang._('State from') }} " + new Date(x.updated * 1000).toLocaleString() : "{{ lang._('No answer yet, the first question is asked within five minutes.') }}");
                $("#ep_problem").text([x.error].concat(x.notes || []).filter(y => y).join('; '));
                $("#ep_hint").toggle(!x.followed);
                $("#ep_rows").html(rows.map(y => '<tr><td>' + esc(y.name) + '</td><td>' + esc(y.address) + '</td><td>' + esc(y.system) + '</td><td><span class="label label-' + states[y.state][0] + '">' + states[y.state][1] + '</span></td><td>' +
                    y.reasons.map(esc).join('<br/>') + '</td><td>' + (y.holes === null ? '-' : y.holes) + '</td><td>' + (y.score === null ? '-' : y.score) + '</td></tr>').join('') || '<tr><td colspan="7">' + "{{ lang._('no computer') }}" + '</td></tr>');
            });
        }
        $("#ep_run").click(function () {
            const button = $(this).prop('disabled', true);
            $.post('/api/bergfried/endpoints/run', {}).always(() => setTimeout(function () {
                button.prop('disabled', false);
                show();
            }, 4000));
        });
        $("#ep_test").click(function () {
            $("#ep_answer").attr('class', 'text-muted').text('...');
            $.post('/api/bergfried/endpoints/test', {}).done(x => $("#ep_answer").attr('class', x.status === 'ok' ? 'text-success' : 'text-danger').text(x.status === 'ok' ? "{{ lang._('Wazuh answers.') }}" : x.message || x.status));
        });
        show();
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('How are the computers in the network? Wazuh (open source) watches them with an agent, the firewall uses the result: a computer that reported an attack can lose its access by itself, and important servers can be open to healthy computers only.') }}</p>
    <p id="ep_off" style="display: none;">{{ lang._('Not set up yet: page Users, tab Settings, Endpoint health (Wazuh).') }} <a href="/ui/bergfried/identity#settings">{{ lang._('Settings') }}</a></p>
</div>
<div id="ep_on" style="display: none;">
    <div class="content-box" style="padding: 10px;">
        <div class="row" id="ep_sum"></div>
        <p style="margin-top: 10px;"><span class="text-muted" id="ep_time"></span> <button type="button" class="btn btn-default btn-xs" id="ep_run">{{ lang._('Ask now') }}</button>
            <button type="button" class="btn btn-default btn-xs" id="ep_test">{{ lang._('Test the connection') }}</button> <span id="ep_answer"></span></p>
        <p class="text-danger" id="ep_problem"></p>
        <p id="ep_hint" style="display: none;">{{ lang._('No policy uses the state yet. Examples: a security policy for device:*compromised that blocks everything, or the quarantine (Policies: Threat protection) with "Computer that reported an attack to Wazuh".') }} <a href="/ui/bergfried/">{{ lang._('Policies') }}</a></p>
    </div>
    <div class="content-box">
        <table class="table table-condensed table-hover"><thead><tr><th>{{ lang._('Computer') }}</th><th>{{ lang._('Address') }}</th><th>{{ lang._('System') }}</th><th>{{ lang._('State') }}</th><th>{{ lang._('Reason') }}</th><th>{{ lang._('Critical holes') }}</th><th>{{ lang._('Safety of the settings') }}</th></tr></thead><tbody id="ep_rows"></tbody></table>
    </div>
</div>
