{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
<style>
    #audit h2 { font-size: 18px; margin-top: 24px; }
    #audit td, #audit th { vertical-align: top; }
    @media print {
        #navigation, header, .page-head, .page-foot, footer, .no-print, .page-content-head { display: none !important; }
        .page-content, .page-content-main, main, body { margin: 0 !important; padding: 0 !important; width: 100% !important; }
        #audit { border: 0; }
        #audit tr { page-break-inside: avoid; }
    }
</style>
<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const when = t => new Date(t * 1000).toLocaleString();
        const day = t => new Date(t * 1000).toLocaleDateString();
        const protections = {
            policies: ["{{ lang._('Rules for applications, users and networks') }}", 'NET.3.2, NET.1.1', '8.20, 8.22', 'a, e'],
            users: ["{{ lang._('Rules by user and group') }}", 'ORP.4', '5.15', 'i'],
            dns: ["{{ lang._('DNS only through the firewall') }}", 'NET.3.2', '8.20, 8.21', 'e'],
            threat: ["{{ lang._('Known attackers are blocked (threat lists)') }}", 'DER.1, OPS.1.1.4', '5.7, 8.7', 'e, g'],
            ips: ["{{ lang._('Attacks are detected and blocked (IPS)') }}", 'DER.1, NET.3.2', '8.16, 8.20', 'b, e'],
            tls: ["{{ lang._('Encrypted traffic is inspected') }}", 'NET.3.2', '8.7, 8.16', 'e'],
            malware: ["{{ lang._('Downloads are scanned for malware') }}", 'OPS.1.1.4', '8.7', 'g'],
            sandbox: ["{{ lang._('Unknown files are tried in a sandbox') }}", 'OPS.1.1.4', '8.7', 'g'],
            web: ["{{ lang._('Web filter') }}", 'NET.3.2', '8.23', 'g'],
            cloud: ["{{ lang._('Use of cloud services is controlled') }}", 'OPS.2.2', '5.23', 'd, e'],
            dlp: ["{{ lang._('Confidential data is stopped in uploads') }}", 'CON.2', '8.12', 'e'],
            waf: ["{{ lang._('Own web sites are protected') }}", 'NET.3.2', '8.20, 8.21', 'e'],
            devices: ["{{ lang._('Devices are known, new ones need an approval') }}", 'NET.1.1, DER.1', '5.9, 8.20', 'i'],
            quarantine: ["{{ lang._('Infected devices are isolated automatically') }}", 'DER.2.1', '5.26', 'b'],
            log: ["{{ lang._('Events are logged and sent to a log server') }}", 'OPS.1.1.5, DER.1', '8.15, 8.16', 'b, f'],
            alarm: ["{{ lang._('Reports and alarms by mail') }}", 'DER.1', '8.16', 'b, f'],
            central: ["{{ lang._('Several firewalls are managed together') }}", 'NET.3.2', '8.9', 'e']
        };
        const layers = {pf: "{{ lang._('Firewall (pf)') }}", dns: 'DNS', sni: "{{ lang._('TLS/QUIC server name') }}", url: "{{ lang._('URL rules') }}", ips: 'IPS (Suricata)', dlp: "{{ lang._('Data in uploads') }}", sandbox: "{{ lang._('Sandbox') }}", cloud: "{{ lang._('Cloud services') }}", waf: "{{ lang._('Web application firewall') }}", dpi: "{{ lang._('Deep packet inspection') }}", av: "{{ lang._('Malware (ClamAV)') }}", quarantine: "{{ lang._('Quarantine') }}", behavior: "{{ lang._('Suspicious behaviour') }}", device: "{{ lang._('New devices') }}", incident: "{{ lang._('Incidents') }}", quota: "{{ lang._('Data volume') }}", endpoint: "{{ lang._('Endpoint health') }}"};
        const states = {on: ['success', "{{ lang._('in use') }}"], partly: ['warning', "{{ lang._('partly') }}"], off: ['muted', "{{ lang._('not in use') }}"], broken: ['danger', "{{ lang._('does not work') }}"]};

        function show() {
            $.get('/api/bergfried/compliance/report/' + $("#audit_days").val()).done(function (x) {
                if (x.error) {
                    $("#audit_head").text(x.error);
                    return;
                }
                $("#audit_head").html('<b>' + esc(x.hostname) + '</b>, ' + day(x.since) + ' – ' + day(x.now) + '<br/>' + "{{ lang._('Created') }} " + when(x.now));
                $("#audit_short").text(x.first_event && x.first_event > x.since + 86400 ? "{{ lang._('The events go back to') }} " + day(x.first_event) + "; {{ lang._('longer periods need a longer retention (Policies: Settings).') }}" : '');
                $("#audit_protections").html(x.protections.map(function (p) {
                    const t = protections[p.id] || [p.id, '', '', ''], s = states[p.state] || states.off;
                    return '<tr><td>' + t[0] + (p.number ? ' <span class="text-muted">(' + p.number + ')</span>' : '') + '</td><td class="text-' + s[0] + '">' + s[1] + '</td><td>' + t[1] + '</td><td>' + t[2] + '</td><td>' + t[3] + '</td></tr>';
                }).join(''));
                $("#audit_numbers").html(Object.keys(layers).filter(k => x.numbers[k]).map(k => '<tr><td>' + layers[k] + '</td><td>' + Number(x.numbers[k].block || 0).toLocaleString() + '</td><td>' +
                    Number((x.numbers[k].alert || 0) + (x.numbers[k].quarantine || 0)).toLocaleString() + '</td></tr>').join(''));
                $("#audit_failures").html(x.failures.map(f => '<tr><td>' + when(f.time) + '</td><td>' + esc(f.detail) + '</td></tr>').join('') || '<tr><td colspan="2">' + "{{ lang._('No failure in this period.') }}" + '</td></tr>');
                $("#audit_changes").html(x.changes.map(c => '<tr><td>' + when(c.time) + '</td><td>' + esc(c.user) + '</td><td>' + esc(c.what) + '</td><td>' + (c.changed || '') + '</td></tr>').join('') ||
                    '<tr><td colspan="4">' + "{{ lang._('No change in this period.') }}" + '</td></tr>');
                $("#audit_more").text(x.changes_total > x.changes.length ? "{{ lang._('only the last 200 are shown, there were') }} " + x.changes_total : '');
                const v = x.vulnerabilities;
                $("#audit_holes").text(v.total ? v.total + " {{ lang._('holes, used by criminals:') }} " + v.exploited + ", {{ lang._('of these not blocked by the intrusion prevention:') }} " + v.open : "{{ lang._('No report of a scanner.') }}");
            });
        }
        $("#audit_days").change(show);
        $("#audit_print").click(() => window.print());
        show();
    });
</script>

<div class="content-box no-print" style="padding: 10px;">
    <div class="form-inline">
        <label for="audit_days">{{ lang._('Period') }}</label>
        <select id="audit_days" class="form-control">
            <option value="7">{{ lang._('last 7 days') }}</option>
            <option value="30" selected>{{ lang._('last 30 days') }}</option>
            <option value="90">{{ lang._('last 90 days') }}</option>
            <option value="365">{{ lang._('last 12 months') }}</option>
        </select>
        <button type="button" class="btn btn-primary" id="audit_print"><i class="fa fa-print fa-fw"></i> {{ lang._('Print or save as PDF') }}</button>
    </div>
</div>
<div class="content-box" id="audit" style="padding: 10px 20px;">
    <h1 style="font-size: 22px;">{{ lang._('Report for an audit') }}</h1>
    <p id="audit_head"></p>
    <p class="text-muted">{{ lang._('What this report is: facts from this firewall that serve as evidence. It is no certificate and does not say that a requirement is met, most of them are also about people, contracts and written rules. The numbers name the requirement a fact usually belongs to.') }}</p>
    <p class="text-warning" id="audit_short"></p>
    <h2>{{ lang._('Protections') }}</h2>
    <table class="table table-condensed"><thead><tr><th>{{ lang._('Protection') }}</th><th>{{ lang._('State') }}</th><th>{{ lang._('BSI IT-Grundschutz') }}</th><th>ISO/IEC 27001:2022, A</th><th>NIS2, Art. 21 (2)</th></tr></thead><tbody id="audit_protections"></tbody></table>
    <h2>{{ lang._('Blocked and reported') }}</h2>
    <table class="table table-condensed"><thead><tr><th>{{ lang._('Kind') }}</th><th>{{ lang._('blocked') }}</th><th>{{ lang._('reported') }}</th></tr></thead><tbody id="audit_numbers"></tbody></table>
    <h2>{{ lang._('Failures of a protection') }}</h2>
    <table class="table table-condensed"><tbody id="audit_failures"></tbody></table>
    <h2>{{ lang._('Known vulnerabilities') }}</h2>
    <p id="audit_holes"></p>
    <h2>{{ lang._('Changes of the settings') }}</h2>
    <table class="table table-condensed"><thead><tr><th>{{ lang._('Time') }}</th><th>{{ lang._('User') }}</th><th>{{ lang._('Page') }}</th><th>{{ lang._('Changed settings') }}</th></tr></thead><tbody id="audit_changes"></tbody></table>
    <p class="text-muted" id="audit_more"></p>
</div>
