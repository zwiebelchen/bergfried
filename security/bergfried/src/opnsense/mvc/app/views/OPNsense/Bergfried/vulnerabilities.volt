{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const cover = {
            block: ['success', "{{ lang._('blocked by the intrusion prevention') }}"],
            alert: ['warning', "{{ lang._('attacks are only reported') }}"],
            available: ['danger', "{{ lang._('a rule exists, but is not active here') }}"],
            none: ['default', "{{ lang._('no rule known') }}"]
        };
        const day = t => t ? new Date(t * 1000).toLocaleDateString() : '-';
        const badge = (kind, text) => '<span class="label label-' + kind + '">' + text + '</span>';
        const colour = x => x >= 9 ? 'danger' : x >= 7 ? 'warning' : 'default';

        function show() {
            $.get('/api/bergfried/vulnerabilities/list').done(function (data) {
                const hosts = data.hosts || [];
                $("#vuln_empty").toggle(!hosts.length);
                $("#vuln_have").toggle(hosts.length > 0);
                const all = [].concat(...hosts.map(x => x.findings));
                const sum = (test) => all.filter(test).length;
                $("#vuln_sum").html([
                    ["{{ lang._('Devices') }}", hosts.length], ["{{ lang._('Holes') }}", all.length],
                    ["{{ lang._('used by criminals') }}", sum(x => x.exploited.length)],
                    ["{{ lang._('of these not blocked') }}", sum(x => x.exploited.length && x.cover !== 'block')],
                    ["{{ lang._('a rule could be switched on') }}", sum(x => x.cover === 'available')]
                ].map(x => '<div class="col-xs-6 col-md-2"><strong style="font-size: 20px;">' + x[1] + '</strong><br/>' + x[0] + '</div>').join(''));
                $("#vuln_hosts").html(hosts.map(function (h, i) {
                    return '<tr class="vuln_host" data-i="' + i + '" style="cursor: pointer;"><td><i class="fa fa-chevron-right fa-fw"></i> ' + esc(h.name || h.address) + '</td><td>' + esc(h.address) + '</td><td>' +
                        (h.exploited ? badge('danger', h.exploited) : '0') + '</td><td>' + badge(colour(h.worst), h.worst.toFixed(1)) + '</td><td>' + h.findings.length + '</td><td>' + day(h.time) +
                        '</td><td class="text-right"><button type="button" class="btn btn-default btn-xs vuln_forget" data-address="' + esc(h.scanned) + '" title="{{ lang._('Forget this device') }}"><i class="fa fa-trash-o"></i></button></td></tr>' +
                        '<tr class="vuln_more" data-i="' + i + '" style="display: none;"><td colspan="7"><table class="table table-condensed" style="margin: 0;"><tbody>' + h.findings.map(x =>
                            '<tr><td style="width: 4em;">' + badge(colour(x.severity), x.severity.toFixed(1)) + '</td><td>' + esc(x.title) + (x.port ? ' <span class="text-muted">' + esc(x.port) + '</span>' : '') +
                            (x.solution ? '<br/><small class="text-muted">' + esc(x.solution) + '</small>' : '') + '</td><td>' +
                            x.cves.slice(0, 6).map(c => '<a href="https://nvd.nist.gov/vuln/detail/' + esc(c) + '" target="_blank" rel="noopener noreferrer">' + esc(c) + '</a>').join(', ') + (x.cves.length > 6 ? ' …' : '') + '</td><td>' +
                            (x.exploited.length ? badge('danger', x.ransomware ? "{{ lang._('used for extortion (ransomware)') }}" : "{{ lang._('used by criminals') }}") : '') + '</td><td>' +
                            (x.cves.length ? badge(cover[x.cover][0], cover[x.cover][1]) : '') + '</td></tr>').join('') +
                        '</tbody></table></td></tr>';
                }).join(''));
                const kev = data.kev || {};
                $("#vuln_kev").text(kev.count ? "{{ lang._('Catalogue of the holes used by criminals (CISA):') }} " + kev.count + ', ' + day(kev.time) : '');
                $("#vuln_kev_error").text(!kev.count && kev.error ? "{{ lang._('The catalogue of the holes used by criminals could not be loaded:') }} " + kev.error : '');
            });
        }
        $("#vuln_hosts").on('click', '.vuln_host', function () {
            $(this).find('.fa-chevron-right, .fa-chevron-down').toggleClass('fa-chevron-right fa-chevron-down');
            $('.vuln_more[data-i="' + $(this).data('i') + '"]').toggle();
        }).on('click', '.vuln_forget', function (event) {
            event.stopPropagation();
            $.post('/api/bergfried/vulnerabilities/forget', {address: $(this).data('address')}).done(show);
        });
        $("#vuln_file").change(function () {
            const file = this.files[0];
            if (!file) {
                return;
            }
            const note = (kind, text) => $("#vuln_note").attr('class', 'text-' + kind).text(text);
            note('muted', "{{ lang._('Reading the report ...') }}");
            $.ajax({url: '/api/bergfried/vulnerabilities/import', type: 'POST', data: file, processData: false, contentType: 'application/octet-stream', dataType: 'json', timeout: 300000})
                .done(function (x) {
                    if (x.status === 'ok') {
                        note('success', "{{ lang._('Devices in the report:') }} " + x.devices + ", {{ lang._('holes:') }} " + x.findings);
                    } else {
                        note('danger', x.message || x.status);
                    }
                    show();
                }).fail(x => note('danger', "{{ lang._('The report was not accepted.') }} " + x.status));
            this.value = '';
        });
        $("#vuln_pick").click(() => $("#vuln_file").click());
        show();
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('Upload the report of a scanner: XML of Greenbone (OpenVAS), or CSV with the columns IP and CVE. Bergfried shows which holes criminals really use, and whether the intrusion prevention blocks attacks on them. A block bridges the time until the update, it does not replace it.') }}</p>
    <input type="file" id="vuln_file" accept=".xml,.csv,.txt" style="display: none;"/>
    <button type="button" class="btn btn-primary" id="vuln_pick"><i class="fa fa-upload fa-fw"></i> {{ lang._('Upload a report') }}</button>
    <span id="vuln_note"></span>
</div>
<div class="content-box" style="padding: 10px;" id="vuln_empty"><p class="text-muted">{{ lang._('No report yet.') }}</p></div>
<div id="vuln_have" style="display: none;">
    <div class="content-box" style="padding: 10px;">
        <div class="row" id="vuln_sum"></div>
        <p class="text-muted" id="vuln_kev" style="margin-top: 10px;"></p>
        <p class="text-danger" id="vuln_kev_error"></p>
        <p>{{ lang._('To switch the rules on: a security policy for this device with the intrusion prevention "Virtual patching", mode "Protect".') }} <a href="/ui/bergfried/">{{ lang._('Policies') }}</a></p>
    </div>
    <div class="content-box">
        <table class="table table-condensed table-hover">
            <thead><tr><th>{{ lang._('Device') }}</th><th>{{ lang._('Address') }}</th><th>{{ lang._('used by criminals') }}</th><th>{{ lang._('Worst') }}</th><th>{{ lang._('Holes') }}</th><th>{{ lang._('Report from') }}</th><th></th></tr></thead>
            <tbody id="vuln_hosts"></tbody>
        </table>
    </div>
</div>
