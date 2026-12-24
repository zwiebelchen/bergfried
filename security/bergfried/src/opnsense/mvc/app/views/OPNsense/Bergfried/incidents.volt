{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const kinds = {
            control: "{{ lang._('contact to a known malicious server') }}",
            phishing: "{{ lang._('probably a fake sign-in page') }}",
            link: "{{ lang._('opened a known malicious address') }}",
            malware: "{{ lang._('malware in a download') }}",
            infected: "{{ lang._('traffic of malware') }}",
            endpoint: "{{ lang._('reported by the computer') }}",
            beacon: "{{ lang._('even contacts to an unknown server') }}",
            tunnel: "{{ lang._('data hidden in DNS') }}",
            names: "{{ lang._('searches for domains that do not exist') }}",
            data: "{{ lang._('protected data in an upload') }}",
            attacks: "{{ lang._('attacks others') }}",
            attacked: "{{ lang._('attack that was not stopped') }}",
            quarantine: "{{ lang._('isolated') }}",
            release: "{{ lang._('released') }}"
        };
        const levels = {high: ['danger', "{{ lang._('serious') }}"], medium: ['warning', "{{ lang._('look at it') }}"], low: ['default', "{{ lang._('watch') }}"]};
        const states = {open: "{{ lang._('open') }}", solved: "{{ lang._('solved') }}", 'false': "{{ lang._('false alarm') }}"};
        const label = (kind, text) => '<span class="label label-' + kind + '">' + text + '</span>';
        const time = t => new Date(t * 1000).toLocaleString();
        const opened = new Set();

        function details(x) {
            const buttons = x.status === 'open' ?
                '<input type="text" class="form-control inc_note" maxlength="200" placeholder="{{ lang._('Note') }}" style="display: inline-block; width: 20em;"/> ' +
                '<button type="button" class="btn btn-default btn-sm inc_close" data-status="solved"><i class="fa fa-check fa-fw"></i> {{ lang._('Solved') }}</button> ' +
                '<button type="button" class="btn btn-default btn-sm inc_close" data-status="false" title="{{ lang._('The same signs of this device do not count for 90 days.') }}"><i class="fa fa-bell-slash-o fa-fw"></i> {{ lang._('False alarm') }}</button> ' :
                '<button type="button" class="btn btn-default btn-sm inc_close" data-status="open"><i class="fa fa-undo fa-fw"></i> {{ lang._('Open again') }}</button> ';
            return (x.note ? '<p><em>' + esc(x.note) + '</em></p>' : '') +
                '<table class="table table-condensed" style="margin: 0;"><tbody>' + x.timeline.map(e =>
                    '<tr><td style="white-space: nowrap; width: 12em;">' + esc(time(e.time)) + '</td><td style="width: 18em;">' + esc(kinds[e.kind] || e.kind) +
                    (e.count > 1 ? ' <span class="badge">' + e.count + '</span>' : '') + '</td><td style="width: 6em;" class="' + (e.action === 'block' ? 'text-success' : 'text-danger') + '">' +
                    (e.action === 'block' ? "{{ lang._('blocked') }}" : e.action === 'alert' ? "{{ lang._('reported') }}" : '') + '</td><td style="word-break: break-word;">' +
                    esc([e.dst, e.detail].filter(y => y).join(' - ')) + '</td></tr>').join('') +
                '</tbody></table><p style="margin-top: 10px;" data-id="' + x.id + '">' + buttons +
                '<a class="btn btn-default btn-sm" href="/ui/bergfried/events"><i class="fa fa-list fa-fw"></i> {{ lang._('All events') }}</a> ' +
                '<a class="btn btn-default btn-sm" href="/ui/bergfried/#threat"><i class="fa fa-ban fa-fw"></i> {{ lang._('Quarantine') }}</a></p>';
        }

        function show() {
            $.get('/api/bergfried/incidents/list').done(function (data) {
                const all = data.rows || [];
                const rows = all.filter(x => $("#inc_all").prop('checked') || x.status === 'open');
                $("#inc_empty").toggle(!rows.length);
                $("#inc_rows").html(rows.map(function (x) {
                    const open = opened.has(x.id);
                    return '<tr class="inc_row" data-id="' + x.id + '" style="cursor: pointer;"><td><i class="fa fa-chevron-' + (open ? 'down' : 'right') + ' fa-fw"></i> ' + label(levels[x.level][0], x.risk) + ' ' + levels[x.level][1] +
                        '</td><td>' + esc(x.name || x.addresses[x.addresses.length - 1]) + (x.name ? '<br/><small class="text-muted">' + esc(x.addresses[x.addresses.length - 1]) + '</small>' : '') +
                        '</td><td>' + esc(x.user) + '</td><td>' + x.kinds.map(k => label('info', esc(kinds[k.kind] || k.kind))).join(' ') +
                        '</td><td>' + esc(time(x.first)) + '</td><td>' + esc(time(x.last)) + '</td><td>' + states[x.status] + '</td></tr>' +
                        '<tr class="inc_more" data-id="' + x.id + '"' + (open ? '' : ' style="display: none;"') + '><td colspan="7">' + details(x) + '</td></tr>';
                }).join(''));
            });
        }
        $("#inc_rows").on('click', '.inc_row', function () {
            const id = $(this).data('id');
            opened.has(id) ? opened.delete(id) : opened.add(id);
            $(this).find('.fa-chevron-right, .fa-chevron-down').toggleClass('fa-chevron-right fa-chevron-down');
            $('.inc_more[data-id="' + id + '"]').toggle();
        }).on('click', '.inc_close', function () {
            const box = $(this).parent();
            $.post('/api/bergfried/incidents/close', {id: box.data('id'), status: $(this).data('status').toString(), note: box.find('.inc_note').val() || ''}).done(show);
        });
        $("#inc_all").change(show);
        show();
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('One entry per device: Bergfried puts together what the protections saw within a day. Different signs raise the risk, repeats hardly do, and what was blocked counts less than what was only reported. The risk goes from 0 to 100, from 70 on it is serious.') }}</p>
    <label style="font-weight: normal;"><input type="checkbox" id="inc_all"/> {{ lang._('Show closed ones as well') }}</label>
</div>
<div class="content-box">
    <table class="table table-condensed table-hover">
        <thead><tr><th>{{ lang._('Risk') }}</th><th>{{ lang._('Device') }}</th><th>{{ lang._('User') }}</th><th>{{ lang._('Signs') }}</th><th>{{ lang._('First') }}</th><th>{{ lang._('Last') }}</th><th>{{ lang._('Status') }}</th></tr></thead>
        <tbody id="inc_rows"></tbody>
    </table>
    <p class="text-muted" id="inc_empty" style="padding: 10px; display: none;">{{ lang._('Nothing suspicious in the last 30 days.') }}</p>
</div>
