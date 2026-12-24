{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const day = t => t ? new Date(t * 1000).toLocaleDateString() : '';
        const badge = (kind, text) => '<span class="label label-' + kind + '">' + text + '</span>';
        /* an address of a file is shown as a link only when it is one */
        const link = (url, text) => /^https:\/\//i.test(url || '') ? '<a href="' + esc(url) + '" target="_blank" rel="noopener noreferrer">' + esc(text) + '</a>' : esc(text);
        const accept = x => '<button type="button" class="btn btn-default btn-xs m365_accept" data-id="' + esc(x.id) + '">' + (x.accepted ? "{{ lang._('Not wanted any more') }}" : "{{ lang._('This is wanted') }}") + '</button>';
        const google = '{{ service }}' === 'gworkspace';
        let data = {files: [], apps: []};

        function table() {
            const text = $("#m365_search").val().toLowerCase(), all = $("#m365_all").is(':checked');
            const files = data.files.filter(x => (all || !x.accepted) && (x.name + ' ' + x.place + ' ' + x.by + ' ' + x.links.map(y => y.who).join(' ')).toLowerCase().includes(text));
            $("#m365_files").html(files.slice(0, 300).map(x => '<tr' + (x.accepted ? ' class="text-muted"' : '') + '><td>' + (x.folder ? '<i class="fa fa-folder-o fa-fw"></i> ' : '') + link(x.url, x.name) + '</td><td>' + esc(x.place) + '</td><td>' +
                x.links.map(y => (y.kind === 'anyone' ? badge('danger', "{{ lang._('everybody with the link') }}") : badge('warning', "{{ lang._('from outside') }}") + ' ' + esc(y.who)) +
                    (y.write ? ' ' + badge('danger', "{{ lang._('may change it') }}") : '') + (y.until ? ' <small class="text-muted">{{ lang._('until') }} ' + esc(y.until.slice(0, 10)) + '</small>' : '')).join('<br/>') +
                '</td><td>' + esc(x.by) + '</td><td>' + day(x.first) + '</td><td class="text-right">' + accept(x) + '</td></tr>').join('') || '<tr><td colspan="6">' + "{{ lang._('nothing found') }}" + '</td></tr>');
            $("#m365_more").text(files.length > 300 ? files.length - 300 + " {{ lang._('more, use the search') }}" : '');
            $("#m365_apps").html(data.apps.filter(x => all || !x.accepted).map(x => '<tr' + (x.accepted ? ' class="text-muted"' : '') + '><td>' + esc(x.name) + '</td><td>' +
                (google ? '' : x.own ? "{{ lang._('own application') }}" : x.publisher ? esc(x.publisher) : badge('danger', "{{ lang._('not verified') }}")) + '</td><td>' + esc(x.roles.concat(x.scopes).join(', ')) + '</td><td>' +
                (x.all ? badge('warning', "{{ lang._('all') }}") : x.users) + '</td><td class="text-right">' + accept(Object.assign({}, x, {id: 'app/' + x.id})) + '</td></tr>').join('') || '<tr><td colspan="5">' + "{{ lang._('nothing found') }}" + '</td></tr>');
        }

        function show() {
            $.get('/api/bergfried/{{ service }}/status').done(function (x) {
                data = x;
                $("#m365_off").toggle(!x.enabled || !x.ready);
                $("#m365_on").toggle(!!x.enabled && !!x.ready);
                const open = x.files.filter(y => !y.accepted), count = kind => open.filter(y => y.links.some(z => z.kind === kind)).length;
                $("#m365_sum").html([[count('anyone'), "{{ lang._('files for everybody with the link') }}"], [count('guest'), "{{ lang._('files for people from outside') }}"],
                    [x.apps.filter(y => !y.accepted && !y.own && !y.publisher).length, google ? "{{ lang._('programs with access') }}" : "{{ lang._('programs that are not verified') }}"],
                    [x.places, google ? "{{ lang._('users examined') }}" : "{{ lang._('libraries examined') }}"]]
                    .map(y => '<div class="col-xs-6 col-md-3"><strong style="font-size: 20px;">' + y[0] + '</strong><br/>' + y[1] + '</div>').join(''));
                $("#m365_state").text((x.time ? "{{ lang._('Last run:') }} " + new Date(x.time * 1000).toLocaleString() : "{{ lang._('The first run starts within an hour, or now with the button.') }}") +
                    (x.time && !x.complete ? ". {{ lang._('The first examination is not finished yet, it goes on every hour.') }}" : ''));
                $("#m365_problem").text([x.error].concat(x.notes || []).filter(y => y).join('; '));
                table();
            });
        }
        $("#m365_search").on('input', table);
        $("#m365_all").change(table);
        $("#m365_on").on('click', '.m365_accept', function () {
            $.post('/api/bergfried/{{ service }}/accept', {id: $(this).data('id')}).done(show);
        });
        $("#m365_run").click(() => $.post('/api/bergfried/{{ service }}/run', {}).done(function () {
            $("#m365_state").text("{{ lang._('Started, look again in some minutes.') }}");
        }));
        show();
    });
</script>

<div class="content-box" style="padding: 10px;">
{% if service == 'gworkspace' %}
    <p>{{ lang._('Which files in Google Drive can be opened from outside, and which programs got access to mail and files? The firewall asks Google for it. It only reads and changes nothing: take a link back in Google Drive, a click on the name leads there.') }}</p>
    <p id="m365_off" style="display: none;">{{ lang._('Not set up yet: page Users, tab Settings, Google Workspace.') }} <a href="/ui/bergfried/identity#settings">{{ lang._('Settings') }}</a></p>
{% else %}
    <p>{{ lang._('Which files in SharePoint, Teams and OneDrive can be opened from outside, and which programs may read mail and files? The firewall asks Microsoft 365 for it. It only reads and changes nothing: take a link back in SharePoint, a click on the name leads there.') }}</p>
    <p id="m365_off" style="display: none;">{{ lang._('Not set up yet: page Users, tab Settings, Microsoft Entra ID.') }} <a href="/ui/bergfried/identity#settings">{{ lang._('Settings') }}</a></p>
{% endif %}
</div>
<div id="m365_on" style="display: none;">
    <div class="content-box" style="padding: 10px;">
        <div class="row" id="m365_sum"></div>
        <p class="text-muted" style="margin-top: 10px;"><span id="m365_state"></span> <button type="button" class="btn btn-default btn-xs" id="m365_run">{{ lang._('Run now') }}</button></p>
        <p class="text-danger" id="m365_problem"></p>
        <div class="form-inline"><input type="text" class="form-control" id="m365_search" placeholder="{{ lang._('Search') }}"/>
            <label style="font-weight: normal;"><input type="checkbox" id="m365_all"/> {{ lang._('also show what is wanted') }}</label></div>
    </div>
    <div class="content-box">
        <table class="table table-condensed table-hover"><thead><tr><th>{{ lang._('File') }}</th><th>{{ lang._('Place') }}</th><th>{{ lang._('Who can open it') }}</th><th>{{ lang._('Changed by') }}</th><th>{{ lang._('Found') }}</th><th></th></tr></thead><tbody id="m365_files"></tbody></table>
        <p class="text-muted" id="m365_more" style="padding-left: 10px;"></p>
    </div>
    <div class="content-box">
        <h2 style="font-size: 16px; padding-left: 10px;">{{ lang._('Programs with access to mail, files or the directory') }}</h2>
        <table class="table table-condensed table-hover"><thead><tr><th>{{ lang._('Program') }}</th><th>{{ lang._('Publisher') }}</th><th>{{ lang._('Permissions') }}</th><th>{{ lang._('Users') }}</th><th></th></tr></thead><tbody id="m365_apps"></tbody></table>
    </div>
</div>
