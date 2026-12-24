{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const when = t => new Date(t * 1000).toLocaleString();

        function changes(from, to, title, footer) {
            $.get('/api/bergfried/history/diff/' + from + '/' + to).done(function (data) {
                const lines = data.diff || [];
                BootstrapDialog.show({title: title, size: BootstrapDialog.SIZE_WIDE, message: data.error ? esc(data.error) : lines.length ?
                    '<pre style="max-height: 60vh; overflow: auto;">' + lines.map(x => '<span class="' + (x[0] === '+' ? 'text-success' : 'text-danger') + '">' + esc(x) + '</span>').join('\n') + '</pre>' :
                    "{{ lang._('no difference') }}", buttons: footer || []});
            });
        }

        function restore(version, dialog) {
            dialog.setClosable(false);
            dialog.enableButtons(false);
            dialog.setMessage('<i class="fa fa-spinner fa-pulse"></i> ' + "{{ lang._('The settings are applied, this takes up to some minutes.') }}");
            $.ajax({url: '/api/bergfried/history/restore/' + version, type: 'POST', dataType: 'json', timeout: 900000}).always(function (data) {
                dialog.setClosable(true);
                dialog.enableButtons(true);
                const problems = ((data && data.problems) || []).map(esc).join('<br/>');
                dialog.setMessage(data && data.status === 'ok' ? "{{ lang._('Done.') }}" + (problems ? '<br/><span class="text-danger">' + problems + '</span>' : '') :
                    '<span class="text-danger">' + "{{ lang._('Nothing was changed.') }}" + '<br/>' + problems + '</span>');
                dialog.setButtons([]);
                show();
            });
        }

        function show() {
            $.get('/api/bergfried/history/list').done(function (data) {
                const rows = $("#history tbody").empty();
                (data.versions || []).forEach(function (x, i) {
                    const buttons = $('<td class="text-right"/>').append(
                        $('<button type="button" class="btn btn-xs btn-default"/>').text("{{ lang._('What was changed') }}").on('click', () => changes('before', x.id, x.id + ', ' + when(x.time) + ', ' + x.user)));
                    if (i > 0) {
                        buttons.append(' ', $('<button type="button" class="btn btn-xs btn-default"/>').text("{{ lang._('Go back') }}").on('click', () =>
                            changes(data.versions[0].id, x.id, "{{ lang._('These settings will change:') }} " + x.id, [
                                {label: "{{ lang._('Cancel') }}", action: dialog => dialog.close()},
                                {label: "{{ lang._('Go back to this version') }}", cssClass: 'btn-danger', action: dialog => restore(x.id, dialog)}])));
                    }
                    rows.append($('<tr/>').append($('<td/>').text(x.id), $('<td/>').text(when(x.time)), $('<td/>').text(x.user), $('<td/>').text(x.what), $('<td/>').text(x.changed || ''), buttons));
                });
                $("#history_empty").toggle(!(data.versions || []).length);
            });
        }
        show();
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('Every change of the settings of Bergfried is a version, whoever made it and however. Going back only changes Bergfried: interfaces, firewall rules and users of OPNsense stay as they are now.') }}</p>
    <table class="table table-condensed table-striped" id="history">
        <thead><tr><th>{{ lang._('Version') }}</th><th>{{ lang._('Time') }}</th><th>{{ lang._('User') }}</th><th>{{ lang._('Page') }}</th><th>{{ lang._('Changed settings') }}</th><th></th></tr></thead>
        <tbody></tbody>
    </table>
    <p class="text-muted" id="history_empty" style="display: none;">{{ lang._('No version yet, the first one is stored within a minute.') }}</p>
</div>
