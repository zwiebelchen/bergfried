{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #}
<script>
    $(document).ready(function () {
        const esc = s => $('<div/>').text(s ?? '').html().replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        const names = {
            malicious: ['label-danger', "{{ lang._('malware') }}"], clean: ['label-success', "{{ lang._('inconspicuous') }}"], waiting: ['label-default', "{{ lang._('waits') }}"],
            running: ['label-info', "{{ lang._('is examined') }}"], unknown: ['label-warning', "{{ lang._('no score') }}"], error: ['label-warning', "{{ lang._('not examined') }}"]
        };
        let timer = null;

        function updateStatus() {
            clearTimeout(timer);
            ajaxGet('/api/bergfried/sandbox/status', {}, function (data) {
                const label = !data.enabled ? ['label-default', "{{ lang._('disabled') }}"] :
                    data.active ? ['label-success', "{{ lang._('active') }}"] : ['label-danger', "{{ lang._('not active') }}"];
                $("#sandbox_state").attr('class', 'label ' + label[0]).text(label[1]);
                $("#sandbox_problems").html((data.problems || []).map(x => '<li>' + esc(x) + '</li>').join(''));
                $("#sandbox_count").text(Object.keys(names).filter(x => (data.count || {})[x]).map(x => names[x][1] + ': ' + Number(data.count[x])).join(', '));
                $("#sandbox_files tbody").html((data.files || []).map(function (x) {
                    const mark = names[x.state] || ['label-default', x.state];
                    return '<tr><td>' + esc(new Date(x.last * 1000).toLocaleString()) + '</td><td title="' + esc(x.sha256) + '">' + esc(x.name) + '</td><td>' + esc(x.host) + '</td><td>' + esc(x.clients.join(', ')) + '</td><td><span class="label ' +
                        mark[0] + '">' + esc(mark[1]) + '</span> ' + esc(x.family || x.note) + '</td><td>' + (x.score === null || x.score === undefined ? '' : Number(x.score).toFixed(1)) + '</td></tr>';
                }).join('') || '<tr><td colspan="6">' + "{{ lang._('no downloads yet') }}" + '</td></tr>');
                timer = setTimeout(updateStatus, 20000);
            });
        }

        mapDataToFormUI({'frm_sandbox': '/api/bergfried/sandbox/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            updateStatus();
        });
        const save = function () {
            const dfObj = new $.Deferred();
            saveFormToEndpoint('/api/bergfried/sandbox/set', 'frm_sandbox', dfObj.resolve, true, dfObj.reject);
            return dfObj;
        };
        $("#sandboxApply").SimpleActionButton({onPreAction: save, onAction: () => setTimeout(updateStatus, 1500)});
        $("#sandboxTest").on('click', function () {
            save().done(function () {
                $("#sandboxTest").prop('disabled', true);
                ajaxCall('/api/bergfried/sandbox/test', {}, function (data) {
                    const good = data && data.status === 'ok';
                    $("#sandboxTest").prop('disabled', false);
                    $("#sandbox_test").attr('class', good ? 'text-success' : 'text-danger').text(good ? "{{ lang._('The server answers.') }}" : (data && data.message) || "{{ lang._('failed') }}");
                });
            });
        });
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('Runs downloaded programs and documents on a separate computer and watches what they do. This also finds malware that no list knows yet.') }}</p>
    <p><span class="label label-default" id="sandbox_state">...</span> <span id="sandbox_count" class="text-muted"></span></p>
    <ul id="sandbox_problems" class="text-danger"></ul>
</div>
<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formSandbox, 'id': 'frm_sandbox']) }}
</div>
<div class="content-box" style="padding: 10px;">
    <button class="btn btn-primary" id="sandboxApply" data-endpoint="/api/bergfried/sandbox/reconfigure" data-label="{{ lang._('Apply') }}"
            data-error-title="{{ lang._('Error') }}" type="button"></button>
    <button class="btn btn-default" id="sandboxTest" type="button">{{ lang._('Save and test the connection') }}</button> <span id="sandbox_test"></span>
</div>
<div class="content-box" style="padding: 10px;">
    <h2>{{ lang._('Downloads') }}</h2>
    <table class="table table-condensed table-striped" id="sandbox_files">
        <thead><tr><th>{{ lang._('Time') }}</th><th>{{ lang._('File') }}</th><th>{{ lang._('Server') }}</th><th>{{ lang._('Clients') }}</th><th>{{ lang._('Result') }}</th><th>{{ lang._('Score') }}</th></tr></thead>
        <tbody></tbody>
    </table>
</div>
