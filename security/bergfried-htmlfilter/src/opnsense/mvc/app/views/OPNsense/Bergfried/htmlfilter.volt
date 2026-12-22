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
        const esc = s => $('<div/>').text(s ?? '').html();

        function updateStatus() {
            ajaxGet('/api/bergfried/htmlfilter/status', {}, function (data) {
                let label = ['label-default', "{{ lang._('disabled') }}"];
                if (data.active) {
                    label = ['label-success', "{{ lang._('active') }}"];
                } else if (data.enabled) {
                    label = ['label-danger', "{{ lang._('not active') }}"];
                }
                $("#html_status").attr('class', 'label ' + label[0]).text(label[1]);
                let html = '';
                (data.problems || []).forEach(p => html += '<div class="text-danger"><i class="fa fa-times-circle fa-fw"></i> ' + esc(p) + '</div>');
                (data.notes || []).forEach(p => html += '<div class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' + esc(p) + '</div>');
                if (data.enabled && data.tls === false) {
                    html += '<a class="btn btn-success" style="margin-top: 5px;" href="/ui/bergfried/tls#setup"><i class="fa fa-magic fa-fw"></i> ' +
                        "{{ lang._('Set up TLS inspection now') }}</a>";
                }
                const stats = data.stats || {};
                if (data.active && stats.started) {
                    html += '<div class="text-muted">' + Number(stats.pages) + " {{ lang._('pages filtered') }}, " +
                        Number(stats.blocked) + " {{ lang._('requests blocked since') }} " +
                        esc(new Date(stats.started * 1000).toLocaleString()) + '</div>';
                }
                const ips = data.inspection || {}, seen = stats.inspection || {};
                if (ips.running) {
                    html += '<div class="text-muted">' + "{{ lang._('Intrusion prevention') }}: " + Number(ips.rules) + " {{ lang._('rules') }}, " +
                        Number(ips.blocking) + " {{ lang._('of them block') }}, " + Number(seen.alerts || 0) + " {{ lang._('alerts') }}, " +
                        Number(seen.blocked || 0) + " {{ lang._('transfers cut') }}</div>";
                }
                $("#html_messages").html(html);
                $("#html_lists").html((data.lists || []).map(x => '<tr><td>' + esc(x.name) + '</td><td>' + Number(x.rules) + '</td><td>' +
                    esc(x.updated) + '</td><td class="text-danger">' + esc(x.error) + '</td></tr>').join(''));
                $("#html_top").html((stats.top_blocked || []).map(x => '<tr><td>' + esc(x[0]) + '</td><td>' + Number(x[1]) + '</td></tr>').join(''));
            });
        }

        mapDataToFormUI({'frm_htmlfilter': '/api/bergfried/htmlfilter/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        updateStatus();

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/htmlfilter/set', 'frm_htmlfilter', function () {
                    dfObj.resolve();
                });
                return dfObj;
            },
            onAction: function () {
                setTimeout(updateStatus, 1500);
            }
        });
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formHtmlfilter, 'id': 'frm_htmlfilter']) }}
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/htmlfilter/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying the HTML filter') }}"
                    type="button"
            ></button>
            &nbsp; {{ lang._('Status') }}: <span id="html_status" class="label label-default"></span>
            <div id="html_messages" style="margin-top: 8px;"></div>
            <br/>
        </div>
    </div>
</section>

<div class="content-box" style="padding: 10px;">
    <div class="row">
        <div class="col-md-7">
            <table class="table table-condensed">
                <thead><tr><th>{{ lang._('List') }}</th><th>{{ lang._('Rules') }}</th><th>{{ lang._('Updated') }}</th><th></th></tr></thead>
                <tbody id="html_lists"></tbody>
            </table>
        </div>
        <div class="col-md-5">
            <table class="table table-condensed">
                <thead><tr><th>{{ lang._('Most blocked servers') }}</th><th></th></tr></thead>
                <tbody id="html_top"></tbody>
            </table>
        </div>
    </div>
</div>
