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

        function updateStatus() {
            ajaxGet('/api/bergfried/yara/status', {}, function (data) {
                let label = ['label-default', "{{ lang._('disabled') }}"];
                if (data.enabled) {
                    label = data.active ? ['label-success', "{{ lang._('active') }}"] : ['label-danger', "{{ lang._('not active') }}"];
                }
                $("#yara_status").attr('class', 'label ' + label[0]).text(label[1]);
                let html = '';
                (data.problems || []).forEach(p => html += '<div class="text-danger"><i class="fa fa-times-circle fa-fw"></i> ' + esc(p) + '</div>');
                (data.notes || []).forEach(p => html += '<div class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' + esc(p) + '</div>');
                if (data.enabled && (data.problems || []).length) {
                    html += '<a class="btn btn-success" style="margin: 5px 0;" href="/ui/bergfried/tls#setup"><i class="fa fa-magic fa-fw"></i> ' +
                        "{{ lang._('Set up the malware scan now') }}</a>";
                }
                const pub = data.public || {};
                if (data.enabled) {
                    html += '<div class="text-muted">' + Number(data.own) + " {{ lang._('own rules') }}" + (pub.rules !== undefined ? ', ' +
                        Number(pub.rules) + " {{ lang._('from the collection; left out') }}: " + Number(pub.unsupported) + " {{ lang._('not supported by ClamAV') }}, " +
                        Number(pub.unlicensed) + " {{ lang._('without a license') }}, " + (pub.false_positives || []).length +
                        " {{ lang._('false alarms') }}" : '') + '</div>';
                }
                const known = data.hashes || {};
                (known.notes || []).forEach(p => html += '<div class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' + esc(p) + '</div>');
                if (known.enabled) {
                    html += '<div class="text-muted">' + Number(known.count) + " {{ lang._('checksums of known malware') }}, " + Number(known.good) + " {{ lang._('of harmless files') }}" + '</div>';
                }
                $("#yara_hashes").html((known.sources || []).map(x => '<tr><td><a href="' + esc(x.home) + '" target="_blank" rel="noopener noreferrer">' + esc(x.name) + '</a></td><td>' + esc(x.license) + '</td><td>' +
                    Number(x.count) + '</td><td>' + (x.updated ? esc(new Date(x.updated * 1000).toLocaleString()) : '') + '</td><td class="text-danger">' + esc(x.error) + '</td></tr>').join(''));
                $("#yara_hashes_box").toggle((known.sources || []).length > 0);
                $("#yara_messages").html(html);
                $("#yara_sources").html((pub.sources || []).map(x => '<tr><td>' + esc(x.name) + '</td><td>' + esc(x.license) + '</td><td>' +
                    Number(x.rules) + '</td></tr>').join(''));
                $("#yara_sources_box").toggle((pub.sources || []).length > 0);
            });
        }

        mapDataToFormUI({'frm_yara': '/api/bergfried/yara/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        $('[id="yara.rules"]').css({'font-family': 'monospace', 'width': '100%', 'max-width': '900px'});
        updateStatus();

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/yara/set', 'frm_yara', dfObj.resolve, true, dfObj.reject);
                return dfObj;
            },
            onAction: function () {
                updateStatus();
            }
        });
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formYara, 'id': 'frm_yara']) }}
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/yara/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('YARA rules') }}"
                    type="button"
            ></button>
            &nbsp; {{ lang._('Status') }}: <span id="yara_status" class="label label-default"></span>
            <div id="yara_messages" style="margin-top: 8px;"></div>
            <br/>
        </div>
    </div>
</section>

<div class="content-box" id="yara_hashes_box" style="padding: 10px; display: none;">
    <h3 style="font-size: 16px;">{{ lang._('Known files') }}</h3>
    <table class="table table-condensed">
        <thead><tr><th>{{ lang._('Source') }}</th><th>{{ lang._('License') }}</th><th>{{ lang._('Checksums') }}</th><th>{{ lang._('Updated') }}</th><th></th></tr></thead>
        <tbody id="yara_hashes"></tbody>
    </table>
</div>

<div class="content-box" id="yara_sources_box" style="padding: 10px; display: none;">
    <h3 style="font-size: 16px;">{{ lang._('Sources of the collection') }}</h3>
    <table class="table table-condensed">
        <thead><tr><th>{{ lang._('Source') }}</th><th>{{ lang._('License') }}</th><th>{{ lang._('Rules') }}</th></tr></thead>
        <tbody id="yara_sources"></tbody>
    </table>
</div>
