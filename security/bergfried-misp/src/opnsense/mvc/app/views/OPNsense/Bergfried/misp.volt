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
            ajaxGet('/api/bergfried/misp/status', {}, function (data) {
                let label = ['label-default', "{{ lang._('disabled') }}"];
                if (data.enabled) {
                    label = data.error ? ['label-danger', "{{ lang._('error') }}"] : ['label-success', "{{ lang._('active') }}"];
                }
                $("#misp_status").attr('class', 'label ' + label[0]).text(label[1]);
                let html = data.enabled && data.error ? '<div class="text-danger"><i class="fa fa-times-circle fa-fw"></i> ' + esc(data.error) + '</div>' : '';
                if (data.enabled && data.last_success) {
                    const counts = data.counts || {};
                    html += '<div class="text-muted">' + Number(counts.ip || 0) + " {{ lang._('addresses') }}, " + Number(counts.domain || 0) +
                        " {{ lang._('domains') }}, " + Number(counts.hash || 0) + " {{ lang._('file hashes') }} (" +
                        esc(new Date(data.last_success * 1000).toLocaleString()) + ')</div>';
                }
                if (data.enabled && !data.protection) {
                    html += '<div class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' +
                        "{{ lang._('Threat protection is off: only own policies with a MISP selection block.') }}</div>";
                }
                if (data.enabled && !data.clamav && (data.counts || {}).hash) {
                    html += '<div class="text-warning"><i class="fa fa-exclamation-triangle fa-fw"></i> ' +
                        "{{ lang._('File hashes need os-clamav.') }}</div>";
                }
                if (data.enabled && data.sightings) {
                    html += data.sightings.error ?
                        '<div class="text-danger"><i class="fa fa-times-circle fa-fw"></i> ' + "{{ lang._('Sightings') }}: " + esc(data.sightings.error) + '</div>' :
                        '<div class="text-muted">' + Number(data.sightings.sent || 0) + " {{ lang._('sightings reported') }}" +
                        (data.sightings.last_sent ? ' (' + esc(new Date(data.sightings.last_sent * 1000).toLocaleString()) + ')' : '') + '</div>';
                }
                $("#misp_messages").html(html);
            });
        }

        mapDataToFormUI({'frm_misp': '/api/bergfried/misp/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        updateStatus();

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/misp/set', 'frm_misp', function () {
                    dfObj.resolve();
                });
                return dfObj;
            },
            onAction: function () {
                updateStatus();
            }
        });
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formMisp, 'id': 'frm_misp']) }}
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/misp/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('MISP') }}"
                    type="button"
            ></button>
            &nbsp; {{ lang._('Status') }}: <span id="misp_status" class="label label-default"></span>
            <div id="misp_messages" style="margin-top: 8px;"></div>
            <br/>
        </div>
    </div>
</section>
