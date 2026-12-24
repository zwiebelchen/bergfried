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
        let timer = null;

        function updateStatus() {
            clearTimeout(timer);
            ajaxGet('/api/bergfried/waf/status', {}, function (data) {
                const label = !data.enabled ? ['label-default', "{{ lang._('disabled') }}"] :
                    data.active ? ['label-success', "{{ lang._('active') }}"] : ['label-danger', "{{ lang._('not active') }}"];
                $("#waf_state").attr('class', 'label ' + label[0]).text(label[1]);
                $("#waf_problems").html((data.problems || []).map(x => '<li>' + esc(x) + '</li>').join(''));
                $("#waf_sites tbody").html((data.sites || []).map(x => '<tr><td>' + esc(x.name) + '</td><td>' + Number(x.requests) + '</td><td>' +
                    Number(x.attacks) + '</td><td>' + Number(x.blocked) + '</td></tr>').join('') ||
                    '<tr><td colspan="4">' + "{{ lang._('no site yet') }}" + '</td></tr>');
                const rows = $("#waf_hits tbody").empty();
                (data.hits || []).forEach(function (x) {
                    const button = $('<button type="button" class="btn btn-xs btn-default"/>').text("{{ lang._('False alarm') }}")
                        .attr('title', x.entry).on('click', () => allow(x));
                    rows.append($('<tr/>').append($('<td/>').text(x.site), $('<td/>').text(x.rule + ' ' + x.text), $('<td/>').text(x.count),
                        $('<td/>').text(x.paths.join(', ')), $('<td/>').text(x.sources.join(', ')),
                        $('<td/>').text(new Date(x.last * 1000).toLocaleString()), $('<td/>').append(x.uuid ? button : '')));
                });
                if (!rows.children().length) {
                    rows.html('<tr><td colspan="7">' + "{{ lang._('no hits yet') }}" + '</td></tr>');
                }
                $("#waf_redirects").html((data.redirects || []).map(x => '<li><code>' + esc(x) + '</code></li>').join(''));
                $("#waf_signin").toggle((data.redirects || []).length > 0);
                $("#waf_signins tbody").html((data.signins || []).map(x => '<tr><td>' + esc(new Date(x.time * 1000).toLocaleString()) + '</td><td>' + esc(x.site) +
                    '</td><td>' + esc(x.user) + '</td><td>' + esc(x.src) + '</td><td class="' + (x.ok ? '' : 'text-danger') + '">' + esc(x.text) + '</td></tr>').join('') ||
                    '<tr><td colspan="5">' + "{{ lang._('nobody yet') }}" + '</td></tr>');
                timer = setTimeout(updateStatus, 15000);
            });
        }

        function allow(x) {
            BootstrapDialog.confirm({
                title: "{{ lang._('Switch the rule off?') }}",
                message: $('<div/>').text("{{ lang._('This rule will no longer apply to the site. Only do this when the requests were harmless:') }} " + x.site + ', ' + x.entry),
                type: BootstrapDialog.TYPE_WARNING,
                callback: function (yes) {
                    if (yes) {
                        ajaxCall('/api/bergfried/waf/allow/' + x.uuid, {entry: x.entry}, function (data) {
                            if (data.result === 'saved') {
                                $("#grid-sites").bootgrid('reload');
                                $("#waf_changed").show();
                            } else {
                                BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, message: "{{ lang._('The exception could not be saved.') }}"});
                            }
                        });
                    }
                }
            });
        }

        mapDataToFormUI({'frm_waf': '/api/bergfried/waf/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            $("#waf\\.provider").on('change', function () {
                $(".waf_custom").closest('tr').toggle($(this).val() === 'custom');
            }).trigger('change');
            updateStatus();
        });

        $("#grid-sites").UIBootgrid({
            search: '/api/bergfried/waf/searchSite/',
            get: '/api/bergfried/waf/getSite/',
            set: '/api/bergfried/waf/setSite/',
            add: '/api/bergfried/waf/addSite/',
            del: '/api/bergfried/waf/delSite/',
            toggle: '/api/bergfried/waf/toggleSite/'
        });

        $("#wafSignout").SimpleActionButton({onAction: updateStatus});
        $("#wafApply").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/waf/set', 'frm_waf', dfObj.resolve, true, dfObj.reject);
                return dfObj;
            },
            onAction: function (data) {
                if (data.status !== 'ok') {
                    BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, message: $('<div/>').text(data.message || "{{ lang._('failed') }}")});
                }
                $("#waf_changed").hide();
                updateStatus();
            }
        });
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>{{ lang._('Protects your own web servers from attacks out of the internet and, on request, lets only signed in users in. Every request is decrypted here, checked with the OWASP Core Rule Set and then handed to the web server or reverse proxy behind the firewall.') }}</p>
    <p><span class="label label-default" id="waf_state">...</span></p>
    <ul id="waf_problems" class="text-danger"></ul>
</div>
<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': formWaf, 'id': 'frm_waf']) }}
</div>
<div class="content-box" style="padding-top: 10px;">
    <h2 style="padding-left: 10px;">{{ lang._('Web sites') }}</h2>
    {{ partial('layout_partials/base_bootgrid_table', formGridSite + {'command_width': '9em'}) }}
</div>
<div class="content-box" style="padding: 10px;">
    <div class="alert alert-info" id="waf_changed" style="display: none;">{{ lang._('Exceptions were added. Press Apply to use them.') }}</div>
    <button class="btn btn-primary" id="wafApply" data-endpoint="/api/bergfried/waf/reconfigure" data-label="{{ lang._('Apply') }}"
            data-error-title="{{ lang._('Error applying the web application firewall') }}" type="button"></button>
</div>
<div class="content-box" style="padding: 10px; display: none;" id="waf_signin">
    <h2>{{ lang._('Sign-ins') }}</h2>
    <p>{{ lang._('Redirect addresses to register at the provider (in Entra ID: Authentication, platform Web):') }}</p>
    <ul id="waf_redirects"></ul>
    <button class="btn btn-default btn-sm" id="wafSignout" data-endpoint="/api/bergfried/waf/signout" data-label="{{ lang._('End all sign-ins') }}"
            data-error-title="{{ lang._('Error') }}" type="button"></button>
    <table class="table table-condensed table-striped" id="waf_signins">
        <thead><tr><th>{{ lang._('Time') }}</th><th>{{ lang._('Site') }}</th><th>{{ lang._('User') }}</th><th>{{ lang._('Address') }}</th><th>{{ lang._('Result') }}</th></tr></thead>
        <tbody></tbody>
    </table>
</div>
<div class="content-box" style="padding: 10px;">
    <h2>{{ lang._('Requests') }}</h2>
    <table class="table table-condensed table-striped" id="waf_sites">
        <thead><tr><th>{{ lang._('Site') }}</th><th>{{ lang._('Requests') }}</th><th>{{ lang._('Attacks') }}</th><th>{{ lang._('of these blocked') }}</th></tr></thead>
        <tbody></tbody>
    </table>
    <h2>{{ lang._('Hits') }}</h2>
    <table class="table table-condensed table-striped" id="waf_hits">
        <thead><tr><th>{{ lang._('Site') }}</th><th>{{ lang._('Rule') }}</th><th>{{ lang._('Count') }}</th><th>{{ lang._('Paths') }}</th>
            <th>{{ lang._('Sources') }}</th><th>{{ lang._('Last') }}</th><th></th></tr></thead>
        <tbody></tbody>
    </table>
</div>
{{ partial("layout_partials/base_dialog", ['fields': formDialogSite, 'id': formGridSite['edit_dialog_id'], 'label': lang._('Edit web site')]) }}
