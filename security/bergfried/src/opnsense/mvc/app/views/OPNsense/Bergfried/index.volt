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
        $("#grid-policies").UIBootgrid({
            search: '/api/bergfried/policy/search_policy',
            get: '/api/bergfried/policy/get_policy/',
            set: '/api/bergfried/policy/set_policy/',
            add: '/api/bergfried/policy/add_policy/',
            del: '/api/bergfried/policy/del_policy/',
            toggle: '/api/bergfried/policy/toggle_policy/',
            options: {
                formatters: {
                    action: function (column, row) {
                        const icons = {
                            'Block': 'fa-times text-danger',
                            'Reject': 'fa-times-circle text-danger',
                            'Pass': 'fa-play text-success'
                        };
                        return '<i class="fa fa-fw ' + (icons[row.action] ?? 'fa-question') + '"></i> ' + row.action;
                    },
                    warnings: function (column, row) {
                        if (!row.warnings) {
                            return row.entries;
                        }
                        return row.entries + ' <i class="fa fa-fw fa-exclamation-triangle text-warning" ' +
                            'data-toggle="tooltip" title="' + $('<div/>').text(row.warnings).html() + '"></i>';
                    }
                }
            }
        });

        $("#grid-objects").UIBootgrid({
            search: '/api/bergfried/policy/search_object',
            get: '/api/bergfried/policy/get_object/',
            set: '/api/bergfried/policy/set_object/',
            add: '/api/bergfried/policy/add_object/',
            del: '/api/bergfried/policy/del_object/',
            toggle: '/api/bergfried/policy/toggle_object/'
        });

        mapDataToFormUI({'frm_settings': '/api/bergfried/settings/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });

        function updateStatus() {
            ajaxGet('/api/bergfried/service/status', {}, function (data) {
                if (data && data.compiled) {
                    $("#bergfried_status").text(
                        "{{ lang._('Last applied') }}: " + data.compiled + " — " +
                        data.active + " {{ lang._('active policies') }}, " +
                        data.entries + " {{ lang._('table entries') }}"
                    );
                } else {
                    $("#bergfried_status").text("{{ lang._('Not applied yet') }}");
                }
            });
        }
        updateStatus();

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/bergfried/settings/set', 'frm_settings', function () {
                    dfObj.resolve();
                });
                return dfObj;
            },
            onAction: function (data, status) {
                updateStatus();
                $("#grid-policies").bootgrid('reload');
            }
        });

        /* keep the active tab when reloading the page */
        if (window.location.hash !== "") {
            $('a[href="' + window.location.hash + '"]').click();
        }
        $('.nav-tabs a').on('shown.bs.tab', function (e) {
            history.pushState(null, null, e.target.hash);
        });
    });
</script>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#policies">{{ lang._('Policies') }}</a></li>
    <li><a data-toggle="tab" href="#objects">{{ lang._('Objects') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="policies" class="tab-pane fade in active">
        <table id="grid-policies" class="table table-condensed table-hover table-striped table-responsive"
               data-editDialog="DialogPolicy" data-editAlert="bergfriedChangeMessage">
            <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                <th data-column-id="sequence" data-width="6em" data-type="numeric">{{ lang._('Sequence') }}</th>
                <th data-column-id="action" data-width="7em" data-type="string" data-formatter="action">{{ lang._('Action') }}</th>
                <th data-column-id="traffic" data-type="string">{{ lang._('Traffic') }}</th>
                <th data-column-id="interfaces" data-type="string">{{ lang._('Interfaces') }}</th>
                <th data-column-id="network" data-type="string">{{ lang._('Local network') }}</th>
                <th data-column-id="selectors" data-type="string">{{ lang._('Selection') }}</th>
                <th data-column-id="entries" data-width="7em" data-type="string" data-formatter="warnings" data-sortable="false">{{ lang._('Entries') }}</th>
                <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
            <tr>
                <td></td>
                <td>
                    <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                    <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                </td>
            </tr>
            </tfoot>
        </table>
    </div>
    <div id="objects" class="tab-pane fade in">
        <table id="grid-objects" class="table table-condensed table-hover table-striped table-responsive"
               data-editDialog="DialogObject" data-editAlert="bergfriedChangeMessage">
            <thead>
            <tr>
                <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                <th data-column-id="name" data-type="string">{{ lang._('Name') }}</th>
                <th data-column-id="category" data-type="string">{{ lang._('Category') }}</th>
                <th data-column-id="networks" data-type="string">{{ lang._('Networks') }}</th>
                <th data-column-id="domains" data-type="string">{{ lang._('Domains') }}</th>
                <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
            <tr>
                <td></td>
                <td>
                    <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                    <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                </td>
            </tr>
            </tfoot>
        </table>
    </div>
    <div id="settings" class="tab-pane fade in">
        {{ partial("layout_partials/base_form", ['fields': formSettings, 'id': 'frm_settings']) }}
    </div>
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <div id="bergfriedChangeMessage" class="alert alert-info" style="display: none" role="alert">
                {{ lang._('After changing settings, please remember to apply them with the button below') }}
            </div>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/bergfried/service/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying Bergfried policies') }}"
                    type="button"
            ></button>
            <span id="bergfried_status" class="text-muted" style="margin-left: 1em;"></span>
            <br/><br/>
        </div>
    </div>
</section>

{{ partial("layout_partials/base_dialog", ['fields': formDialogPolicy, 'id': 'DialogPolicy', 'label': lang._('Edit policy')]) }}
{{ partial("layout_partials/base_dialog", ['fields': formDialogObject, 'id': 'DialogObject', 'label': lang._('Edit object')]) }}
