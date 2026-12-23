{#
 # Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
 #
 # Selection list below fields for networks, devices, users and groups. The field
 # itself stays: it shows what is chosen and takes everything that can be typed.
 #
 #   bergfriedChoices({'htmlfilter.clients': ['networks', 'devices', 'users', 'groups']});
 #
 # networks: networks and addresses, hosts: devices by their address,
 # devices: devices by their name (addresses: VPN clients, too), users and groups as user:name and group:name
 #}
<script>
    function bergfriedChoices(fields) {
        const titles = {
            networks: "{{ lang._('Networks') }}", hosts: "{{ lang._('Devices') }}", devices: "{{ lang._('Devices') }}",
            kinds: "{{ lang._('Kinds of devices') }}", users: "{{ lang._('Users') }}", groups: "{{ lang._('Groups') }}"
        };
        $.ajax({url: '/api/bergfried/devices/choices', dataType: 'json', global: false}).done(function (data) {
            const rows = function (kind, kinds) {
                if (kind === 'hosts') {
                    return (data.devices || []).filter(x => x.address).map(x => ({value: x.address, text: x.text, info: x.text === x.address ? x.info : x.address}));
                }
                /* a client of the VPN has no name of its own, only fields for networks take its address */
                return (data[kind] || []).filter(x => kind !== 'devices' || kinds.includes('networks') || kinds.includes('addresses') || x.value.startsWith('device:'));
            };
            Object.keys(fields).forEach(function (id) {
                const field = $('#' + $.escapeSelector(id));
                if (!field.length) {
                    return;
                }
                const picker = $('<select multiple class="bergfried-choices"/>');
                fields[id].flatMap(x => x === 'devices' ? ['devices', 'kinds'] : [x]).forEach(function (kind) {
                    const off = (kind === 'users' || kind === 'groups') && !data.identity;
                    const found = titles[kind] ? rows(kind, fields[id]) : [];
                    if (!found.length) {
                        return;
                    }
                    const group = $('<optgroup/>').attr('label', titles[kind] + (off ? ' (' + "{{ lang._('switch on the page Users first') }}" + ')' : '')).prop('disabled', off);
                    found.forEach(x => group.append($('<option/>').val(x.value).text(x.text).attr('data-subtext', $('<div/>').text(x.info || '').html())
                        .attr('data-tokens', x.text + ' ' + (x.info || '') + ' ' + x.value)));
                    picker.append(group);
                });
                if (!picker.children().length) {
                    return;
                }
                $('<div style="margin-top: 5px;"/>').append(picker).appendTo(field.parent());
                picker.selectpicker({liveSearch: true, size: 12, selectedTextFormat: 'static', dropupAuto: false, width: '348px',
                    title: "{{ lang._('Choose from the list ...') }}"});
                const chosen = () => (field.val() || []).map(x => x.toLowerCase());
                const refresh = function () {
                    const now = chosen();
                    picker.find('option').each(function () { this.selected = now.includes(this.value.toLowerCase()); });
                    picker.selectpicker('refresh');
                };
                let busy = false;
                picker.on('show.bs.select', refresh);
                field.on('change', () => busy || refresh());
                picker.on('changed.bs.select', function () {
                    const now = chosen(), tokens = field.tokenize2();
                    busy = true;
                    picker.find('option').each(function () {
                        const known = now.includes(this.value.toLowerCase());
                        if (this.selected && !known) {
                            tokens.trigger('tokenize:tokens:add', [this.value, this.value, true]);
                        } else if (!this.selected && known) {
                            const value = field.val().find(x => x.toLowerCase() === this.value.toLowerCase());
                            tokens.trigger('tokenize:tokens:remove', [value]);
                        }
                    });
                    busy = false;
                });
            });
        });
    }
</script>
