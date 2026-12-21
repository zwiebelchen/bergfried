{% set enc = OPNsense.BergfriedEncDns|default({}) %}
dnsdist_enable="{% if enc.enabled|default('0') == '1' %}YES{% else %}NO{% endif %}"
