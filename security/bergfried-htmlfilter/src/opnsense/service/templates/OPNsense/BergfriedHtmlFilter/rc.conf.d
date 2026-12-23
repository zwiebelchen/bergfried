{% set html = OPNsense.BergfriedHtmlFilter|default({}) %}
{% set dlp = OPNsense.BergfriedDlp|default({}) %}
bergfried_icapd_enable="{% if html.enabled|default('0') == '1' or html.ips|default('0') == '1' or dlp.enabled|default('0') == '1' or (OPNsense.BergfriedCloud|default({})).enabled|default('0') == '1' or (OPNsense.BergfriedSandbox|default({})).enabled|default('0') == '1' %}YES{% else %}NO{% endif %}"
