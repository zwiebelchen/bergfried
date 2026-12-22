{% set html = OPNsense.BergfriedHtmlFilter|default({}) %}
bergfried_icapd_enable="{% if html.enabled|default('0') == '1' or html.ips|default('0') == '1' %}YES{% else %}NO{% endif %}"
