bergfried_icapd_enable="{% if (OPNsense.BergfriedHtmlFilter|default({})).enabled|default('0') == '1' %}YES{% else %}NO{% endif %}"
