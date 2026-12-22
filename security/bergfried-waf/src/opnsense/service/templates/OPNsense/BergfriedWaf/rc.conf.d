bergfried_wafd_enable="{% if (OPNsense.BergfriedWaf|default({})).enabled|default('0') == '1' %}YES{% else %}NO{% endif %}"
