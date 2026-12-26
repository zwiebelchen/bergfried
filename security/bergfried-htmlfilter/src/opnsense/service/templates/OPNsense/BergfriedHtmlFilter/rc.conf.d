{% set html = OPNsense.BergfriedHtmlFilter|default({}) %}
{% set tls = OPNsense.BergfriedTls|default({}) %}
{% set icap = ((OPNsense.proxy|default({})).forward|default({})).icap|default({}) %}
{# the malware scan passes through the service when its failure must not stop the traffic #}
{% set scan = tls.enabled|default('0') == '1' and icap.enable|default('0') == '1' and icap.ResponseURL|default('') != '' and 'malware' not in (tls.fail_closed|default('')).split(',') %}
{% set dlp = OPNsense.BergfriedDlp|default({}) %}
bergfried_icapd_enable="{% if scan or html.enabled|default('0') == '1' or html.ips|default('0') == '1' or dlp.enabled|default('0') == '1' or (OPNsense.BergfriedCloud|default({})).enabled|default('0') == '1' or (OPNsense.BergfriedSandbox|default({})).enabled|default('0') == '1' %}YES{% else %}NO{% endif %}"
