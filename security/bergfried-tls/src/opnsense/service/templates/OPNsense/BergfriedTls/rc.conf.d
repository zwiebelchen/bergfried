{% set tls = OPNsense.BergfriedTls|default({}) %}
{% if tls.enabled|default('0') == '1' and tls.browsers_only|default('') != '' %}
if [ -x /usr/local/opnsense/scripts/bergfried/tls_browsers.py ] && [ -r /usr/local/etc/squid/bergfried-squid.conf ]; then
	squid_conf="/usr/local/etc/squid/bergfried-squid.conf"
fi
{% endif %}
