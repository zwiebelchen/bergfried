{% from 'OPNsense/BergfriedDnsdist/need.macro' import need with context %}
{% set flags = need()|trim %}
{% set doq = 'doq' in flags %}
{% set doh3 = 'doh3' in flags %}
{% set strip = 'strip' in flags %}
{% set need = flags != '' %}
dnsdist_enable="{{ 'YES' if need else 'NO' }}"
