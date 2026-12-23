"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Who needs the memory? The services that Bergfried uses, with what can be done about it.
    Shown on the page Overview.
"""
import subprocess

# one -o for each: FreeBSD takes everything behind the first "=" for the heading
PS = ['/bin/ps', '-axww', '-o', 'pid=', '-o', 'rss=', '-o', 'command=']
PHYSMEM = ['/sbin/sysctl', '-n', 'hw.physmem']
MATCHER = 'much less with the pattern matcher "Vectorscan": Services, Intrusion Detection, Administration, Settings, Detection (preset is Aho-Corasick)'
# part of the command line: (name, advice), the first match counts
SERVICES = (
    ('bergfried/inspection/suricata.yaml', 'Suricata for decrypted traffic', 'keep: looks for attacks inside of web pages. Needs less with fewer profiles in the policies'),
    ('suricata', 'Suricata of OPNsense (Services: Intrusion Detection)', MATCHER),
    ('clamd', 'ClamAV (malware scan)', 'about 2 GB whatever is chosen, briefly more for new signatures. Off: page TLS inspection'),
    ('freshclam', 'ClamAV (malware scan)', ''),
    ('c-icap', 'ClamAV (malware scan)', ''),
    ('unbound', 'Unbound (DNS and its lists)', 'keep. About 50 MB for every 100,000 domains: choose the medium malware list (Threat protection) and a smaller ad list (Ad blocking)'),
    ('squid', 'Squid (decryption)', 'keep, everything in decrypted traffic depends on it'),
    ('security_file_certgen', 'Squid (decryption)', ''),
    ('bergfried-icapd', 'HTML filter and data loss prevention', 'little, even with all lists. Up to 256 MB more while large uploads are checked'),
    ('bergfried-wafd', 'Web application firewall', ''),
    ('bergfried-dpid', 'Deep packet inspection', ''),
    ('dnsdist', 'dnsdist (DoQ, DoH3, ECH filter)', 'only needed for DNS over QUIC, HTTP/3 and the ECH filter'),
    ('php', 'Web interface of OPNsense', ''),
    ('lighttpd', 'Web interface of OPNsense', ''),
    ('python', 'OPNsense and Bergfried in the background', ''),
)


def run(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def usage(tunnels_only=False, runner=run):
    """
    :param tunnels_only: every network of the firewall is a tunnel, the Suricata of OPNsense can not look into them
    :return: {total, services: [{name, mb, advice}]} largest first
    """
    found = {}
    for line in runner(PS).splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[1].isdigit():
            continue
        name, advice = next(((n, a) for x, n, a in SERVICES if x in parts[2]), ('Everything else', ''))
        item = found.setdefault(name, {'name': name, 'mb': 0, 'advice': ''})
        item['mb'] += int(parts[1])
        item['advice'] = item['advice'] or advice
        if name.startswith('Suricata of OPNsense') and tunnels_only:
            item['advice'] = 'can be switched off here unless it guards services on the public interface: all your networks are tunnels, it can not look into them. Otherwise ' + MATCHER
    total = runner(PHYSMEM).strip()
    rows = sorted(({'name': x['name'], 'mb': round(x['mb'] / 1024), 'advice': x['advice']} for x in found.values()), key=lambda x: -x['mb'])
    return {'total': int(total) // 1048576 if total.isdigit() else 0, 'services': [x for x in rows if x['mb'] >= 5]}
