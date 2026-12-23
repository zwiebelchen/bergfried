"""
    Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)

    Reports by mail: every day or week what happened, and at once when a
    protection fails. The mail server is the one of Services: Monit: Settings,
    so it is entered only once.
"""
import html
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

TEXTS = {
    'en': {
        'subject': 'Bergfried report', 'failure': 'Bergfried: a protection fails', 'recovery': 'Bergfried: works again', 'since': 'since',
        'protections': 'Protections', 'works': 'works', 'fails': 'DOES NOT WORK', 'summary': 'Blocked and reported', 'dns': 'DNS',
        'queries': 'queries', 'blocked': 'blocked', 'clients': 'clients', 'threats': 'Attacks and malware',
        'behavior': 'Suspicious behaviour', 'quarantine': 'Clients in quarantine', 'sources': 'Clients with most events',
        'nothing': 'nothing', 'more': 'Details: Firewall: Bergfried: Events', 'test': 'This is a test.', 'unknown': 'not checked yet',
        'layers': {'pf': 'Firewall rules', 'dns': 'DNS', 'sni': 'Server names (TLS/QUIC)', 'url': 'URL rules', 'ips': 'Attacks (IPS)',
                   'dpi': 'Protocols (DPI)', 'av': 'Malware', 'quarantine': 'Quarantine', 'health': 'Failures', 'behavior': 'Behaviour', 'device': 'New devices',
                   'waf': 'Web application firewall', 'dlp': 'Data in uploads', 'cloud': 'Cloud services', 'sandbox': 'Sandbox', 'incident': 'Incidents', 'quota': 'Data volume', 'endpoint': 'Computers (Wazuh)'},
        'actions': {'block': 'blocked', 'alert': 'reported', 'pass': 'passed', 'quarantine': 'isolated', 'release': 'released'},
    },
    'de': {
        'subject': 'Bergfried-Bericht', 'failure': 'Bergfried: Ein Schutz ist ausgefallen', 'recovery': 'Bergfried: Schutz arbeitet wieder',
        'since': 'seit', 'protections': 'Schutzarten', 'works': 'arbeitet', 'fails': 'ARBEITET NICHT', 'summary': 'Gesperrt und gemeldet',
        'dns': 'DNS', 'queries': 'Anfragen', 'blocked': 'gesperrt', 'clients': 'Clients', 'threats': 'Angriffe und Schadsoftware',
        'behavior': 'Auffälliges Verhalten', 'quarantine': 'Clients in Quarantäne', 'sources': 'Clients mit den meisten Ereignissen',
        'nothing': 'nichts', 'more': 'Einzelheiten: Firewall: Bergfried: Events', 'test': 'Das ist ein Test.', 'unknown': 'noch nicht geprüft',
        'layers': {'pf': 'Firewall-Regeln', 'dns': 'DNS', 'sni': 'Servernamen (TLS/QUIC)', 'url': 'URL-Regeln', 'ips': 'Angriffe (IPS)',
                   'dpi': 'Protokolle (DPI)', 'av': 'Schadsoftware', 'quarantine': 'Quarantäne', 'health': 'Ausfälle', 'behavior': 'Verhalten', 'device': 'Neue Geräte',
                   'waf': 'Web Application Firewall', 'dlp': 'Daten in Uploads', 'cloud': 'Cloud-Dienste', 'sandbox': 'Sandbox', 'incident': 'Vorfälle', 'quota': 'Datenvolumen', 'endpoint': 'Computer (Wazuh)'},
        'actions': {'block': 'gesperrt', 'alert': 'gemeldet', 'pass': 'erlaubt', 'quarantine': 'isoliert', 'release': 'freigegeben'},
    },
}


def when(value, language):
    return time.strftime('%d.%m.%Y %H:%M' if language == 'de' else '%Y-%m-%d %H:%M', time.localtime(value))


def sections(store, health, quarantine, dns, hours, language, now):
    """ :return: [(heading, [[cells]])] """
    text = TEXTS[language]
    since = now - hours * 3600
    summary = store.summary(hours, now)
    result = [(text['protections'], [[name, text['fails'] if x.get('failed') else text['works'], x.get('detail', '')]
                                     for name, x in sorted((health.get('checks') or {}).items(), key=lambda x: not x[1].get('failed'))]
               or [[text['unknown']]])]
    result.append((text['summary'], [[text['layers'].get(x['layer'], x['layer']), text['actions'].get(x['action'], x['action']), str(x['count'])]
                                     for x in summary['by_layer']]))
    if dns.get('available'):
        totals = dns['totals']
        result.append((text['dns'], [[text['queries'], str(totals['queries'])], [text['blocked'], str(totals['blocked'])],
                                     [text['clients'], str(totals['clients'])]]))
    result.append((text['threats'], [[x['name'], str(x['count'])] for x in summary['threats']]))
    rows = store.db.execute("SELECT time, src, user, detail FROM events WHERE layer = 'behavior' AND time >= ? ORDER BY severity, time DESC LIMIT 20",
                            (since,)).fetchall()
    result.append((text['behavior'], [[when(r[0], language), ' '.join(x for x in (r[1], r[2]) if x), r[3]] for r in rows]))
    result.append((text['quarantine'], [[x] for x in quarantine]))
    result.append((text['sources'], [[x['name'], str(x['count'])] for x in summary['top_sources']]))
    return result


def message(settings, subject, parts, footer=''):
    mail = EmailMessage()
    mail['Subject'] = subject
    mail['From'] = settings['sender']
    mail['To'] = ', '.join(settings['recipients'])
    mail['Date'] = formatdate(localtime=True)
    mail['Message-ID'] = make_msgid(domain=settings['sender'].rpartition('@')[2] or None)
    nothing = TEXTS[settings['language']]['nothing']
    plain, rich = [], []
    for heading, rows in parts:
        plain += [heading, '-' * len(heading)] + ['  ' + ' | '.join(x for x in row if x) for row in rows or [[nothing]]] + ['']
        rich.append('<h3 style="margin:18px 0 6px">%s</h3><table cellpadding="4" style="border-collapse:collapse">%s</table>' % (
            html.escape(heading), ''.join('<tr>%s</tr>' % ''.join(
                '<td style="border-bottom:1px solid #ddd">%s</td>' % html.escape(cell) for cell in row) for row in rows or [[nothing]])))
    mail.set_content('\n'.join(plain + [footer]))
    mail.add_alternative('<html><body style="font-family:sans-serif;font-size:14px;color:#334155">%s<p style="color:#64748b">%s</p></body></html>' % (
        ''.join(rich), html.escape(footer)), subtype='html')
    return mail


def send(settings, mail, timeout=30):
    """ encrypted as chosen for Monit: STARTTLS, on port 465 from the start """
    server = settings['server']
    context = ssl.create_default_context()
    if not server['verify']:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    error = None
    for host in server['hosts']:
        try:
            if server['ssl'] and server['port'] == 465:
                client = smtplib.SMTP_SSL(host, server['port'], timeout=timeout, context=context)
            else:
                client = smtplib.SMTP(host, server['port'], timeout=timeout)
            with client:
                if server['ssl'] and server['port'] != 465:
                    client.starttls(context=context)
                if server['username']:
                    client.login(server['username'], server['password'])
                client.send_message(mail)
            return
        except (OSError, smtplib.SMTPException) as exc:
            error = exc
    raise error or ValueError('no mail server, see Services: Monit: Settings')


def new_devices(settings, events, hostname):
    """ at once, None when nothing is to be sent """
    if not events or problem(settings):
        return None
    german = settings['language'] == 'de'
    title = 'Neue Geräte im Netz' if german else 'New devices in the network'
    return message(settings, '%s: %s' % (hostname, title), [(title, [[x['src'] or '', x['detail']] for x in events])],
                   'Freigabe unter Firewall, Bergfried, Overview.' if german else 'Approve them at Firewall, Bergfried, Overview.')


def incidents(settings, events, hostname):
    """ at once, None when nothing is to be sent """
    events = [x for x in events if x['layer'] == 'incident']
    if not events or problem(settings):
        return None
    german = settings['language'] == 'de'
    title = 'Ernster Vorfall' if german else 'Serious incident'
    return message(settings, '%s: %s' % (hostname, title), [(title, [[' '.join(y for y in (x['src'], x['user']) if y), x['detail']] for x in events])],
                   'Ablauf unter Firewall, Bergfried, Incidents.' if german else 'What happened: Firewall, Bergfried, Incidents.')


def problem(settings):
    if not settings['recipients']:
        return 'no recipient'
    if not settings['sender']:
        return 'no sender address'
    if not settings['server']['hosts']:
        return 'no mail server, enter it at Services: Monit: Settings'
    return ''


def due(settings, now):
    """ the job runs every morning, weekly reports on Mondays """
    return settings['enabled'] and (settings['interval'] == 'daily' or time.localtime(now).tm_wday == 0)


def report(settings, store, health, quarantine, dns, hostname, now=None, test=False):
    now = now or time.time()
    language = settings['language']
    text = TEXTS[language]
    hours = 24 if settings['interval'] == 'daily' else 168
    subject = '%s %s, %s' % (text['subject'], hostname, when(now, language).split(' ')[0])
    footer = '%s%s %s. %s' % (text['test'] + ' ' if test else '', text['since'], when(now - hours * 3600, language), text['more'])
    return message(settings, subject, sections(store, health, quarantine, dns, hours, language, now), footer)


def failures(settings, events, hostname):
    """ at once when a protection fails or works again, None without such an event """
    events = [x for x in events if x['layer'] == 'health']
    if not (settings['failures'] and events and not problem(settings)):
        return None
    text = TEXTS[settings['language']]
    alert = [x for x in events if x['action'] == 'alert']
    return message(settings, '%s (%s)' % (text['failure'] if alert else text['recovery'], hostname),
                   [(text['protections'], [[when(x['time'], settings['language']), x['detail']] for x in events])], 'Firewall: Bergfried: Overview')
