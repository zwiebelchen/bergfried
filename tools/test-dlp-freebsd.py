"""
Data loss prevention on FreeBSD: PDF files are read by a process that has given up all rights (Capsicum).
"""
import json
import subprocess
import sys
import zlib

ICAPD = sys.argv[1] if len(sys.argv) > 1 else '/usr/local/sbin/bergfried-icapd'
LINES = ['Number %d of the plan says that we sell %d machines in town %d' % (i, i * 7, i * 13) for i in range(1, 30)]


def pdf(lines):
    text = zlib.compress(('BT /F1 12 Tf 50 700 Td 14 TL ' + ' '.join('(%s) Tj T*' % x for x in lines) + ' ET').encode())
    objects = [b'<</Type/Catalog/Pages 2 0 R>>', b'<</Type/Pages/Kids[3 0 R]/Count 1>>',
               b'<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>',
               b'<</Length %d/Filter/FlateDecode>>stream\n' % len(text) + text + b'\nendstream',
               b'<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>']
    out, places = b'%PDF-1.4\n', []
    for i, x in enumerate(objects):
        places.append(len(out))
        out += b'%d 0 obj' % (i + 1) + x + b'endobj\n'
    start = len(out)
    return out + b'xref\n0 6\n0000000000 65535 f \n' + b''.join(b'%010d 00000 n \n' % x for x in places) + \
        b'trailer<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF' % start


def read(data):
    result = subprocess.run([ICAPD, '-fingerprint'], input=data, capture_output=True, timeout=60, user='nobody')
    return json.loads(result.stdout)


plain, packed = read('\n'.join(LINES).encode()), read(pdf(LINES))
broken = subprocess.run([ICAPD, '-pdf'], input=b'%PDF-1.4 broken', capture_output=True, timeout=60, user='nobody')
print('text', plain.get('words'), 'words, PDF', packed.get('words', packed), 'broken file: exit code', broken.returncode)
if not plain.get('print') or plain['print'] != packed.get('print') or broken.returncode != 1:
    sys.exit('FAILED')
print('ok')
