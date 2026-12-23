"""
"Are you 18 or older?" is answered only where nothing but this is asked (contrib/src/age.js)
"""
import glob
import os
import shutil

import pytest

playwright = pytest.importorskip('playwright.sync_api')
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'contrib', 'src', 'age.js')
CHROME = shutil.which('google-chrome') or shutil.which('chromium') or next(iter(glob.glob('/opt/pw-browsers/chromium-*/chrome-linux/chrome')), None)
pytestmark = pytest.mark.skipif(not CHROME, reason='no browser')

LIMITS = {'beer, 16 confirmed': 16, 'adults, 16 confirmed': 16, '18, 16 confirmed': 16, '21, 21 confirmed': 21}
BEER = '<main><h1>Reif für den Genuss?</h1><h2>Bist du über 16 Jahre alt?</h2><div><div><button id=y>Ja</button></div><div><button>Nein</button></div></div><p>Verwendung von Cookies</p></main>'
PAGES = {
    'beer': (True, BEER),
    'beer, 16 confirmed': (True, BEER),
    'adults, 16 confirmed': (False, '<div>Only for adults<button id=y>Enter</button><button>Exit</button></div>'),
    '18, 16 confirmed': (False, BEER.replace('16', '18')),
    '21, 21 confirmed': (True, BEER.replace('16', '21')),
    # the wording of a big site, buttons far apart in the page
    'german': (True, '<div><h1>Dies ist eine Webseite für Erwachsene</h1><button>Hinweis an Nutzer</button><div><button id=y>Ich bin 18 oder älter - Eingabe</button>'
                     '</div><div><button>Ich bin unter 18 - Beenden</button></div></div>'),
    'english': (True, '<div>This site is for adults<a id=y href="#">I am 18 or older - Enter</a><a href="https://other.example/">I am under 18 - Exit</a></div>'),
    'yes and no': (True, '<div><p>Bist du mindestens 18 Jahre alt?</p><button id=y>Ja</button><button>Nein</button></div>'),
    'enter': (True, '<div><p>You must be over 18 to visit this site</p><button id=y>Enter</button><button>Exit</button></div>'),
    # more than the administrator has confirmed
    '21': (False, '<div><p>You must be 21 years or older</p><button id=y>Enter</button><button>Exit</button></div>'),
    # something else
    'delivery': (False, '<div><p>Lieferung für 18 Euro?</p><button id=y>Ja</button><button>Nein</button></div>'),
    'hours': (False, '<div><p>Heute ab 18 Uhr Rabatt, ab 16 € versandkostenfrei. Seit 21 Jahren für Sie da. Newsletter?</p><button id=y>Ja</button><button>Nein</button></div>'),
    'title of a video': (False, '<div>Adults only<a id=y href="#">I am 18 and new here</a></div>'),
    'identity card': (False, '<div><p>Ab 18 Jahren</p><button id=y>Ja, mit Ausweis bestätigen</button><button>Nein</button></div>'),
    'date of birth': (False, '<div><p>Are you over 18 years?</p><input type=date><button id=y>Yes</button><button>No</button></div>'),
    'service': (False, '<div><p>Are you over 18?</p><a id=y href="https://check.example/">Yes</a><button>No</button></div>'),
    'hidden': (False, '<div style="display:none"><p>Are you over 18?</p><button id=y>Yes</button><button>No</button></div>'),
}


@pytest.fixture(scope='module')
def browser():
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=['--no-sandbox'])
        yield browser
        browser.close()


@pytest.mark.parametrize('name', PAGES)
def test_question(browser, name):
    expected, body = PAGES[name]
    page = browser.new_context().new_page()
    page.route('**/*', lambda x: x.fulfill(content_type='text/html; charset=utf-8', body='<!DOCTYPE html><body>%s<script>window.hits=[];document.addEventListener("click",'
                                           'e=>{window.hits.push(e.target.id);e.preventDefault()},true)</script><script>%s(%d)</script>' % (body, open(SCRIPT).read(), LIMITS.get(name, 18))))
    page.goto('http://site.example/')
    page.wait_for_timeout(1000)
    assert page.evaluate('window.hits') == (['y'] if expected else [])


def test_no_loop(browser):
    """ a site that does not accept the answer is not asked for ever """
    page = browser.new_context().new_page()
    loads = []

    def answer(route):
        loads.append(1)
        route.fulfill(content_type='text/html; charset=utf-8', body='<div>Are you over 18?<button onclick="location.reload()">Yes</button><button>No</button></div><script>%s(18)</script>' % open(SCRIPT).read())
    page.route('**/*', answer)
    page.goto('http://site.example/')
    page.wait_for_timeout(4000)
    assert len(loads) == 4
