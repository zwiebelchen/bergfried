"""
The setup assistant only uses calls and values the plugins accept.
"""
import glob
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SECURITY = os.path.join(HERE, '..', '..')
APP = os.path.join(HERE, '..', 'src', 'opnsense', 'mvc', 'app')
PAGE = open(os.path.join(APP, 'views', 'OPNsense', 'Bergfried', 'assistant.volt')).read()


def test_calls_exist():
    actions = {}
    for path in glob.glob(os.path.join(SECURITY, 'bergfried*', 'src', 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'Bergfried', 'Api', '*.php')):
        name = os.path.basename(path)[:-len('Controller.php')].lower()
        # get and set come from the base class
        actions[name] = {'get', 'set'} | {re.sub('(?<!^)([A-Z])', r'_\1', x).lower() for x in re.findall(r'function (\w+)Action', open(path).read())}
    calls = set(re.findall(r"'/api/bergfried/(\w+)/(\w+)", PAGE))
    assert len(calls) > 15
    for controller, action in calls:
        assert controller in actions and action in actions[controller], (controller, action)


def test_names_of_policies():
    """ the mask of the model has no parentheses """
    model = open(os.path.join(APP, 'models', 'OPNsense', 'Bergfried', 'Bergfried.xml')).read()
    assert r'<Mask>/^[\p{L}\p{N}_\-. ]{1,64}$/u</Mask>' in model
    names = re.findall(r"security: \{\s*enabled: '1', name: '([^']+)'", PAGE) + \
        re.findall(r"\{name: \"\{\{ lang\._\('([^']+)'\) \}\}\", safesearch", PAGE)
    assert len(names) == 5 and all(re.match(r'^[\w\-. ]{1,64}$', x) for x in names)


def test_recommended_rules_exist():
    import json
    catalog = os.path.join(SECURITY, 'bergfried-%s', 'src', 'opnsense', 'data', 'bergfried', 'catalog', '%s.json')
    groups = set(json.load(open(catalog % ('appcontrol', 'app')))['groups'].values())
    known = {'dpi:' + x for x in json.load(open(catalog % ('dpi', 'dpi')))['items']} | \
        {'category:' + x for x in json.load(open(catalog % ('webfilter', 'category')))['items']}
    rules = set(x for block in re.findall(r'rules: \{(.*?)\}', PAGE, re.S) for x in re.findall(r"'([^']+)': '(?:allow|block|limit|inspect)'", block))
    assert len(rules) > 10
    for rule in rules:
        assert rule in groups or rule in known, rule
