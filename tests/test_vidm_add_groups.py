"""Run with: python3 -m unittest discover tests

The fake server only imitates vIDM as far as this tool understands it. It does not prove what a real vIDM returns.
"""
import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vidm_add_groups as tool  # noqa: E402

SEC = 'OU=Security,DC=corp,DC=example,DC=com'
PAM = 'OU=PAM,OU=Security,DC=corp,DC=example,DC=com'


def entry(name, base=SEC, selected=False):
    return {'mappedGroup': {'groupName': name, 'dn': f'CN={name},{base}', 'objectGuid': f'guid-{name}',
                            'groupBaseDN': base, 'source': 'DIRECTORY'}, 'selected': selected}


def profile():
    return {'excludeNestedGroupMembers': False, '_links': {'self': {'href': '/x'}},
            'identityGroupInfo': {
                SEC: {'mappedGroupData': [entry('sec-old', selected=True)], 'numSelected': 1, 'numTotal': 4, 'selected': False},
                PAM: {'mappedGroupData': [entry('pam-old', PAM, True)], 'numSelected': 1, 'numTotal': 2, 'selected': False}}}


# What a search under the Security OU finds: its own groups, and those of the nested PAM OU.
AD = [entry('sec-old'), entry('sec-new'), entry('Sec-Other'), entry('pam-old', PAM), entry('pam-new', PAM),
      entry('twin'), entry('twin', 'OU=Sub,' + SEC)]


class Dns(unittest.TestCase):
    def test_compare(self):
        self.assertTrue(tool.same_dn('CN=A, OU=Security,DC=corp', 'cn=a,ou=security,dc=CORP'))
        self.assertTrue(tool.is_under('CN=a,' + PAM, SEC) and tool.is_under(SEC, SEC))
        self.assertFalse(tool.is_under('CN=a,OU=NotSecurity,DC=corp,DC=example,DC=com', SEC))
        self.assertEqual(tool.split_dn(r'CN=Smith\, J,OU=x'), [r'cn=smith\, j', 'ou=x'])

    def test_nested_group_dn_owns_its_groups(self):
        self.assertEqual(tool.owner('CN=g,' + PAM, [SEC, PAM]), PAM)
        self.assertEqual(tool.owner('CN=g,OU=Sub,' + SEC, [SEC, PAM]), SEC)
        self.assertIsNone(tool.owner('CN=g,OU=Else,DC=corp,DC=example,DC=com', [SEC, PAM]))

    def test_target(self):
        info = profile()['identityGroupInfo']
        self.assertEqual(tool.find_target(info, None, 'security'), SEC)
        self.assertEqual(tool.find_target(info, PAM.lower(), 'Security'), PAM)
        with self.assertRaises(tool.Problem):
            tool.find_target(info, None, 'Nope')


class Plan(unittest.TestCase):
    def plan(self, *wanted, info=None):
        return tool.plan(info or profile()['identityGroupInfo'], SEC, list(wanted), lambda name: AD)

    def test_outcomes(self):
        result = self.plan('SEC-NEW', 'sec-old', 'pam-new', 'pam-old', 'ghost', 'twin', 'sec')
        self.assertEqual([name for name, _ in result['add']], ['SEC-NEW'])
        self.assertEqual([name for name, _ in result['existing']], ['sec-old'])
        self.assertEqual([(name, base, there) for name, _, base, there in result['other']], [('pam-new', PAM, False), ('pam-old', PAM, True)])
        self.assertEqual(result['missing'], ['ghost', 'sec'])  # 'sec' is only part of a name
        self.assertEqual([name for name, _ in result['ambiguous']], ['twin'])

    def test_group_dn_flag_does_not_hide_new_groups(self):
        info = profile()['identityGroupInfo']
        info[SEC]['selected'] = True
        self.assertEqual([name for name, _ in self.plan('sec-new', info=info)['add']], ['sec-new'])

    def test_incomplete_profile_is_noticed(self):
        info = profile()['identityGroupInfo']
        self.assertEqual(tool.incomplete(info), [])
        info[SEC]['numSelected'] = 40
        del info[PAM]['numSelected']
        self.assertEqual(len(tool.incomplete(info)), 2)

    def test_merge_keeps_everything_else(self):
        before = profile()
        after = tool.merge(before, SEC, self.plan('sec-new', 'sec-other')['add'])
        self.assertEqual(before, profile())  # the input is not changed
        info = after['identityGroupInfo']
        self.assertEqual(info[PAM], before['identityGroupInfo'][PAM])
        self.assertEqual(list(info), [SEC, PAM])  # still the same two group DNs
        self.assertTrue(all(e['mappedGroup']['groupBaseDN'] == SEC for e in info[SEC]['mappedGroupData']))
        self.assertEqual(sorted(tool.selected_dns(info, SEC)),
                         sorted(','.join(tool.split_dn(f'CN={n},{SEC}')) for n in ('sec-old', 'sec-new', 'Sec-Other')))
        self.assertEqual(info[SEC]['numSelected'], 3)
        self.assertEqual(after['_links'], before['_links'])

    def test_lost_is_noticed(self):
        additions = self.plan('sec-new')['add']
        good = tool.merge(profile(), SEC, additions)
        self.assertEqual(tool.lost(profile(), good, additions, SEC), [])
        bad = json.loads(json.dumps(good))
        bad['identityGroupInfo'][PAM]['mappedGroupData'] = []
        self.assertIn('no longer selected', tool.lost(profile(), bad, additions, SEC)[0])
        self.assertEqual(tool.lost(profile(), profile(), additions, SEC), ['not saved: sec-new'])
        extra = json.loads(json.dumps(good))
        extra['identityGroupInfo']['CN=sec-new,' + SEC] = {'mappedGroupData': []}
        self.assertEqual(tool.lost(profile(), extra, additions, SEC), ['group DN added: CN=sec-new,' + SEC])

    def test_other_response_shapes(self):
        flat = {'items': [{'name': 'g1', 'dn': 'CN=g1,' + SEC}]}
        self.assertEqual(tool.entries(flat)[0]['mappedGroup']['dn'], 'CN=g1,' + SEC)
        nested = {'identityInfo': {'identityGroupInfo': {SEC: {'mappedGroupData': []}}}}
        self.assertIn(SEC, tool.group_info(nested))
        with self.assertRaises(tool.Problem):
            tool.group_info({'something': 'else'})


class FakeVidm(BaseHTTPRequestHandler):
    state = None

    def log_message(self, *args):
        pass

    def reply(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0)) or 0) or b'{}')

    def do_GET(self):
        state = self.state
        if self.headers.get('Authorization') != 'Bearer tok':
            return self.reply({}, 401)
        if self.path.endswith('includeJitDirectories=true'):
            return self.reply({'items': [{'name': 'Philip Morris AD', 'directoryId': 'd1'}, {'name': 'Other', 'directoryId': 'd2'}]})
        if self.path.endswith('/d1/syncprofile'):
            return self.reply(state['profile'])
        if self.path.endswith('/d1/syncprofile/sync'):
            state['polls'] += 1
            return self.reply({'syncRunning': state['polls'] < 2, 'hasAlerts': False, 'numberAlerts': 0})
        self.reply({}, 404)

    def do_POST(self):
        state, body = self.state, self.body()
        if self.path.endswith('/auth/system/login'):
            return self.reply({'sessionToken': 'tok'} if body.get('password') == 'pw' else {}, 200)
        if '/d1/directorygroups' in self.path:
            state['searches'] += 1
            term = self.path.split('groupName=')[-1].lower() if state['filter'] else ''
            found = [e for e in AD if term in e['mappedGroup']['groupName'].lower()]
            return self.reply({'identityGroupInfo': {body['searchDns'][0]: {'mappedGroupData': found}}})
        if self.path.endswith('/d1/syncprofile/sync'):
            state['syncs'].append(body)
            return self.reply({})
        self.reply({}, 404)

    def do_PUT(self):
        state = self.state
        state['puts'] += 1
        new = self.body()
        if state['lossy']:  # a server that drops what it was not sent in full
            new['identityGroupInfo'][PAM]['mappedGroupData'] = []
        state['profile'] = new
        self.reply(new)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.state = {'profile': profile(), 'polls': 0, 'searches': 0, 'syncs': [], 'puts': 0, 'filter': True, 'lossy': False}
        FakeVidm.state = self.state
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), FakeVidm)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.sleeps = tool.time.sleep
        tool.time.sleep = lambda seconds: None
        self.addCleanup(setattr, tool.time, 'sleep', self.sleeps)
        tool.os.environ['VIDM_PASSWORD'] = 'pw'

    def run_tool(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main(['--host', f'http://127.0.0.1:{self.server.server_port}', '--username', 'admin',
                              '--out', self.folder.name, *args])
        return code, out.getvalue() + err.getvalue()

    def selected(self, base=SEC):
        return sorted(e['mappedGroup']['groupName'] for e in self.state['profile']['identityGroupInfo'][base]['mappedGroupData'] if e['selected'])

    def test_dry_run_changes_nothing(self):
        code, text = self.run_tool('sec-new', 'sec-old', 'pam-new', 'ghost')
        self.assertEqual((code, self.state['puts'], self.state['syncs']), (1, 0, []))
        self.assertIn('dry run, nothing changed', text)
        self.assertIn('Would add: 1', text)
        self.assertIn('Skipped, already in this group DN: 1', text)
        self.assertIn('Skipped, belongs to another group DN: 1', text)
        self.assertIn('Not found: 1', text)
        planned = json.loads(next(Path(self.folder.name).glob('planned-profile-*.json')).read_text())
        self.assertEqual(len(planned['identityGroupInfo'][SEC]['mappedGroupData']), 2)

    def test_apply_saves_once_and_syncs_once(self):
        code, text = self.run_tool('sec-new', 'Sec-Other', 'sec-old', '--apply')
        self.assertEqual(code, 0, text)
        self.assertEqual((self.state['puts'], self.state['syncs']), (1, [{'ignoreSafeguards': False}]))
        self.assertEqual(self.selected(), ['Sec-Other', 'sec-new', 'sec-old'])
        self.assertEqual(self.selected(PAM), ['pam-old'])
        self.assertIn('Added: 2', text)
        self.assertIn('1 listed, vIDM count 1:  ' + SEC, text)
        self.assertIn('Sync: started, and no longer running. Alerts: 0', text)
        self.assertEqual(json.loads(next(Path(self.folder.name).glob('profile-backup-*.json')).read_text()), profile())
        # A second run finds nothing to do, and neither saves nor syncs.
        code, text = self.run_tool('sec-new', 'Sec-Other', '--apply')
        self.assertEqual((code, self.state['puts'], len(self.state['syncs'])), (0, 1, 1))
        self.assertIn('nothing was added', text)

    def test_no_sync_and_names_file(self):
        names = Path(self.folder.name) / 'names.txt'
        names.write_text('# to add\nsec-new\n\nSEC-NEW\n')
        code, text = self.run_tool('--file', str(names), '--apply', '--no-sync')
        self.assertEqual((code, self.state['puts'], self.state['syncs']), (0, 1, []))
        self.assertIn('Added: 1', text)

    def test_names_file_as_windows_tools_write_it(self):
        # Notepad writes UTF-8 with a BOM, Windows PowerShell 5 writes UTF-16, both with CRLF line ends.
        for encoding in ('utf-8-sig', 'utf-16'):
            names = Path(self.folder.name) / f'names-{encoding}.txt'
            names.write_bytes('sec-new\r\nSec-Other\r\n'.encode(encoding))
            code, text = self.run_tool('--file', str(names))
            self.assertEqual(code, 0, text)
            self.assertIn('Would add: 2', text)

    def test_unreadable_names_file(self):
        code, text = self.run_tool('--file', str(Path(self.folder.name) / 'missing.txt'))
        self.assertEqual(code, 2)
        self.assertIn('Cannot read', text)

    def test_server_without_name_filter(self):
        self.state['filter'] = False
        code, text = self.run_tool('sec-new', 'Sec-Other', 'ghost')
        self.assertEqual(self.state['searches'], 3)
        self.assertIn('Would add: 2', text)
        self.assertIn('Not found: 1', text)

    def test_profile_that_may_be_incomplete_is_not_saved(self):
        self.state['profile']['identityGroupInfo'][PAM]['numSelected'] = 25
        code, text = self.run_tool('sec-new')
        self.assertIn('--apply would refuse to save', text)
        code, text = self.run_tool('sec-new', '--apply')
        self.assertEqual((code, self.state['puts'], self.state['syncs']), (2, 0, []))
        self.assertIn('vIDM says 25 groups are selected, but lists 1', text)
        code, text = self.run_tool('sec-new', '--apply', '--trust-profile', '--no-sync')
        self.assertEqual((code, self.state['puts']), (0, 1))

    def test_damaging_save_stops_before_sync_and_restore_works(self):
        self.state['lossy'] = True
        code, text = self.run_tool('sec-new', '--apply')
        self.assertEqual((code, self.state['syncs']), (2, []))
        self.assertIn('no longer selected under ' + PAM, text)
        self.state['lossy'] = False
        backup = str(next(Path(self.folder.name).glob('profile-backup-*.json')))
        self.assertEqual(self.run_tool('--restore', backup)[0], 0)
        self.assertEqual(self.selected(PAM), [])  # without --apply the restore is a dry run too
        self.assertEqual(self.run_tool('--restore', backup, '--apply')[0], 0)
        self.assertEqual(self.state['profile'], profile())

    def test_check_only_logs_in_and_finds_the_directory(self):
        code, text = self.run_tool('--check')
        self.assertEqual((code, self.state['searches'], self.state['puts'], self.state['syncs']), (0, 0, 0, []))
        self.assertIn('Login OK', text)
        self.assertIn('Directory OK: "Philip Morris AD"', text)
        self.assertIn('Directory "Nope" not found', self.run_tool('--check', '--directory', 'Nope')[1])
        tool.os.environ['VIDM_PASSWORD'] = 'wrong'
        code, text = self.run_tool('--check')
        self.assertEqual(code, 2)
        self.assertIn('Login gave no session token', text)

    def test_errors(self):
        self.assertIn('Directory "Nope" not found', self.run_tool('x', '--directory', 'Nope')[1])
        self.assertIn('Expected exactly one group DN', self.run_tool('x', '--ou', 'Nope')[1])
        tool.os.environ['VIDM_PASSWORD'] = 'wrong'
        self.assertEqual(self.run_tool('x')[0], 2)


if __name__ == '__main__':
    unittest.main()
