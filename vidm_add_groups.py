#!/usr/bin/env python3
"""Add AD groups to a group DN in a VMware Identity Manager directory's sync settings.

  vidm_add_groups.py --host vidm.example.com --username admin GROUP [GROUP ...]
  vidm_add_groups.py --host vidm.example.com --username admin --file groups.txt --apply
  vidm_add_groups.py --host vidm.example.com --username admin --check

  vidm_add_groups.py --host vidm.example.com --username admin --remove-all-except "Cloud User" --remove-all-except CloudUser

Without --apply nothing is changed: the tool only reports what it would do.
With --apply it saves all new groups in one request, then runs one directory sync.
--remove-all-except deselects every group under the group DN whose name contains none of the given texts.
The password comes from VIDM_PASSWORD or a prompt. Uses only the standard library.
"""
import argparse
import base64
import concurrent.futures
import copy
import datetime
import getpass
import http.client
import json
import os
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

API = '/SAAS/jersey/manager/api/connectormanagement/directoryconfigs'
MEDIA = 'application/vnd.vmware.horizon.manager.connector.management.'
GROUPS = MEDIA + 'directory.sync.profile.groups+json'
NAME_FIELDS = ('groupName', 'horizonName', 'name', 'displayName')
SEARCH_LIMIT = 1000  # vIDM returns at most this many groups for one search
TRIES = 4  # for a request that is safe to send again


class Problem(Exception):
    """Something the user must fix or look at. Shown without a traceback."""


# ---------------------------------------------------------------- DNs

def split_dn(dn):
    """'CN=a\\,b, OU=X,DC=y' -> ['cn=a\\,b', 'ou=x', 'dc=y']: lower case, split on unescaped commas."""
    parts, current, escaped = [], '', False
    for char in dn:
        if escaped or char == '\\':
            current, escaped = current + char, not escaped
        elif char == ',':
            parts.append(current)
            current = ''
        else:
            current += char
    parts.append(current)
    return ['='.join(piece.strip() for piece in part.split('=', 1)).lower() for part in parts if part.strip()]


def same_dn(one, other):
    return split_dn(one) == split_dn(other)


def is_under(dn, base):
    """True when dn is the base itself or anywhere below it."""
    dn, base = split_dn(dn), split_dn(base)
    return len(dn) >= len(base) and dn[len(dn) - len(base):] == base


def owner(dn, bases):
    """The most specific group DN that contains dn. A nested group DN wins over its parent."""
    inside = [base for base in bases if is_under(dn, base)]
    return max(inside, key=lambda base: len(split_dn(base)), default=None)


def first_rdn_value(dn):
    return split_dn(dn)[0].split('=', 1)[-1]


# ---------------------------------------------------------------- reading vIDM's JSON

def group_info(profile):
    """The {group DN: {mappedGroupData: [...], ...}} part of a sync profile."""
    for holder in (profile, profile.get('identityInfo') or {}):
        info = holder.get('identityGroupInfo')
        if isinstance(info, dict) and all(isinstance(value, dict) for value in info.values()):
            return info
    raise Problem('The sync profile has no identityGroupInfo in the expected place. Run with --dump and check the saved profile.')


def entries(node):
    """Every group in a response, as {'mappedGroup': {..., 'dn': ...}, 'selected': ...} entries."""
    found = []
    if isinstance(node, list):
        for item in node:
            found += entries(item)
    elif isinstance(node, dict):
        group = node.get('mappedGroup')
        if isinstance(group, dict) and isinstance(group.get('dn'), str):
            found.append(node)
        elif isinstance(node.get('dn'), str) and any(field in node for field in NAME_FIELDS + ('objectGuid',)):
            found.append({'mappedGroup': node, 'selected': False})
        else:
            for value in node.values():
                found += entries(value)
    return found


def names(entry):
    """Every name a group answers to: its name fields and the first part of its DN."""
    group = entry['mappedGroup']
    found = {str(group[field]).lower() for field in NAME_FIELDS if group.get(field)}
    found.add(first_rdn_value(group['dn']))
    # horizonName can be 'name@domain'.
    return found | {name.split('@')[0] for name in found}


def selected_dns(info, base):
    """DNs of the groups that are ticked under one group DN."""
    return {','.join(split_dn(entry['mappedGroup']['dn']))
            for entry in info[base].get('mappedGroupData') or [] if entry.get('selected')}


def counts(info):
    """For each group DN: (groups listed as selected, the count vIDM states, or None if it states none)."""
    result = {}
    for base, section in info.items():
        stated = section.get('numSelected')
        result[base] = (len(selected_dns(info, base)), stated if isinstance(stated, int) else None)
    return result


def incomplete(info):
    """Group DNs where the profile may not list every selected group. Saving it back could drop the rest."""
    problems = []
    for base, (listed, stated) in counts(info).items():
        if stated is None:
            problems.append(f'{base}: vIDM states no count of selected groups, so the list of {listed} cannot be checked')
        elif stated != listed:
            problems.append(f'{base}: vIDM says {stated} groups are selected, but lists {listed}')
    return problems


def find_target(info, base_dn, ou_name):
    """The group DN to add to. It must be one that the directory already has."""
    bases = list(info)
    if base_dn:
        matches = [base for base in bases if same_dn(base, base_dn)]
    else:
        matches = [base for base in bases if first_rdn_value(base) == ou_name.lower()]
    if len(matches) != 1:
        listed = '\n  '.join(bases) or '(none)'
        wanted = base_dn or f'an OU named "{ou_name}"'
        raise Problem(f'Expected exactly one group DN matching {wanted}, found {len(matches)}. '
                      f'Pass --base-dn with one of these:\n  {listed}')
    return matches[0]


# ---------------------------------------------------------------- deciding what to do

def plan(info, target, wanted, search):
    """Sort each wanted name into one outcome. search(name) returns the groups vIDM found under the target.

    Returns {'add': [(name, entry)], 'existing': [(name, dn)], 'other': [(name, dn, base, selected there)],
             'missing': [name], 'ambiguous': [(name, [dn])]}.
    """
    result = {'add': [], 'existing': [], 'other': [], 'missing': [], 'ambiguous': []}
    chosen = set()
    # Worked out once, not for each name: a group DN can hold tens of thousands of selected groups.
    selected = {base: selected_dns(info, base) for base in info}
    for name in wanted:
        hits = {}
        for entry in search(name):
            if name.lower() in names(entry):
                hits[','.join(split_dn(entry['mappedGroup']['dn']))] = entry
        if not hits:
            result['missing'].append(name)
            continue
        if len(hits) > 1:
            result['ambiguous'].append((name, [entry['mappedGroup']['dn'] for entry in hits.values()]))
            continue
        (key, entry), = hits.items()
        dn = entry['mappedGroup']['dn']
        base = owner(dn, list(info))
        if base != target:
            # For example a group in a nested OU that is its own group DN in vIDM.
            there = bool(base) and key in selected[base]
            result['other'].append((name, dn, base, there))
        elif key in selected[target] or key in chosen:
            result['existing'].append((name, dn))
        else:
            chosen.add(key)
            result['add'].append((name, entry))
    return result


def merge(profile, target, additions):
    """A copy of the profile with the new groups ticked under the target. Nothing else changes."""
    updated = copy.deepcopy(profile)
    section = group_info(updated)[target]
    data = section.setdefault('mappedGroupData', [])
    listed = {}  # the first entry for each DN, found once and not for each new group
    for item in data:
        listed.setdefault(tuple(split_dn(item['mappedGroup']['dn'])), item)
    for _, entry in additions:
        key = tuple(split_dn(entry['mappedGroup']['dn']))
        if key in listed:
            listed[key]['selected'] = True
            continue
        new = copy.deepcopy(entry)
        new['selected'] = True
        new['mappedGroup'].setdefault('groupBaseDN', target)
        data.append(new)
        listed[key] = new
    if isinstance(section.get('numSelected'), int):
        section['numSelected'] = sum(1 for item in data if item.get('selected'))
    return updated


def lost(before, after, additions, target):
    """What a save damaged: group DNs added or removed, groups no longer ticked, and new groups that did not stick."""
    problems = []
    old, new = group_info(before), group_info(after)
    problems += [f'group DN added: {base}' for base in new if base not in old]
    for base in old:
        if base not in new:
            problems.append(f'group DN removed: {base}')
            continue
        gone = selected_dns(old, base) - selected_dns(new, base)
        problems += [f'no longer selected under {base}: {dn}' for dn in sorted(gone)]
    if target in new:
        now = selected_dns(new, target)
        for name, entry in additions:
            if ','.join(split_dn(entry['mappedGroup']['dn'])) not in now:
                problems.append(f'not saved: {name}')
    return problems


# ---------------------------------------------------------------- removing

def dn_key(entry):
    return ','.join(split_dn(entry['mappedGroup']['dn']))


def matches(entry, texts):
    """True when one of the texts is part of one of the group's names. The rest of the DN is not looked at."""
    return any(text.lower() in name for name in names(entry) for text in texts)


def keepers(info, target, texts, search):
    """The groups to keep under the target, as (already listed as selected, found by search only).

    Listed groups are kept when a name contains one of the texts. When the whole group DN is ticked, every group
    in it counts as selected although few or none are listed, so matching groups are also searched for.
    """
    listed = [entry for entry in info[target].get('mappedGroupData') or [] if entry.get('selected')]
    kept = [entry for entry in listed if matches(entry, texts)]
    known, extra = {dn_key(entry) for entry in kept}, []
    if info[target].get('selected'):
        for text in texts:
            for entry in search(text):
                # A group in a nested group DN, such as the PAM OU, belongs to that one.
                if matches(entry, texts) and dn_key(entry) not in known and owner(entry['mappedGroup']['dn'], list(info)) == target:
                    known.add(dn_key(entry))
                    extra.append(entry)
    return kept, extra


def strip(profile, target, kept, extra):
    """A copy of the profile where the target lists only the groups to keep. No other group DN changes."""
    updated = copy.deepcopy(profile)
    section = group_info(updated)[target]
    data = copy.deepcopy(kept)
    for entry in extra:
        new = copy.deepcopy(entry)
        new['selected'] = True
        new['mappedGroup'].setdefault('groupBaseDN', target)
        data.append(new)
    section['mappedGroupData'] = data
    if section.get('selected'):
        section['selected'] = False
    if isinstance(section.get('numSelected'), int):
        section['numSelected'] = len(data)
    return updated


def removal_damage(before, after, target, keep):
    """What a removing save got wrong: any change outside the target, or a target that is not exactly the keep list."""
    problems = []
    old, new = group_info(before), group_info(after)
    problems += [f'group DN added: {base}' for base in new if base not in old]
    problems += [f'group DN removed: {base}' for base in old if base not in new]
    for base in old:
        if base in new and base != target and (selected_dns(old, base) != selected_dns(new, base)
                                               or bool(old[base].get('selected')) != bool(new[base].get('selected'))):
            problems.append(f'the selection changed under another group DN: {base}')
    if target in new:
        now = selected_dns(new, target)
        if new[target].get('selected'):
            problems.append(f'the whole group DN is still marked as selected: {target}')
        for title, dns in (('still selected, but should be removed', now - keep), ('to keep, but no longer selected', keep - now)):
            if dns:
                problems.append(f'{len(dns)} groups {title}, for example: ' + ' | '.join(sorted(dns)[:3]))
    return problems


# ---------------------------------------------------------------- talking to vIDM

class Vidm:
    """Each thread keeps one connection to vIDM open and sends all its requests over it.

    Opening a connection for every request uses up a local port each time. On a long list of names Windows
    then runs out of ports and fails with WinError 10048.
    """

    def __init__(self, host, context, timeout=60):
        self.base = host if host.startswith('http') else f'https://{host}'
        self.base = self.base.rstrip('/')
        self.context, self.timeout, self.token = context, timeout, None
        self.local, self.connections, self.opened = threading.local(), [], 0

    def connection(self):
        conn = getattr(self.local, 'conn', None)
        if conn is None:
            parts = urllib.parse.urlsplit(self.base)
            kind = http.client.HTTPSConnection if parts.scheme == 'https' else http.client.HTTPConnection
            more = {'context': self.context} if parts.scheme == 'https' else {}
            # The proxy from HTTPS_PROXY or the system settings, as urllib would use it.
            proxy = None if urllib.request.proxy_bypass(parts.hostname) else urllib.request.getproxies().get(parts.scheme)
            if proxy:
                via = urllib.parse.urlsplit(proxy if '//' in proxy else '//' + proxy)
                login = {}
                if via.username:
                    secret = f'{urllib.parse.unquote(via.username)}:{urllib.parse.unquote(via.password or "")}'
                    login = {'Proxy-Authorization': 'Basic ' + base64.b64encode(secret.encode()).decode()}
                conn = kind(via.hostname, via.port, timeout=self.timeout, **more)
                conn.set_tunnel(parts.hostname, parts.port, headers=login)
            else:
                conn = kind(parts.netloc, timeout=self.timeout, **more)
            self.local.conn = conn
            self.connections.append(conn)
        return conn

    def close(self):
        for conn in self.connections:
            conn.close()

    def call(self, method, path, body=None, accept='application/json', content_type='application/json', again=None):
        """again: send the request again if the connection fails. By default only for GET, which changes nothing."""
        again = method == 'GET' if again is None else again
        headers = {'Accept': accept}
        if self.token:
            headers['Authorization'] = f'Bearer {self.token}'
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers['Content-Type'] = content_type
        conn = self.connection()
        if not again:
            # This request is sent once only. An open connection may have been closed by vIDM in the meantime,
            # and the request would then fail, so it gets a new one.
            conn.close()
        tries = TRIES if again else 1
        for attempt in range(tries):
            try:
                if conn.sock is None:
                    self.opened += 1
                conn.request(method, urllib.parse.urlsplit(self.base).path + path, body=data, headers=headers)
                response = conn.getresponse()
                status, reason = response.status, response.reason
                text = response.read().decode('utf-8', errors='replace')
                break
            except (http.client.HTTPException, OSError) as err:
                conn.close()  # the next request on it opens it again
                if attempt + 1 == tries:
                    raise Problem(f'{method} {path} failed: {err}') from None
                time.sleep(5 * attempt)
        if not 200 <= status < 300:
            raise Problem(f'{method} {path} failed: HTTP {status} {reason}\n{text[:500]}')
        try:
            return json.loads(text) if text.strip() else {}
        except ValueError:
            raise Problem(f'{method} {path} did not return JSON:\n{text[:300]}') from None

    def login(self, username, password):
        reply = self.call('POST', '/SAAS/API/1.0/REST/auth/system/login',
                          {'username': username, 'password': password, 'issueToken': True})
        self.token = reply.get('sessionToken')
        if not self.token:
            raise Problem('Login gave no session token. This login only works for System Domain accounts.')

    def directory_id(self, name):
        reply = self.call('GET', f'{API}?includeJitDirectories=true', accept=MEDIA + 'directory.list+json')
        found = [item for item in reply.get('items', []) if item.get('name', '').lower() == name.lower()]
        if len(found) != 1:
            known = ', '.join(sorted(item.get('name', '?') for item in reply.get('items', []))) or '(none)'
            raise Problem(f'Directory "{name}" not found. Directories: {known}')
        return found[0].get('directoryId') or found[0]['directoryConfigId']

    def profile(self, directory):
        return self.call('GET', f'{API}/{directory}/syncprofile', accept=GROUPS)

    def save(self, directory, profile):
        return self.call('PUT', f'{API}/{directory}/syncprofile', profile, accept=GROUPS, content_type=GROUPS)

    def search(self, directory, base, name):
        query = urllib.parse.urlencode({'groupName': name})
        return self.call('POST', f'{API}/{directory}/directorygroups?{query}', {'searchDns': [base]},
                         accept='application/json, */*', content_type=MEDIA + 'ops.groupquery+json',
                         again=True)  # a search changes nothing

    def sync_running(self, directory):
        status = self.call('GET', f'{API}/{directory}/syncprofile/sync', accept=MEDIA + 'directory.sync.status+json')
        return bool(status.get('syncRunning'))

    def sync(self, directory, ignore_safeguards, wait_seconds, pause=10):
        """Start one directory sync and wait until it is no longer running. Returns the last status."""
        path = f'{API}/{directory}/syncprofile/sync'
        self.call('POST', path, {'ignoreSafeguards': ignore_safeguards},
                  accept='application/vnd.vmware.horizon.v1.0+json', content_type=MEDIA + 'directory.sync.profile.sync+json')
        deadline = time.monotonic() + wait_seconds
        while True:
            time.sleep(pause)
            status = self.call('GET', path, accept=MEDIA + 'directory.sync.status+json')
            if not status.get('syncRunning'):
                return status
            if time.monotonic() > deadline:
                raise Problem(f'The sync is still running after {wait_seconds} seconds. Check it in the vIDM console.')


class Searcher:
    """Looks groups up by name under one group DN, with one request for each name."""

    def __init__(self, vidm, directory, base, dump=None):
        self.vidm, self.directory, self.base, self.dump = vidm, directory, base, dump
        self.warnings, self.cache = [], {}

    def prefetch(self, wanted, workers):
        """Run the searches for all names now, several at a time. Later lookups of these names cost nothing."""
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            self.cache.update(zip(wanted, pool.map(self.fetch, wanted)))

    def __call__(self, name):
        return self.cache[name] if name in self.cache else self.fetch(name)

    def fetch(self, name):
        reply = self.vidm.search(self.directory, self.base, name)
        if self.dump:
            save_json(self.dump / f'search-{safe(name)}.json', reply)
        found = entries(reply)
        if len(found) >= SEARCH_LIMIT:
            self.warnings.append(f'The search for "{name}" returned {len(found)} groups, which is vIDM\'s limit. '
                                 'Some groups may be missing from it.')
        return found


# ---------------------------------------------------------------- files and output

def safe(text):
    return ''.join(char if char.isalnum() or char in '-_.' else '_' for char in text)[:80]


def save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return path


def read_text(path):
    """A text file as str. Reads UTF-8 with or without a BOM, and UTF-16 with a BOM, as Windows tools write them."""
    try:
        data = Path(path).read_bytes()
        utf16 = data.startswith((b'\xff\xfe', b'\xfe\xff'))
        return data.decode('utf-16' if utf16 else 'utf-8-sig')
    except OSError as err:
        raise Problem(f'Cannot read {path}: {err.strerror or err}') from None
    except UnicodeDecodeError:
        raise Problem(f'{path} is not UTF-8 or UTF-16 text. Save it again as UTF-8.') from None


def command():
    """How this tool was started, for commands shown to the user."""
    script = sys.argv[0] or 'vidm_add_groups.py'
    if ' ' in script:
        script = f'"{script}"'
    # On Windows a .py file is not always runnable by its name alone.
    return f'py {script}' if sys.platform == 'win32' else script


def wanted_names(args):
    found = list(args.names)
    if args.file:
        for line in read_text(args.file).splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                found.append(line)
    unique = list({name.lower(): name for name in reversed(found)}.values())[::-1]
    if not unique:
        raise Problem('Give at least one group name, or --file.')
    return unique


def report(result, target, applied, sync_note, warnings, before):
    def section(title, rows):
        print(f'\n{title}: {len(rows)}')
        for row in rows:
            print(f'  {row}')

    print(f'\n===== Report ({"changes saved" if applied else "dry run, nothing changed"}) =====')
    print(f'Group DN: {target}')
    print('Selected groups before this run (compare with the console):')
    for base, (listed, stated) in before.items():
        print(f'  {listed} listed, vIDM count {"not given" if stated is None else stated}:  {base}')
    section('Added' if applied else 'Would add', [f'{name}  ->  {entry["mappedGroup"]["dn"]}' for name, entry in result['add']])
    section('Skipped, already in this group DN', [f'{name}  ->  {dn}' for name, dn in result['existing']])
    section('Skipped, belongs to another group DN', [f'{name}  ->  {dn}  (group DN: {base or "none"}, {"already selected there" if there else "not selected there"})'
             for name, dn, base, there in result['other']])
    section('Not found', result['missing'])
    section('Skipped, more than one group has this name', [f'{name}  ->  {" | ".join(dns)}' for name, dns in result['ambiguous']])
    if sync_note:
        print(f'\nSync: {sync_note}')
    for warning in warnings:
        print(f'\nWARNING: {warning}')


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('names', nargs='*', metavar='GROUP', help='group name, matched exactly (upper or lower case does not matter)')
    parser.add_argument('--remove-all-except', action='append', metavar='TEXT',
                        help='instead of adding: deselect every group under the group DN whose name does not contain TEXT '
                             '(upper or lower case does not matter). Repeat for more texts')
    parser.add_argument('--file', help='text file with one group name per line; lines starting with # are ignored')
    parser.add_argument('--host', required=True, help='vIDM host name or https:// address')
    parser.add_argument('--username', required=True, help='System Domain administrator')
    parser.add_argument('--directory', default='Philip Morris AD', help='directory name (default: %(default)s)')
    parser.add_argument('--ou', default='Security', help='name of the OU whose group DN gets the groups (default: %(default)s)')
    parser.add_argument('--base-dn', help='the full group DN, when --ou does not identify exactly one')
    parser.add_argument('--check', action='store_true',
                        help='only check that the login works and the directory is found, then exit. Changes nothing')
    parser.add_argument('--apply', action='store_true', help='save the changes and sync. Without it, this is a dry run')
    parser.add_argument('--no-sync', action='store_true', help='with --apply: save only, do not start a sync')
    parser.add_argument('--ignore-safeguards', action='store_true', help='let the sync run even if vIDM\'s sync safeguards would stop it')
    parser.add_argument('--workers', type=int, default=8, help='group searches to run at the same time (default: %(default)s)')
    parser.add_argument('--timeout', type=int, default=60,
                        help='seconds to wait for vIDM to answer one request, such as the save (default: %(default)s)')
    parser.add_argument('--sync-timeout', type=int, default=1800, help='seconds to wait for the sync (default: %(default)s)')
    parser.add_argument('--trust-profile', action='store_true',
                        help='save even when the selected-group counts in the profile cannot be confirmed')
    parser.add_argument('--dump', action='store_true', help='also save vIDM\'s raw answers in the output folder, for checking')
    parser.add_argument('--restore', metavar='BACKUP', help='put a saved sync profile back (needs --apply), then exit')
    parser.add_argument('--out', default='out', help='folder for backups and dumps (default: %(default)s)')
    parser.add_argument('--ca-bundle', help='CA certificate file for the vIDM certificate')
    parser.add_argument('--insecure', action='store_true', help='do not check the vIDM certificate')
    return parser.parse_args(argv)


def run(args):
    context = ssl.create_default_context(cafile=args.ca_bundle)
    if args.insecure:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    out = Path(args.out)
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    vidm = Vidm(args.host, context, args.timeout)
    try:
        return work(args, vidm, out, stamp)
    finally:
        vidm.close()


def work(args, vidm, out, stamp):
    vidm.login(args.username, os.environ.get('VIDM_PASSWORD') or getpass.getpass(f'Password for {args.username}: '))
    if args.check:
        print(f'Login OK: {args.username} on {vidm.base}')
    directory = vidm.directory_id(args.directory)
    if args.check:
        print(f'Directory OK: "{args.directory}" (id {directory})')
        print('Nothing was read from the sync settings, and nothing was changed.')
        return 0

    if args.restore:
        try:
            backup = json.loads(read_text(args.restore))
        except ValueError:
            raise Problem(f'{args.restore} is not a JSON file.') from None
        if not args.apply:
            print(f'Dry run: would put {args.restore} back as the sync profile of "{args.directory}". Add --apply to do it.')
            return 0
        print(f'Current profile saved to {save_json(out / f"profile-before-restore-{stamp}.json", vidm.profile(directory))}')
        vidm.save(directory, backup)
        print(f'Restored {args.restore}.')
        return 0

    if args.remove_all_except:
        if args.names or args.file:
            raise Problem('--remove-all-except cannot be combined with group names or --file.')
        return run_remove(args, vidm, directory, out, stamp)

    wanted = wanted_names(args)
    profile = vidm.profile(directory)
    if args.dump:
        print(f'Raw sync profile saved to {save_json(out / f"profile-{stamp}.json", profile)}')
    info = group_info(profile)
    target = find_target(info, args.base_dn, args.ou)
    searcher = Searcher(vidm, directory, target, out / f'dump-{stamp}' if args.dump else None)
    started = time.monotonic()
    opened = vidm.opened
    searcher.prefetch(wanted, args.workers)
    print(f'Searched for {len(wanted)} names in {time.monotonic() - started:.0f} seconds, '
          f'over {vidm.opened - opened} new connections.')
    result = plan(info, target, wanted, searcher)
    warnings, sync_note, applied = list(searcher.warnings), None, False
    doubts = incomplete(info)
    for base, section in info.items():
        if section.get('selected'):
            warnings.append(f'The profile marks the whole group DN as selected: {base}. '
                            'If that means "sync every group in it", the groups below are synced already.')

    if result['add']:
        updated = merge(profile, target, result['add'])
        if not args.apply:
            path = save_json(out / f'planned-profile-{stamp}.json', updated)
            print(f'Dry run: the profile that would be saved is in {path}')
            if doubts and not args.trust_profile:
                warnings.append('--apply would refuse to save, because the profile may not list every selected group:\n  '
                                + '\n  '.join(doubts))
        elif doubts and not args.trust_profile:
            raise Problem('Nothing was saved, because the profile may not list every selected group, and saving it back '
                          'could deselect the rest:\n  ' + '\n  '.join(doubts) +
                          '\nCompare with the console. If the lists are complete, run again with --trust-profile.')
        else:
            print(f'Backup of the current profile: {save_json(out / f"profile-backup-{stamp}.json", profile)}')
            vidm.save(directory, updated)
            applied = True
            damage = lost(profile, vidm.profile(directory), result['add'], target)
            if damage:
                raise Problem('The save did not give the expected result:\n  ' + '\n  '.join(damage) +
                              f'\nNo sync was started. To put the old settings back:\n  {command()} --host {args.host} '
                              f'--username {args.username} --restore "{out / f"profile-backup-{stamp}.json"}" --apply')
            if args.no_sync:
                sync_note = 'not started (--no-sync)'
            else:
                print('Saved. Starting one sync and waiting for it to finish...')
                started = time.monotonic()
                status = vidm.sync(directory, args.ignore_safeguards, args.sync_timeout)
                sync_note = (f'started, and no longer running after {time.monotonic() - started:.0f} seconds. Alerts: {status.get("numberAlerts", "unknown")}. '
                             'Check the sync log in the vIDM console for the result')
    elif args.apply:
        sync_note = 'not started, because nothing was added'

    report(result, target, applied, sync_note, warnings, counts(info))
    return 1 if result['missing'] or result['ambiguous'] or result['other'] else 0


def run_remove(args, vidm, directory, out, stamp):
    texts = [text.strip() for text in args.remove_all_except if text.strip()]
    if not texts:
        raise Problem('--remove-all-except needs a text that is not empty.')
    profile = vidm.profile(directory)
    if args.dump:
        print(f'Raw sync profile saved to {save_json(out / f"profile-{stamp}.json", profile)}')
    info = group_info(profile)
    target = find_target(info, args.base_dn, args.ou)
    whole = bool(info[target].get('selected'))
    searcher = Searcher(vidm, directory, target, out / f'dump-{stamp}' if args.dump else None)
    kept, extra = keepers(info, target, texts, searcher)
    keep = {dn_key(entry) for entry in kept + extra}
    listed = selected_dns(info, target)
    remove = sorted(listed - keep)
    before = counts(info)

    # Reasons why the saved profile could be wrong. --trust-profile overrides these.
    doubts = [doubt for doubt in incomplete(info) if not doubt.startswith(target + ':')]
    # Reasons why the keep list is known to be cut short. Nothing overrides these: a group missing from it is removed.
    short = list(searcher.warnings)
    count, stated = before[target]
    if not whole and stated is None:
        doubts.append(f'{target}: vIDM states no count of selected groups, so the list of {count} cannot be checked')
    elif not whole and stated != count:
        short.append(f'{target}: vIDM says {stated} groups are selected, but lists {count}')
    warnings = []
    if whole:
        warnings.append(f'The profile marks the whole group DN as selected: {target}. The tool takes that to mean "sync every '
                        'group in it". It will clear that mark and list only the groups to keep, which it found by searching '
                        'for each text. Check that the list below is complete: a group missing from it will be removed.')

    keep_file = out / f'keep-{stamp}.txt'
    keep_file.parent.mkdir(parents=True, exist_ok=True)
    keep_file.write_text(''.join(entry['mappedGroup']['dn'] + '\n' for entry in kept + extra), encoding='utf-8')
    remove_file = out / f'remove-{stamp}.txt'
    remove_file.write_text(''.join(dn + '\n' for dn in remove), encoding='utf-8')

    updated, applied, sync_note = strip(profile, target, kept, extra), False, None
    if not keep:
        raise Problem(f'No group under {target} has a name containing any of the texts, so every group would be removed. '
                      'Nothing was saved.')
    if not whole and not remove:
        sync_note = 'not started, because there is nothing to remove'
    elif not args.apply:
        print(f'Dry run: the profile that would be saved is in {save_json(out / f"planned-profile-{stamp}.json", updated)}')
        if short:
            warnings.append('--apply would refuse to save, because the list of groups to keep is cut short:\n  '
                            + '\n  '.join(short))
        if doubts and not args.trust_profile:
            warnings.append('--apply would refuse to save:\n  ' + '\n  '.join(doubts))
    elif short:
        raise Problem('Nothing was saved, because the list of groups to keep is cut short, and a group missing from it '
                      'would be removed:\n  ' + '\n  '.join(short) +
                      '\nRun a dry run with --dump and check the saved answers. --trust-profile does not override this.')
    elif doubts and not args.trust_profile:
        raise Problem('Nothing was saved, because the list of groups to keep may be incomplete:\n  ' + '\n  '.join(doubts) +
                      '\nCompare with the console. If the lists are complete, run again with --trust-profile.')
    elif vidm.sync_running(directory):
        raise Problem('Nothing was saved, because a directory sync is running. Wait until it ends, then run again.')
    else:
        backup = save_json(out / f'profile-backup-{stamp}.json', profile)
        print(f'Backup of the current profile: {backup}')
        vidm.save(directory, updated)
        applied = True
        damage = removal_damage(profile, vidm.profile(directory), target, keep)
        if damage:
            raise Problem('The save did not give the expected result:\n  ' + '\n  '.join(damage) +
                          f'\nNo sync was started. To put the old settings back:\n  {sys.argv[0]} --host {args.host} '
                          f'--username {args.username} --restore {backup} --apply')
        if args.no_sync:
            sync_note = 'not started (--no-sync). The groups leave vIDM only when a sync runs'
        else:
            print('Saved. Starting one sync and waiting for it to finish...')
            try:
                status = vidm.sync(directory, args.ignore_safeguards, args.sync_timeout)
                sync_note = (f'started, and no longer running. Alerts: {status.get("numberAlerts", "unknown")}. '
                             'Check the sync log in the vIDM console for the result')
            except Problem as err:  # the save is done, so still give the report
                sync_note = f'not confirmed. {err}'

    print(f'\n===== Removal report ({"changes saved" if applied else "dry run, nothing changed"}) =====')
    print(f'Group DN: {target}')
    print('Keeping groups whose name contains one of: ' + ', '.join(f'"{text}"' for text in texts))
    print('Selected groups before this run (compare with the console):')
    for base, (count, stated) in before.items():
        print(f'  {count} listed, vIDM count {"not given" if stated is None else stated}:  {base}')
    print(f'\n{"Kept" if applied else "Would keep"}: {len(keep)}  (full list: {keep_file})')
    for entry in (kept + extra)[:200]:
        print(f'  {entry["mappedGroup"]["dn"]}')
    if len(keep) > 200:
        print(f'  ... and {len(keep) - 200} more')
    if whole:
        print(f'\n{"Removed" if applied else "Would remove"}: every other group under the group DN')
    else:
        print(f'\n{"Removed" if applied else "Would remove"}: {len(remove)}  (full list: {remove_file})')
    if sync_note:
        print(f'\nSync: {sync_note}')
    for warning in warnings:
        print(f'\nWARNING: {warning}')
    return 0


def main(argv=None):
    # A Windows console, or output sent to a file, may not be able to show every character in a group name.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(errors='backslashreplace')
    try:
        return run(parse(argv))
    except Problem as err:
        print(f'ERROR: {err}', file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(main())
