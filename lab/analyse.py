#!/usr/bin/env python3
"""Judges the records of a lab run by the appendix of the published test plan, "Exact verdict definitions".

Usage: python3 analyse.py runs/RUN-ID
It reads only the records, needs no Docker and uses only Python's standard library. It writes RUN-ID-verdicts.json and
RUN-ID-verdicts.txt next to the run folder, never inside it. Letters in the comments are the sections of the appendix.
"""
import base64, collections, hashlib, json, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
QUALIFIED_IMAGE = 'sha256:dd1fec5440859beea445ee3b12577ee827ff89c63b1a6c37ae8b8e470bbcf429'   # it passed the preflight
WAIT = 20                                                     # seconds, for an initiate and for waiting
OLD, NEW = 'old-ca', 'new-ca'
GATEWAY, PEER = '10.77.0.11', '10.77.0.12'                    # container addresses
GATEWAY_SERVICE, PEER_SERVICE = '10.77.1.1', '10.77.2.1'      # the two service addresses
GATEWAY_NAME, PEER_NAME = 'gw.lab.invalid', 'peer.lab.invalid'
ENDS = ('gw', 'peer')
# attempt: (certificate the peer shows, CAs the gateway names)
PLAN = {1: ('old', [OLD]), 2: ('new', [OLD]), 3: ('new', []), 4: ('new', [NEW]), 5: ('old', [NEW]),
        6: ('old', [OLD, NEW]), 7: ('new', [OLD, NEW]), 8: ('new', [NEW]), 9: ('old', [OLD])}
CONNECTED, REFUSED, UNRESOLVED = 'Connected', 'Refused because of the CA', 'Unresolved'
STAYED_UP = 'Stayed up, then refused because of the CA'
# What each step asks strongSwan to do, all at the peer. {tag} is the attempt's tag
INITIATE = ['--initiate', '--child', '{tag}', '--timeout', str(WAIT)]
COMMANDS = {0: [INITIATE], 1: [['--load-all', '--clear']], 2: [['--rekey', '--ike', '{tag}']],
            3: [['--terminate', '--ike', '{tag}', '--timeout', str(WAIT)], INITIATE]}
# The same, as strongSwan's own log counts it. LOAD is one `--load-all --clear`: the peer loads two certificates, its own
# and the gateway's CA. The gateway loads three, its own and both CAs. Any request that is not in READING counts
LOAD = {'clear-creds': 1, 'get-keys': 1, 'get-shared': 1, 'load-cert': 2, 'load-key': 1, 'get-authorities': 1, 'get-pools': 1,
        'get-conns': 1, 'load-conn': 1}
SETUP = {'gw': dict(LOAD, **{'load-cert': 3}), 'peer': LOAD}
REQUESTS = {0: {'initiate': 1}, 1: LOAD, 2: {'rekey': 1}, 3: {'terminate': 1, 'initiate': 1}}
READING = {'stats', 'list-sas', 'list-certs', 'list-conns'}
EXCHANGE = {34: 'IKE_SA_INIT', 35: 'IKE_AUTH', 36: 'CREATE_CHILD_SA', 37: 'INFORMATIONAL'}


class Unresolved(Exception):
    """A condition of the appendix does not hold, or cannot be read."""


def need(condition, why):
    if not condition:
        raise Unresolved(why)


# ---- reading single records ----

def sections(text):
    """Splits the output of `lab-node.sh read` or `quick` into its parts."""
    parts, name = {}, None
    for line in text.splitlines(True):
        if line.startswith('=== '):
            name = line[4:].strip()
            need(name not in parts, f'a listing holds {name} twice')
            parts[name] = ''
        else:
            need(name is not None, 'a listing does not start with a section')
            parts[name] += line
    return parts


def sessions(raw):
    """The IKE sessions in `swanctl --list-sas --raw`, each with its IPsec sessions."""
    found = []
    for line in raw.splitlines():
        if not line.startswith('list-sa event {'):
            need(line.startswith('list-sas reply {') or not line.strip(), 'a session listing has an unknown line')
            continue
        head = re.match(r'list-sa event \{(\S+) \{', line)
        need(head, 'a session listing cannot be read')
        ike_part, _, child_part = line.partition(' child-sas {')
        def one(text, key):
            values = re.findall(r'(?<![\w-])%s=(\[[^\]]*\]|[^\s{}]+)' % re.escape(key), text)
            need(len(values) <= 1, f'a session lists {key} twice')
            return values[0] if values else None
        children = [dict(name=one(c, 'name'), state=one(c, 'state'), spi_in=one(c, 'spi-in'), spi_out=one(c, 'spi-out'),
                         packets_in=one(c, 'packets-in'), packets_out=one(c, 'packets-out'),
                         local_ts=one(c, 'local-ts'), remote_ts=one(c, 'remote-ts'))
                    for c in re.findall(r'\S+ \{(name=[^{}]*)\}', child_part)]
        need(len(children) == child_part.count('uniqueid='), 'an IPsec session cannot be read')
        found.append(dict(name=head[1], state=one(ike_part, 'state'), ispi=one(ike_part, 'initiator-spi'),
                          rspi=one(ike_part, 'responder-spi'), children=children))
    return found


def kernel_spis(state):
    """The IPsec identifiers the Linux kernel holds."""
    spis = re.findall(r'\bspi 0x([0-9a-f]+)', state)
    need(len(spis) == len(re.findall(r'^src ', state, re.M)), 'the kernel listing cannot be read')
    return sorted(int(s, 16) for s in spis)


def fingerprints(pem):
    """SHA-256 fingerprints of the certificates in a PEM listing, in order."""
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', pem, re.S)
    need(len(blocks) == pem.count('BEGIN CERTIFICATE'), 'a certificate listing cannot be read')
    return [hashlib.sha256(base64.b64decode(''.join(b.split()))).hexdigest() for b in blocks]


def frames(data):
    """The IPv4 packets of a capture. Other frames, such as ARP, play no part in the rules."""
    need(len(data) >= 24, 'a capture is empty')
    order = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>'}.get(data[:4])
    need(order and struct.unpack(order + 'I', data[20:24])[0] == 1, 'a capture has an unknown format')
    at, found = 24, []
    while at < len(data):
        need(at + 16 <= len(data), 'a capture is cut off')
        kept, full = struct.unpack(order + 'II', data[at + 8:at + 16])
        frame = data[at + 16:at + 16 + kept]
        need(len(frame) == kept == full, 'a capture is cut off')
        at += 16 + kept
        if frame[12:14] == b'\x08\x00':
            ip = frame[14:]
            ip = ip[:struct.unpack('>H', ip[2:4])[0]]
            need(len(ip) >= 20 and not struct.unpack('>H', ip[6:8])[0] & 0x3fff, 'a capture holds a broken or fragmented packet')
            found.append(dict(protocol=ip[9], src='.'.join(map(str, ip[12:16])), dst='.'.join(map(str, ip[16:20])),
                              body=ip[(ip[0] & 15) * 4:]))
    return found


def ike_messages(packets):
    """B: the IKE messages in a capture. Identical repeats are one message."""
    seen = {}
    for p in packets:
        if p['protocol'] != 17:
            continue
        ports, data = struct.unpack('>HH', p['body'][:4]), p['body'][8:]
        if 4500 in ports:
            if data == b'\xff' or data[:4] != b'\0\0\0\0':
                continue                                       # keepalive, or ESP inside UDP
            data = data[4:]
        elif 500 not in ports:
            continue
        need(len(data) >= 28 and struct.unpack('>I', data[24:28])[0] == len(data), 'an IKE message cannot be read')
        need({p['src'], p['dst']} == {GATEWAY, PEER}, 'an IKE message has another address')
        kind = 'response' if data[19] & 0x20 else 'request'
        identity = (data[:8].hex(), data[8:16].hex(), EXCHANGE.get(data[18], str(data[18])),
                    struct.unpack('>I', data[20:24])[0], kind, 'gw' if p['src'] == GATEWAY else 'peer')
        need(seen.setdefault(identity, data) == data, 'two different IKE messages share one identity')
    return [dict(zip(('ispi', 'rspi', 'exchange', 'number', 'kind', 'sender'), identity)) for identity in seen]


def esp_packets(packets):
    """C: how many different ESP packets each end sent for each IPsec identifier. An identical repeat counts once."""
    seen = {}
    for p in packets:
        if p['protocol'] == 50:
            data = p['body']
        elif p['protocol'] == 17 and 4500 in struct.unpack('>HH', p['body'][:4]) and p['body'][8:12] != b'\0\0\0\0' and len(p['body']) > 16:
            data = p['body'][8:]
        else:
            continue
        need(len(data) >= 8 and {p['src'], p['dst']} == {GATEWAY, PEER}, 'an ESP packet cannot be read')
        key = ('gw' if p['src'] == GATEWAY else 'peer', int.from_bytes(data[:4], 'big'), int.from_bytes(data[4:8], 'big'))
        need(seen.setdefault(key, data) == data, 'two different ESP packets share one number')
    return dict(collections.Counter(key[:2] for key in seen))


def sign_in_exchange(packets):
    """D: the capture of a sign-in shows one IKE_SA_INIT and one IKE_AUTH exchange, both started by the peer. Returns the IKE identifiers."""
    m = [x for x in ike_messages(packets) if x['exchange'] in ('IKE_SA_INIT', 'IKE_AUTH')]
    for exchange, number in (('IKE_SA_INIT', 0), ('IKE_AUTH', 1)):
        found = sorted((x['kind'], x['sender'], x['number']) for x in m if x['exchange'] == exchange)
        need(found == [('request', 'peer', number), ('response', 'gw', number)], f'the capture does not show exactly one {exchange} request and response')
    need([(x['exchange'], x['kind']) for x in m] == [(e, k) for e in ('IKE_SA_INIT', 'IKE_AUTH') for k in ('request', 'response')], 'the sign-in messages are in another order')
    first = m[0]
    rest = {(x['ispi'], x['rspi']) for x in m[1:]}
    need(first['rspi'] == '0' * 16 and len(rest) == 1, 'the sign-in messages are not from one session')
    ids = rest.pop()
    need(ids[0] == first['ispi'] and ids[1] != '0' * 16, 'the sign-in messages are not from one session')
    return ids


def requests(log):
    """What strongSwan was asked to do, by its own log, without requests that only read."""
    return {k: n for k, n in collections.Counter(re.findall(r'vici client \d+ requests: ([\w-]+)', '\n'.join(log))).items() if k not in READING}


def named_cas(conns):
    """The CAs a loaded connection names for the other end."""
    named = re.search(r' remote-1 \{[^{}]* cacerts=\[([^\]]*)\]\}', conns)
    need(named, 'the CAs a connection names cannot be read')
    found = re.findall(r'CN=(\S+?)(?= O=|$)', named[1])
    need(len(found) == named[1].count('CN='), 'the CAs a connection names cannot be read')
    return sorted(found)


def marker(packet, text, reply):
    """A: one half of a marker ping."""
    src, dst = (GATEWAY, PEER) if reply else (PEER, GATEWAY)
    return (packet['protocol'] == 1 and packet['body'][:1] == (b'\0' if reply else b'\x08')
            and (packet['src'], packet['dst']) == (src, dst) and text.encode() in packet['body'][8:])


def marked(packets, text):
    """A: the capture begins and ends with the marker ping and its reply."""
    return (len(packets) >= 4 and marker(packets[0], text, False) and marker(packets[1], text, True)
            and marker(packets[-2], text, False) and marker(packets[-1], text, True))


def pings(text):
    found = re.findall(r'^(\d+) packets transmitted, (\d+) received', text, re.M)
    need(len(found) == 1 and found[0][0] == '5', 'the ping output cannot be read')
    return int(found[0][1])


def pair_state(gw, peer):
    """C, points 1 to 5: the four identifiers if both ends describe one and the same tunnel."""
    for end, parts in (('the gateway', gw), ('the peer', peer)):
        s = sessions(parts['sas'])
        need(len(s) == 1 and s[0]['state'] == 'ESTABLISHED', f'{end} does not list exactly one established IKE session')
        need(len(s[0]['children']) == 1 and s[0]['children'][0]['state'] == 'INSTALLED', f'{end} does not list exactly one installed IPsec session')
    g, p = sessions(gw['sas'])[0], sessions(peer['sas'])[0]
    gc, pc = g['children'][0], p['children'][0]
    need(all((g['ispi'], g['rspi'], p['ispi'], p['rspi'], gc['spi_in'], gc['spi_out'], pc['spi_in'], pc['spi_out'])), 'an identifier is missing')
    need((g['ispi'], g['rspi']) == (p['ispi'], p['rspi']), 'the IKE identifiers differ between the ends')
    need((gc['spi_in'], gc['spi_out']) == (pc['spi_out'], pc['spi_in']), 'the IPsec identifiers do not match between the ends')
    expected = sorted(int(x, 16) for x in (pc['spi_in'], pc['spi_out']))
    for end, parts in (('gateway', gw), ('peer', peer)):
        need(kernel_spis(parts['state']) == expected, f'the kernel at the {end} does not hold exactly this tunnel')
    mine, theirs = f'[{PEER_SERVICE}/32]', f'[{GATEWAY_SERVICE}/32]'
    need((pc['local_ts'], pc['remote_ts']) == (mine, theirs) == (gc['remote_ts'], gc['local_ts']), 'the tunnel covers other addresses')
    return p['ispi'], p['rspi'], pc['spi_in'], pc['spi_out']


def no_tunnel(gw, peer):
    """E: nothing established, installed or held by a kernel. A half-open IKE entry is allowed."""
    for end, parts in (('gateway', gw), ('peer', peer)):
        for s in sessions(parts['sas']):
            need(s['state'] != 'ESTABLISHED' and all(c['state'] != 'INSTALLED' for c in s['children']), f'the {end} still lists a session')
        need(not kernel_spis(parts['state']), f'the kernel at the {end} still holds an IPsec state')


def nothing(gw, peer):
    """F, close: no session of any kind."""
    need(not sessions(gw['sas']) and not sessions(peer['sas']), 'a session is still listed')
    no_tunnel(gw, peer)


# ---- one attempt ----

class Attempt:
    def __init__(self, folder, number, passed, run):
        """`run` is what run.json says about the run: its run ID, image, revision and code hashes."""
        self.folder, self.n, self.passed, self.run = folder, number, passed, run

    def bytes(self, name):
        try:
            with open(os.path.join(self.folder, name), 'rb') as f:
                return f.read()
        except OSError:
            raise Unresolved(f'{name} is missing')

    def text(self, name):
        return self.bytes(name).decode('utf-8', 'replace')

    def listing(self, moment, end):
        parts = sections(self.text(f'{moment}.{end}.txt'))
        need(set(parts) == {'sas', 'state', 'policy', 'conns', 'certs', 'certlist'}, f'{moment}.{end}.txt is not complete')
        return parts

    def both(self, moment):
        return self.listing(moment, 'gw'), self.listing(moment, 'peer')

    def manifest(self):
        try:
            return json.loads(self.text('manifest.json'))
        except ValueError:
            raise Unresolved('manifest.json cannot be read')

    def capture(self, step):
        return frames(self.bytes(f'{step}.pcap'))

    def log(self, end, step):
        """The lines one end logged in one step."""
        steps = self.manifest()['steps']
        start = steps[step][f'{end}_log_line']
        stop = steps[step + 1][f'{end}_log_line'] if step + 1 < len(steps) else None
        return self.text(f'{end}.log').splitlines()[start:stop]


def of_session(lines, tag, number):
    """A: the lines of one IKE session, whether or not the tag is already in front of the number."""
    return [l for l in lines if re.search(r'<(?:%s\|)?%s> ' % (re.escape(tag), number), l)]


def once(lines, text, what):
    at = [i for i, l in enumerate(lines) if text in l]
    need(len(at) == 1, f'{what}: {len(at)} log lines, not 1')
    return at[0]


def owner(a, moment):
    """D, point 1: the certificate the peer has, as recorded just before a sign-in."""
    fields = {}
    for line in a.text(f'{moment}.own.txt').splitlines():
        key, eq, value = line.partition('=')
        if eq:
            need(key not in fields, f'{moment}.own.txt lists {key} twice')
            fields[key] = value
    text = a.text(f'{moment}.own.txt')
    need(fields.get('private-key') == 'matches', 'the peer certificate does not match its private key')
    need(re.search(r'^DNS:%s$' % re.escape(PEER_NAME), text, re.M), 'the peer certificate has another alternative name')
    need(all(fields.get(k) for k in ('sha256', 'serial', 'issuer', 'subject', 'public-key-sha256')), 'the peer certificate record is not complete')
    need(fields['subject'] == f'CN={PEER_NAME},O=open-lab', 'the peer certificate has another subject')
    return fields


def loaded(a, moment, which):
    """B, point 5: the peer has exactly one certificate of its own loaded, the expected one, with its key."""
    parts = a.listing(moment, 'peer')
    fields = owner(a, moment)
    need(fields['issuer'] == f'CN={OLD if which == "old" else NEW},O=open-lab', f'the peer does not have the {which} certificate')
    text = a.text(f'{moment}.own.txt')
    leaves = [e for e in re.split(r'\n\s*\n|(?=^\s*subject:)', parts['certlist'], flags=re.M) if f'CN={PEER_NAME}"' in (re.search(r'subject:.*', e) or [''])[0]]
    need(len(leaves) == 1 and 'has private key' in leaves[0], 'the peer does not have exactly one certificate of its own loaded with its key')
    need(parts['certlist'].count('has private key') == 1, 'the peer has another private key loaded')
    need(fingerprints(parts['certs']).count(fields['sha256']) == 1, 'the certificate the peer has loaded is not the one recorded')
    return fields['sha256'], text


def named(a, end):
    """The CAs this end must name for the other one."""
    return sorted(PLAN[a.n][1]) if end == 'gw' else ['gateway-ca']


def commands(a, m, tag, steps):
    """B: each step ran exactly its own commands, by the list run.py kept and by strongSwan's own logs."""
    load = [['gw', '--load-all', '--clear'], ['peer', '--load-all', '--clear']]
    need(m.get('setup') == load, 'the configuration was not loaded exactly once at each end before the attempt')
    for step in steps:
        expected = [['peer'] + [word.format(tag=tag) for word in c] for c in COMMANDS[step]]
        need(m['steps'][step].get('commands') == expected, f'step {step} did not run exactly its own commands')
        need(requests(a.log('peer', step)) == REQUESTS[step], f'the peer log shows other commands in step {step}')
        need(not requests(a.log('gw', step)), f'the gw log shows a command in step {step}')
    for end in ENDS:
        first = a.text(f'{end}.log').splitlines()[:m['steps'][0][f'{end}_log_line']]
        need(requests(first) == SETUP[end], f'the {end} log shows other commands before step 0')


def belongs(a):
    """A: every record belongs to this attempt."""
    m = a.manifest()
    tag = m.get('tag', '')
    need(re.fullmatch(r'p%da%d-[0-9a-f]{8}' % (a.passed, a.n), tag), 'the tag is not for this attempt')
    need((m.get('pass'), m.get('attempt')) == (a.passed, a.n), 'the manifest is for another attempt')
    for key in ('run', 'image', 'revision', 'code'):
        need(m.get(key) and m[key] == a.run.get(key), f'the {key} in the manifest is not that of this run')
    files = {f for f in os.listdir(a.folder) if f != 'manifest.json'}
    need(files == set(m['records']), 'the manifest does not list exactly the records in the folder')
    for name in sorted(files):
        need(hashlib.sha256(a.bytes(name)).hexdigest() == m['records'][name], f'{name} does not match its hash')
    need(not m.get('interrupted'), f'the attempt was interrupted: {m.get("interrupted")}')
    need(not m.get('not_started'), f'the attempt did not start: {m.get("not_started")}')
    steps = [0, 1, 2, 3] if a.n == 9 else [0]
    need([s['step'] for s in m['steps']] == steps, 'the steps are not the expected ones')
    need(all(s.get('start') and s.get('end') for s in m['steps']), 'a step has no start or end time')
    commands(a, m, tag, steps)
    moments = ['before', '0'] + (['1', '2', 'close', '3'] if a.n == 9 else [])
    for end in ENDS:
        for when in ('before', 'after'):
            conf = a.text(f'{when}.{end}.conf')
            need(re.findall(r'^connections \{ (\S+) \{|^  children \{ (\S+) \{', conf, re.M) == [(tag, ''), ('', tag)], f'the {end} configuration does not carry the tag')
            names = [n for l in re.findall(r'^ *cacerts = (.*?)(?: \})?$', conf, re.M) for n in l.split(', ')]
            need(sorted(names) == [f'{ca}.crt' for ca in named(a, end)], f'the {end} configuration names other CAs')
        need(a.bytes(f'before.{end}.conf') == a.bytes(f'after.{end}.conf'), f'the {end} configuration changed during the attempt')
        for moment in moments:
            parts = a.listing(moment, end)
            need(re.findall(r'^list-conn event \{(\S+) \{', parts['conns'], re.M) == [tag], f'the {end} did not load exactly the tagged connection')
            need(named_cas(parts['conns']) == named(a, end), f'the {end} names other CAs')
            need(parts['conns'] == a.listing('before', end)['conns'], f'the {end} connection changed during the attempt')
            for s in sessions(parts['sas']):
                need(s['name'] == tag and all(c['name'] == tag for c in s['children']), f'the {end} lists a session with another name')
        log = a.text(f'{end}.log')
        need(log.count('Starting IKE charon daemon') == 1, f'the {end} log is not from one fresh start')
        need(set(re.findall(r'<([^|>\s]+)\|\d+> ', log)) == {tag}, f'the {end} log names another connection')
    for step in steps:
        need(marked(a.capture(step), f'{tag}.{step}'), f'the capture of step {step} does not begin and end with its marker')
        dropped = re.findall(r'^(\d+) packets? dropped by (\w+)', a.text(f'{step}.capture.txt'), re.M)
        need('kernel' in [by for _, by in dropped] and all(n == '0' for n, _ in dropped), f'the capture of step {step} may have lost packets')
    return tag


def before(a):
    """B: what must hold before each attempt."""
    gw, peer = a.both('before')
    nothing(gw, peer)
    for parts in (gw, peer):
        need(not re.search(r'^\s+dir ', parts['policy'], re.M), 'a kernel still holds a tunnel policy')
    need(pings(a.text('before.ping')) == 0, 'test traffic passed before the attempt')
    need(named_cas(gw['conns']) == named(a, 'gw'), 'the gateway names other CAs')
    loaded(a, 'before', PLAN[a.n][0])


def connected(a, moment, packets):
    """C. `moment` is also the step. The counters start at zero, so after each set of five pings they must show exactly `packets`."""
    gw, peer = a.both(moment)
    identifiers = pair_state(gw, peer)
    need(pings(a.text(f'{moment}.ping')) == 5, 'not all test pings passed')
    for end, parts in (('gateway', gw), ('peer', peer)):
        child = sessions(parts['sas'])[0]['children'][0]
        need((child['packets_in'], child['packets_out']) == (str(packets), str(packets)),
             f'the counters at the {end} show {child["packets_in"]} in and {child["packets_out"]} out, not {packets}')
    expected = {('peer', int(identifiers[3], 16)): 5, ('gw', int(identifiers[2], 16)): 5}
    need(esp_packets(a.capture(int(moment))) == expected, 'the capture does not show exactly five ESP packets each way for this tunnel')
    return identifiers


def sign_in(a, tag, step, which, just_before):
    """D: which certificate one sign-in used. Returns the gateway's log lines for it and its IKE identifiers."""
    mine, _ = loaded(a, just_before, which)
    gw_log, peer_log = a.log('gw', step), a.log('peer', step)
    chosen = [l for l in gw_log if 'selected peer config' in l and 'unacceptable' not in l]
    need(len(chosen) == 1, f'the gateway matched a connection {len(chosen)} times, not once')
    number = re.search(r"<%s\|(\d+)> selected peer config '%s'$" % (re.escape(tag), re.escape(tag)), chosen[0])
    need(number, 'the gateway matched another connection')
    lines = of_session(gw_log, tag, number[1])
    once(gw_log, 'received end entity cert', 'certificate received by the gateway')
    once(lines, 'received end entity cert', 'certificate received in this session')
    once(peer_log, 'sending end entity cert', 'certificate sent by the peer')
    had = fingerprints(a.listing(just_before, 'gw')['certs'])
    has = fingerprints(a.listing(str(step), 'gw')['certs'])
    need(set(had) <= set(has), 'the gateway lost a certificate during the sign-in')
    need([c for c in has if c not in had] == [mine], 'the gateway did not gain exactly the certificate the peer has')
    ca = OLD if which == 'old' else NEW
    need(lines[once(lines, 'using trusted ca certificate', 'issuing CA')].endswith(f'using trusted ca certificate "O=open-lab, CN={ca}"'), 'the gateway log names another issuer')
    return lines, sign_in_exchange(a.capture(step))


def refused(a, step, lines, cas):
    """E."""
    order = [once(lines, 'using trusted ca certificate', 'issuing CA'),
             once(lines, f"authentication of '{PEER_NAME}' with ", 'signature'),
             once(lines, 'constraint check failed: peer not authenticated by CA', 'CA restriction'),
             once(lines, 'generating IKE_AUTH response 1 [ N(AUTH_FAILED) ]', 'refusal')]
    need(order == sorted(order), 'the refusal lines are in another order')
    need(lines[order[1]].endswith(' successful'), 'the signature was not successful')
    need(len(cas) == 1 and lines[order[2]].endswith(f"peer not authenticated by CA 'O=open-lab, CN={cas[0]}'"), 'the refusal names another CA')
    once(a.log('peer', step), 'received AUTHENTICATION_FAILED notify error', 'refusal seen by the peer')
    for end in ENDS:
        need(not any('established between' in l for l in a.log(end, step)), f'the {end} log shows an established session')
    no_tunnel(*a.both(str(step)))
    need(not esp_packets(a.capture(step)), 'the capture shows an ESP packet')
    need(pings(a.text(f'{step}.ping')) == 0, 'test traffic passed after the refusal')


def was_refused(lines):
    return any('constraint check failed' in l for l in lines)


def renewed(a, old):
    """F, step 2."""
    new = connected(a, '2', 15)
    need(new[0] != old[0] and new[1] != old[1], 'the IKE identifiers did not both change')
    need(new[2:] == old[2:], 'the IPsec identifiers changed')
    messages = ike_messages(a.capture(2))
    need(not any(x['exchange'] in ('IKE_AUTH', 'IKE_SA_INIT') for x in messages), 'the renewal shows a new sign-in')
    exchange = [x for x in messages if x['exchange'] == 'CREATE_CHILD_SA']
    need(sorted((x['kind'], x['sender']) for x in exchange) == [('request', 'peer'), ('response', 'gw')]
         and len({x['number'] for x in exchange}) == 1 and {(x['ispi'], x['rspi']) for x in exchange} == {old[:2]},
         'the renewal is not exactly one CREATE_CHILD_SA exchange, started by the peer in the old session')
    log = a.log('peer', 2)
    request = once(log, 'generating CREATE_CHILD_SA request', 'renewal request')
    need('TSi' not in log[request] and 'TSr' not in log[request], 'the request carries traffic selectors')
    need(once(log, '] rekeyed between', 'renewal') > request, 'the renewal lines are in another order')


def judge(a):
    """The verdict on one attempt. For attempt 9, `start` is the verdict on its first connection."""
    result = dict(attempt=a.n, verdict=UNRESOLVED, reason='', start=None)
    try:
        tag = belongs(a)
        before(a)
        which, cas = PLAN[a.n]
        lines, wire = sign_in(a, tag, 0, which, 'before')
        if was_refused(lines):
            refused(a, 0, lines, cas)
            need(a.n != 9, 'the start was refused')
            result['verdict'] = REFUSED
            return result
        ids = connected(a, '0', 5)
        need(ids[:2] == wire, 'the capture shows another IKE session')
        if a.n != 9:
            result['verdict'] = CONNECTED
            return result
        result['start'] = CONNECTED
        loaded(a, '1', 'new')
        need(owner(a, 'before')['public-key-sha256'] == owner(a, '1')['public-key-sha256'], 'the peer changed its key as well')
        need(connected(a, '1', 10) == ids, 'an identifier changed at the switch')
        renewed(a, ids)
        nothing(*a.both('close'))
        need(pings(a.text('close.ping')) == 0, 'test traffic passed after the close')
        lines, _ = sign_in(a, tag, 3, 'new', 'close')
        need(was_refused(lines), 'the restart was not refused because of a CA')
        refused(a, 3, lines, cas)
        result['verdict'] = STAYED_UP
    except Unresolved as e:
        result['reason'] = str(e)
    except Exception as e:                                     # G: unreadable means Unresolved
        result['reason'] = f'a record could not be read ({type(e).__name__}: {e})'
    return result


# ---- the whole run ----

def shared(attempts):
    """A, point 4: attempts that share a tag or an IKE session with another attempt."""
    seen, bad = {}, {}
    for a in attempts:
        keys = set()
        try:
            keys.add(a.manifest()['tag'])
        except (Unresolved, KeyError):
            pass
        for name in sorted(os.listdir(a.folder)) if os.path.isdir(a.folder) else []:
            if name.endswith('.pcap'):
                try:
                    keys |= {m['ispi'] for m in ike_messages(frames(a.bytes(name)))}
                except Exception:                              # judge() reports a capture that cannot be read
                    pass
        for k in keys:
            for other in seen.setdefault(k, []):
                bad.setdefault(id(a), (a, []))[1].append(k)
                bad.setdefault(id(other), (other, []))[1].append(k)
            seen[k].append(a)
    return [(a, sorted(set(keys))) for a, keys in bad.values()]


def answers(v):
    """The plan's table "How attempts answer the questions", for one pass."""
    def say(yes, used):
        if yes:
            return 'Yes'
        return UNRESOLVED if any(v[n]['verdict'] == UNRESOLVED for n in used) else 'Not yes'
    is_ = lambda n, what: v[n]['verdict'] == what
    first = say(is_(1, CONNECTED) and is_(2, REFUSED) and is_(3, CONNECTED) and is_(4, CONNECTED) and v[9]['start'] == CONNECTED,
                [1, 2, 3, 4] + ([9] if v[9]['start'] != CONNECTED else []))
    return {1: first, 2: say(all(is_(n, CONNECTED) for n in (6, 7, 8)) and is_(5, REFUSED), [5, 6, 7, 8]), 3: say(is_(9, STAYED_UP), [9])}


def observations(a):
    """The two things the plan records without a pass or fail. They never change a verdict."""
    try:
        peer = [l.split('> ', 1)[-1] for l in a.log('peer', 3 if a.n == 9 else 0)]
        at = [i for i, l in enumerate(peer) if 'parsed IKE_AUTH response' in l]
        asked = sorted(set(re.findall(r'sending cert request for "O=open-lab, CN=([^"]+)"', '\n'.join(a.log('gw', 0)))))
        return dict(peer_log_after_reply=peer[at[0]:] if at else [], gateway_asks_for=asked)
    except Exception as e:
        return dict(not_readable=str(e))


def read_run(root):
    """What run.json says, and why it cannot be trusted, if so."""
    try:
        with open(os.path.join(root, 'run.json')) as f:
            run = json.load(f)
        need(isinstance(run, dict) and isinstance(run.get('code'), dict), 'it is not complete')
        need(run.get('run') == os.path.basename(os.path.abspath(root)), 'it is for another run')
        if run.get('test_only') is not True:                   # a formal run
            need(run.get('test_only') is False and re.fullmatch(r'[0-9a-f]{40}', str(run.get('revision'))), 'it names no approved revision')
            need(run.get('image') == QUALIFIED_IMAGE, 'its image did not pass the preflight')
        for name in ('run.py', 'lab-node.sh'):
            with open(os.path.join(HERE, name), 'rb') as f:
                need(hashlib.sha256(f.read()).hexdigest() == run['code'].get(name), f'it was made with another {name}')
        return run, []
    except Exception as e:                                     # G: unreadable means Unresolved
        return {}, [f'run.json cannot be used: {e}']


def check_seal(root):
    """Why the seal does not cover exactly the records there are, if so."""
    try:
        with open(os.path.join(root, 'SHA256SUMS')) as f:
            lines = f.read().splitlines()
        seal = {}
        for line in lines:
            entry = re.fullmatch(r'([0-9a-f]{64})  (\S.*)', line)
            need(entry, 'it has a line that cannot be read')
            need(entry[2] not in seal, f'it lists {entry[2]} twice')
            seal[entry[2]] = entry[1]
        present = {os.path.relpath(os.path.join(d, n), root).replace(os.sep, '/') for d, _, names in os.walk(root) for n in names} - {'SHA256SUMS'}
        need(present == set(seal), 'it does not list exactly the records: ' + ', '.join(sorted(present ^ set(seal))[:3]))
        for name in sorted(present):
            with open(os.path.join(root, name), 'rb') as f:
                need(hashlib.sha256(f.read()).hexdigest() == seal[name], f'{name} was changed')
        return []
    except Exception as e:                                     # G: unreadable means Unresolved
        return [f'the seal of the run does not hold: {e}']


def analyse(root):
    run, problems = read_run(root)
    problems += check_seal(root)
    passes, everything = {}, []
    for p in range(1, 4):
        group = {n: Attempt(os.path.join(root, f'p{p}', f'a{n}'), n, p, run) for n in PLAN}
        everything += group.values()
        passes[p] = {n: judge(a) for n, a in group.items()}
    for a, keys in shared(everything):
        passes[a.passed][a.n].update(verdict=UNRESOLVED, start=None, reason='shares ' + ', '.join(keys) + ' with another attempt')
    if problems:
        for v in passes.values():
            for r in v.values():
                r.update(verdict=UNRESOLVED, start=None, reason='; '.join(problems))
    per_pass = {p: answers(v) for p, v in passes.items()}
    overall = {}
    for q in (1, 2, 3):
        found = {per_pass[p][q] for p in per_pass}
        overall[q] = found.pop() if len(found) == 1 else UNRESOLVED
    seen = {f'p{a.passed}a{a.n}': observations(a) for a in everything
            if passes[a.passed][a.n]['verdict'] in (REFUSED, STAYED_UP)}
    with open(os.path.abspath(__file__), 'rb') as f:           # a later correction of this file must be visible
        same = hashlib.sha256(f.read()).hexdigest() == run.get('code', {}).get('analyse.py')
    return dict(run=os.path.basename(os.path.abspath(root)), test_only=run.get('test_only') is not False, approved_analysis=same, passes=passes, per_pass=per_pass, answers=overall, observations=seen)


def report(result):
    out = [f'Run {result["run"]}']
    if result['test_only']:
        out.append('TEST ONLY. This is not a formal run, and its results must not be reported.')
    if not result['approved_analysis']:
        out.append('NOTE: analyse.py is not the version that was in place when the run was made.')
    for p, verdicts in result['passes'].items():
        out += ['', f'Pass {p}']
        for n, v in verdicts.items():
            start = ' (the start connected)' if v['start'] and v['verdict'] == UNRESOLVED else ''
            out.append(f'  Attempt {n}: {v["verdict"]}{start}' + (f'. Reason: {v["reason"]}' if v['reason'] else ''))
        out.append('  Questions: ' + ', '.join(f'{q} {a}' for q, a in result['per_pass'][p].items()))
    out += ['', 'All three passes together']
    for q, text in ((1, 'Does the gateway owner have to act first?'), (2, 'Can the peer move at its own time during an overlap?'), (3, 'Can the failure come late?')):
        out.append(f'  {q}. {text} {result["answers"][q]}')
    out += ['', 'This is the automatic result. The reviewer judges the raw records against the same rules.']
    return '\n'.join(out) + '\n'


if __name__ == '__main__':
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit(__doc__)
    folder = sys.argv[1].rstrip('/')
    outcome = analyse(folder)
    with open(folder + '-verdicts.json', 'w') as f:
        json.dump(outcome, f, indent=1)
    with open(folder + '-verdicts.txt', 'w') as f:
        f.write(report(outcome))
    print(report(outcome), end='')
