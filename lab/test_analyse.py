#!/usr/bin/env python3
"""Tries analyse.py on one recorded pass and on deliberately wrong copies of it.

Usage: python3 test_analyse.py [example-run]
Every wrong copy must be caught for the reason given in the table. The hashes are renewed after each change, so the
rules themselves have to catch it, not only the hash. The example run is a trial of one pass, not evidence.
"""
import json, os, re, shutil, struct, sys, tempfile

import analyse
from analyse import Attempt, CONNECTED, REFUSED, STAYED_UP, UNRESOLVED
from run import sha256, seal

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'example-run')
work = tempfile.mkdtemp(prefix='openlab1-test-')
with open(os.path.join(SOURCE, 'run.json')) as f:
    RUN = json.load(f)
# The example may be older than the code next to it, so the copies get the hashes of the present code
RUN['code'] = {name: sha256(open(os.path.join(HERE, name), 'rb').read()) for name in RUN['code']}
ROOT = os.path.join(work, RUN['run'])
EXPECTED = {1: CONNECTED, 2: REFUSED, 3: CONNECTED, 4: CONNECTED, 5: REFUSED, 6: CONNECTED, 7: CONNECTED, 8: CONNECTED, 9: STAYED_UP}
failures = []


def path(n, name=''):
    return os.path.join(ROOT, 'p1', f'a{n}', name)

def get(n, name):
    with open(path(n, name), 'rb') as f:
        return f.read()

def put(n, name, data):
    with open(path(n, name), 'wb') as f:
        f.write(data)

def manifest(n, change=None):
    m = json.loads(get(n, 'manifest.json'))
    if change:
        change(m)
    m['records'] = {f: sha256(get(n, f)) for f in sorted(os.listdir(path(n))) if f != 'manifest.json'}
    put(n, 'manifest.json', json.dumps(m).encode())
    return m

def tag(n):
    return json.loads(get(n, 'manifest.json'))['tag']

def edit(n, name, old, new, times=1):
    data = get(n, name)
    assert old.encode() in data, f'{name} of attempt {n} has no {old!r}'
    put(n, name, data.replace(old.encode(), new.encode(), times))

def line(n, name, text, copies, last=False):
    """Repeats a log line `copies` times; 0 removes it."""
    lines = get(n, name).decode().splitlines(True)
    at = [i for i, l in enumerate(lines) if text in l]
    assert at, f'{name} of attempt {n} has no line with {text!r}'
    i = at[-1 if last else 0]
    lines[i:i + 1] = [lines[i]] * copies
    put(n, name, ''.join(lines).encode())

def swap_lines(n, name, first, second):
    lines = get(n, name).decode().splitlines(True)
    i, j = (next(k for k, l in enumerate(lines) if t in l) for t in (first, second))
    lines[i], lines[j] = lines[j], lines[i]
    put(n, name, ''.join(lines).encode())

def copy(source, target, *names):
    for name in names:
        put(target, name, get(source, name))

def relabel(source, target):
    """Copies a whole attempt and rewrites its number and tag everywhere, as a careless relabel would."""
    old, new = tag(source).encode(), tag(target).encode()
    shutil.rmtree(path(target))
    shutil.copytree(path(source), path(target))
    for name in os.listdir(path(target)):
        put(target, name, get(target, name).replace(old, new))
    manifest(target, lambda m: m.update(attempt=target))

# captures: each record is a 16-byte header, then Ethernet (14), IPv4 (20), UDP (8), then IKE, after four zero bytes on port 4500

def records(data):
    at, out = 24, []
    while at < len(data):
        size = struct.unpack('<I', data[at + 8:at + 12])[0]
        out.append(data[at:at + 16 + size])
        at += 16 + size
    return out

def ike(record):
    """Offset of the IKE header in a record, or None."""
    f = record[16:]
    if len(f) < 74 or f[12:14] != b'\x08\0' or f[23] != 17:
        return None
    ports = struct.unpack('>HH', f[34:38])
    if 4500 in ports:
        return 16 + 46 if f[42:46] == b'\0\0\0\0' else None
    return 16 + 42 if 500 in ports else None

def capture(n, step, change):
    data = get(n, f'{step}.pcap')
    put(n, f'{step}.pcap', data[:24] + b''.join(b''.join(change(r)) for r in records(data)))

def exchange(record, number, response=None):
    at = ike(record)
    return at is not None and record[at + 18] == number and (response is None or bool(record[at + 19] & 0x20) == response)

def altered(record, offset, value=None, flip=0):
    r = bytearray(record)
    at = ike(record) + offset
    r[at] = (r[at] if value is None else value) ^ flip
    return bytes(r)

def reversed_direction(record):
    """The same message sent by the other end: Ethernet, IPv4 and UDP addresses swapped, and the flag that goes with it."""
    r = bytearray(record)
    f = 16
    r[f:f + 6], r[f + 6:f + 12] = record[f + 6:f + 12], record[f:f + 6]
    r[f + 26:f + 30], r[f + 30:f + 34] = record[f + 30:f + 34], record[f + 26:f + 30]
    at = ike(record)
    r[at + 19] ^= 0x08
    r[-1] ^= 1                                                 # another message, so its content differs too
    return bytes(r)

def spi(n, moment, key, ike_level=False):
    s = analyse.sessions(analyse.sections(get(n, f'{moment}.peer.txt').decode())['sas'])[0]
    return s[key] if ike_level else s['children'][0][key]

def other_esp(n, moment):
    old = spi(n, moment, 'spi_in')
    for end in ('gw', 'peer'):
        edit(n, f'{moment}.{end}.txt', old, 'c0ffee11', -1)
    data = get(n, f'{moment}.pcap')                            # the capture changes with it, so that only the identifier rule can object
    put(n, f'{moment}.pcap', data[:24] + b''.join(r.replace(bytes.fromhex(old), bytes.fromhex('c0ffee11')) if is_esp(r) else r for r in records(data)))

def same_ike(n):
    for key in ('ispi',):
        for end in ('gw', 'peer'):
            edit(n, f'2.{end}.txt', spi(n, '2', key, True), spi(n, '1', key, True), -1)

def drop_section(n, name, section):
    text = get(n, name).decode()
    put(n, name, re.sub(r'=== %s\n.*?(?==== |\Z)' % section, '', text, flags=re.S).encode())

def two_cas_named(n):
    for moment in ('before', '0'):
        edit(n, f'{moment}.gw.txt', 'CN=old-ca]', 'CN=old-ca O=open-lab, CN=new-ca]')

def gateway_configuration(n, *whens):
    for when in whens:
        edit(n, f'{when}.gw.conf', 'cacerts = old-ca.crt', 'cacerts = new-ca.crt')

def command(n, step, change):
    manifest(n, lambda m: change(m['steps'][step]['commands']))

def logged_request(n, name, step, request):
    """Adds a request to strongSwan's log at the start of a step, and moves the later steps down by one line. Step -1 is before step 0."""
    end = name[:-4]
    m = json.loads(get(n, 'manifest.json'))
    at = m['steps'][step][f'{end}_log_line'] if step >= 0 else m['steps'][0][f'{end}_log_line']
    lines = get(n, name).decode().splitlines(True)
    lines.insert(at, f'2026-01-01T00:00:00 09[CFG] vici client 99 requests: {request}\n')
    put(n, name, ''.join(lines).encode())
    def move(m):
        for s in m['steps'][max(step + 1, 0):]:
            s[f'{end}_log_line'] += 1
    manifest(n, move)

def later_request(n):
    """Moves the IKE_AUTH request behind its response."""
    data = get(n, '0.pcap')
    found = records(data)
    request = next(r for r in found if exchange(r, 35, False))
    found.remove(request)
    found.insert(next(i for i, r in enumerate(found) if exchange(r, 35, True)) + 1, request)
    put(n, '0.pcap', data[:24] + b''.join(found))

def is_esp(record):
    return len(record) > 60 and record[28:30] == b'\x08\0' and record[16 + 23] == 50

def esp_from_gateway(record):
    return is_esp(record) and record[42:46] == bytes([10, 77, 0, 11])

def borrowed_esp(n):
    """Puts an ESP packet of attempt 1 into the capture of a refusal."""
    packet = next(r for r in records(get(1, '0.pcap')) if is_esp(r))
    capture(n, 0, lambda r: [r, packet] if exchange(r, 35, True) else [r])


GATEWAY_LOG, PEER_LOG = 'gw.log', 'peer.log'
WRONG = [  # (what is wrong, attempt to judge, how to make it, part of the reason it must give)
    ('attempt 4 filed as attempt 8', 8, lambda: (shutil.rmtree(path(8)), shutil.copytree(path(4), path(8))), 'tag is not for this attempt'),
    ('attempt 4 log inside attempt 8', 8, lambda: copy(4, 8, GATEWAY_LOG), 'log names another connection'),
    ('attempt 4 capture inside attempt 8', 8, lambda: copy(4, 8, '0.pcap'), 'begin and end with its marker'),
    ('attempt 4 listings inside attempt 8', 8, lambda: copy(4, 8, '0.gw.txt', '0.peer.txt'), 'exactly the tagged connection'),
    ('attempt 4 configuration inside attempt 8', 8, lambda: copy(4, 8, 'before.gw.conf'), 'configuration does not carry the tag'),
    ('two starts in one log', 8, lambda: line(8, GATEWAY_LOG, 'Starting IKE charon daemon', 2), 'one fresh start'),
    ('capture cut short', 8, lambda: put(8, '0.pcap', get(8, '0.pcap')[:-60]), 'cut off'),
    ('end marker missing', 8, lambda: put(8, '0.pcap', get(8, '0.pcap')[:24] + b''.join(records(get(8, '0.pcap'))[:-4])), 'begin and end with its marker'),
    ('capture of step 1 used for step 2', 9, lambda: put(9, '2.pcap', get(9, '1.pcap')), 'begin and end with its marker'),
    ('record missing', 1, lambda: os.remove(path(1, '0.gw.txt')), 'is missing'),
    ('part of a listing missing', 1, lambda: drop_section(1, '0.gw.txt', 'state'), 'is not complete'),
    ('session before the attempt', 1, lambda: put(1, 'before.gw.txt', get(1, '0.gw.txt')), 'still listed'),
    ('traffic before the attempt', 1, lambda: put(1, 'before.ping', get(1, '0.ping')), 'before the attempt'),
    ('IKE_AUTH response missing from the capture', 1, lambda: capture(1, 0, lambda r: [] if exchange(r, 35, True) else [r]), 'one IKE_AUTH request and response'),
    ('IKE_AUTH request missing from the capture', 2, lambda: capture(2, 0, lambda r: [] if exchange(r, 35, False) else [r]), 'one IKE_AUTH request and response'),
    ('IKE_SA_INIT and ESP missing from the capture', 1, lambda: capture(1, 0, lambda r: [] if exchange(r, 34) or is_esp(r) else [r]), 'one IKE_SA_INIT request and response'),
    ('IKE_SA_INIT response missing from the capture', 2, lambda: capture(2, 0, lambda r: [] if exchange(r, 34, True) else [r]), 'one IKE_SA_INIT request and response'),
    ('IKE_AUTH of another session', 1, lambda: capture(1, 0, lambda r: [altered(r, 0, flip=1)] if exchange(r, 35) else [r]), 'not from one session'),
    ('sign-in messages in another order', 1, lambda: later_request(1), 'another order'),
    ('ESP missing from the capture', 1, lambda: capture(1, 0, lambda r: [] if is_esp(r) else [r]), 'five ESP packets each way'),
    ('ESP in one direction only', 1, lambda: capture(1, 0, lambda r: [] if esp_from_gateway(r) else [r]), 'five ESP packets each way'),
    ('ESP missing after the switch', 9, lambda: capture(9, 1, lambda r: [] if is_esp(r) else [r]), 'five ESP packets each way'),
    ('ESP missing after the renewal', 9, lambda: capture(9, 2, lambda r: [] if is_esp(r) else [r]), 'five ESP packets each way'),
    ('ESP packet in a refusal', 2, lambda: borrowed_esp(2), 'shows an ESP packet'),
    ('IKE_AUTH response missing at the restart', 9, lambda: capture(9, 3, lambda r: [] if exchange(r, 35, True) else [r]), 'one IKE_AUTH request and response'),
    ('capture program dropped a packet', 1, lambda: edit(1, '0.capture.txt', '0 packets dropped by kernel', '1 packet dropped by kernel'), 'may have lost packets'),
    ('capture statistics missing', 1, lambda: put(1, '0.capture.txt', b''), 'may have lost packets'),
    ('attempt from another run', 1, lambda: manifest(1, lambda m: m.update(run='openlab1-20260101T000000Z')), 'the run in the manifest'),
    ('attempt made with another image', 1, lambda: manifest(1, lambda m: m.update(image='sha256:' + '0' * 64)), 'the image in the manifest'),
    ('attempt made from another revision', 1, lambda: manifest(1, lambda m: m.update(revision='0' * 40)), 'the revision in the manifest'),
    ('attempt made with other code', 1, lambda: manifest(1, lambda m: m['code'].update({'run.py': '0' * 64})), 'the code in the manifest'),
    ('two initiates recorded', 1, lambda: command(1, 0, lambda c: c.append(c[0])), 'its own commands'),
    ('two initiates in the peer log only', 1, lambda: logged_request(1, 'peer.log', 0, 'initiate'), 'other commands in step 0'),
    ('initiate during the switch', 9, lambda: logged_request(9, 'peer.log', 1, 'initiate'), 'other commands in step 1'),
    ('second renewal in the peer log', 9, lambda: logged_request(9, 'peer.log', 2, 'rekey'), 'other commands in step 2'),
    ('gateway given a new configuration during the attempt', 9, lambda: logged_request(9, 'gw.log', 1, 'load-conn'), 'gw log shows a command in step 1'),
    ('gateway credentials cleared again before step 0', 1, lambda: logged_request(1, 'gw.log', -1, 'clear-creds'), 'gw log shows other commands before step 0'),
    ('peer credentials cleared again before step 0', 1, lambda: logged_request(1, 'peer.log', -1, 'clear-creds'), 'peer log shows other commands before step 0'),
    ('one more certificate loaded at the gateway', 2, lambda: logged_request(2, 'gw.log', -1, 'load-cert'), 'gw log shows other commands before step 0'),
    ('one more certificate loaded at the peer', 2, lambda: logged_request(2, 'peer.log', -1, 'load-cert'), 'peer log shows other commands before step 0'),
    ('unknown command before step 0', 1, lambda: logged_request(1, 'gw.log', -1, 'something-new'), 'gw log shows other commands before step 0'),
    ('certificate not loaded at the gateway', 1, lambda: line(1, 'gw.log', 'requests: load-cert', 0), 'other commands before step 0'),
    ('restart without a terminate', 9, lambda: command(9, 3, lambda c: c.pop(0)), 'its own commands'),
    ('configuration loaded twice', 1, lambda: manifest(1, lambda m: m['setup'].append(m['setup'][0])), 'loaded exactly once'),
    ('gateway configuration names another CA afterwards', 1, lambda: gateway_configuration(1, 'after'), 'names other CAs'),
    ('gateway configuration names another CA throughout', 1, lambda: gateway_configuration(1, 'before', 'after'), 'names other CAs'),
    ('configuration changed in another way', 1, lambda: edit(1, 'after.gw.conf', 'version = 2', 'version = 0'), 'changed during the attempt'),
    ('gateway names another CA in a later listing', 9, lambda: edit(9, 'close.gw.txt', 'CN=old-ca]', 'CN=new-ca]'), 'names other CAs'),
    ('loaded connection changed in another way', 9, lambda: edit(9, '2.gw.txt', 'rekey_time=14400', 'rekey_time=1440'), 'connection changed during'),
    ('gateway names two CAs in attempt 2', 2, lambda: two_cas_named(2), 'names other CAs'),
    ('peer key does not match its certificate', 1, lambda: edit(1, 'before.own.txt', 'private-key=matches', 'private-key=DIFFERENT'), 'does not match its private key'),
    ('another certificate recorded than loaded', 1, lambda: copy(2, 1, 'before.own.txt'), 'does not have the old certificate'),
    ('only four pings passed', 1, lambda: edit(1, '0.ping', '5 received', '4 received'), 'not all test pings'),
    ('counter out by one', 1, lambda: edit(1, '0.gw.txt', 'packets-in=5', 'packets-in=6'), 'counters'),
    ('IPsec session not installed', 1, lambda: edit(1, '0.gw.txt', 'state=INSTALLED', 'state=REKEYED'), 'installed IPsec session'),
    ('kernel holds another state', 1, lambda: edit(1, '0.gw.txt', 'spi 0x', 'spi 0x1'), 'kernel at the gateway'),
    ('ends describe different sessions', 1, lambda: edit(1, '0.gw.txt', spi(1, '0', 'ispi', True), '00000000000000aa'), 'IKE identifiers differ'),
    ('capture of another session', 7, lambda: [edit(7, f'0.{e}.txt', spi(7, '0', 'ispi', True), '00000000000000aa') for e in ('gw', 'peer')], 'another IKE session'),
    ('certificate received twice in one sign-in', 1, lambda: line(1, GATEWAY_LOG, 'received end entity cert', 2), '2 log lines'),
    ('certificate sent twice in one sign-in', 1, lambda: line(1, PEER_LOG, 'sending end entity cert', 2), '2 log lines'),
    ('gateway log names another issuer', 1, lambda: edit(1, GATEWAY_LOG, 'using trusted ca certificate "O=open-lab, CN=old-ca"', 'using trusted ca certificate "O=open-lab, CN=new-ca"'), 'another issuer'),
    ('gateway gained no certificate', 1, lambda: put(1, 'before.gw.txt', re.sub(rb'=== certs\n.*?(?==== )', re.search(rb'=== certs\n.*?(?==== )', get(1, '0.gw.txt'), re.S)[0].replace(b'\\', b'\\\\'), get(1, 'before.gw.txt'), flags=re.S)), 'did not gain exactly'),
    ('refusal without the CA line', 2, lambda: line(2, GATEWAY_LOG, 'constraint check failed', 0), 'established IKE session'),
    ('CA line logged twice', 2, lambda: line(2, GATEWAY_LOG, 'constraint check failed', 2), '2 log lines'),
    ('refusal names the wrong CA', 2, lambda: edit(2, GATEWAY_LOG, "not authenticated by CA 'O=open-lab, CN=old-ca'", "not authenticated by CA 'O=open-lab, CN=new-ca'"), 'names another CA'),
    ('signature not successful', 2, lambda: edit(2, GATEWAY_LOG, 'ECDSA_WITH_SHA256_DER successful', 'ECDSA_WITH_SHA256_DER failed', -1), 'not successful'),
    ('refusal lines in another order', 2, lambda: swap_lines(2, GATEWAY_LOG, "authentication of 'peer.lab.invalid' with", 'constraint check failed'), 'another order'),
    ('peer did not log the refusal', 2, lambda: line(2, PEER_LOG, 'received AUTHENTICATION_FAILED', 0), '0 log lines'),
    ('traffic passed after a refusal', 2, lambda: put(2, '0.ping', get(1, '0.ping')), 'after the refusal'),
    ('kernel state left after a refusal', 2, lambda: edit(2, '0.peer.txt', '=== state\n', '=== state\nsrc 10.77.0.11 dst 10.77.0.12\n\tproto esp spi 0x1234 reqid 1 mode tunnel\n'), 'still holds'),
    ('old certificate still loaded after the switch', 9, lambda: copy(9, 9) or put(9, '1.own.txt', get(9, 'before.own.txt')), 'does not have the new certificate'),
    ('identifier changed at the switch', 9, lambda: [edit(9, f'{m}.{e}.txt', spi(9, '1', 'rspi', True), '00000000000000bb') for m in ('1',) for e in ('gw', 'peer')], 'changed at the switch'),
    ('listing of step 1 used for step 2', 9, lambda: [put(9, f'2.{e}.txt', get(9, f'1.{e}.txt')) for e in ('gw', 'peer')], 'counters'),
    ('one IKE identifier did not change', 9, lambda: same_ike(9), 'did not both change'),
    ('IPsec identifiers changed in the renewal', 9, lambda: other_esp(9, '2'), 'IPsec identifiers changed'),
    ('another command used for the renewal', 9, lambda: command(9, 2, lambda c: c[0].insert(1, '--reauth')), 'its own commands'),
    ('renewal carries traffic selectors', 9, lambda: edit(9, PEER_LOG, 'generating CREATE_CHILD_SA request 2 [ SA No KE ]', 'generating CREATE_CHILD_SA request 2 [ SA No KE TSi TSr ]'), 'traffic selectors'),
    ('two different renewal requests with one number', 9, lambda: capture(9, 2, lambda r: [r, altered(r, 40, flip=1)] if exchange(r, 36, False) else [r]), 'share one identity'),
    ('a second renewal exchange', 9, lambda: capture(9, 2, lambda r: [r, altered(r, 23, flip=8)] if exchange(r, 36) else [r]), 'exactly one CREATE_CHILD_SA'),
    ('renewal without a response', 9, lambda: capture(9, 2, lambda r: [] if exchange(r, 36, True) else [r]), 'exactly one CREATE_CHILD_SA'),
    ('a new sign-in inside the renewal', 9, lambda: capture(9, 2, lambda r: [r, altered(r, 18, value=35)] if exchange(r, 36) else [r]), 'new sign-in'),
    ('session left after the close', 9, lambda: [put(9, f'close.{e}.txt', get(9, f'2.{e}.txt')) for e in ('gw', 'peer')], 'still listed'),
    ('restart received the old certificate', 9, lambda: put(9, '3.gw.txt', get(9, 'close.gw.txt')), 'did not gain exactly'),
    ('restart was not refused', 9, lambda: line(9, GATEWAY_LOG, 'constraint check failed', 0), 'was not refused'),
    ('attempt was interrupted', 1, lambda: manifest(1, lambda m: m.update(interrupted='test')), 'was interrupted'),
]


def opposite_request():
    """A gateway request with the same IKE identifiers, exchange type and number as a peer request is another message."""
    capture(9, 2, lambda r: [r, reversed_direction(r)] if exchange(r, 37, False) else [r])

CORRECT = [  # changes that must not change the verdict
    ('identical repeats of every ESP packet', 1, lambda: capture(1, 0, lambda r: [r, r] if is_esp(r) else [r])),
    ('identical repeats of every IKE message', 1, lambda: capture(1, 0, lambda r: [r, r] if ike(r) else [r])),
    ('identical repeats of every IKE message', 2, lambda: capture(2, 0, lambda r: [r, r] if ike(r) else [r])),
    ('identical repeats of every IKE message', 9, lambda: [capture(9, s, lambda r: [r, r] if ike(r) else [r]) for s in range(4)]),
    ('gateway request that shares a message number with the peer', 9, opposite_request),
    ('more requests that only read', 1, lambda: [logged_request(1, f, s, r) for f in ('gw.log', 'peer.log') for s in (-1, 0) for r in ('stats', 'list-sas')]),
    ('retransmission lines in both logs', 2, lambda: [put(2, f, get(2, f) + f'2026-01-01T00:00:00 09[IKE] <{tag(2)}|1> retransmit 1 of request with message ID 0\n'.encode()) for f in (GATEWAY_LOG, PEER_LOG)]),
]


def fresh():
    shutil.rmtree(ROOT, ignore_errors=True)
    os.makedirs(ROOT)
    shutil.copytree(os.path.join(SOURCE, 'p1'), os.path.join(ROOT, 'p1'))
    for n in EXPECTED:
        m = json.loads(get(n, 'manifest.json'))
        put(n, 'manifest.json', json.dumps(dict(m, code=RUN['code'])).encode())

def judged(n):
    return analyse.judge(Attempt(path(n), n, 1, RUN))

def check(ok, text):
    print(('ok      ' if ok else 'FAILED  ') + text)
    if not ok:
        failures.append(text)


try:
    fresh()
    for n, verdict in EXPECTED.items():
        r = judged(n)
        check(r['verdict'] == verdict, f'unchanged attempt {n}: {r["verdict"]} {r["reason"]}')
    for text, n, make, reason in WRONG:
        fresh()
        make()
        if os.path.exists(path(n, 'manifest.json')):
            manifest(n)
        r = judged(n)
        check(r['verdict'] == UNRESOLVED and reason in r['reason'], f'wrong: {text}. {r["verdict"]}: {r["reason"]}')
    fresh()
    edit(8, '0.ping', '5 received', '4 received')
    r = judged(8)
    check('does not match its hash' in r['reason'], f'wrong: record changed after its hash. {r["reason"]}')
    for text, n, make in CORRECT:
        fresh()
        make()
        manifest(n)
        r = judged(n)
        check(r['verdict'] == EXPECTED[n], f'correct: {text}, attempt {n}. {r["verdict"]} {r["reason"]}')

    # a request and its own response share a number but are two messages
    fresh()
    pair = [m for m in analyse.ike_messages(Attempt(path(9), 9, 1, RUN).capture(2)) if m['exchange'] == 'CREATE_CHILD_SA']
    check(len(pair) == 2 and pair[0]['number'] == pair[1]['number'], 'a request and its response are two messages with one number')

    # whole runs: the one recorded pass is copied and relabelled as three passes with their own tags and sessions
    def three_passes():
        fresh()
        for p in (2, 3):
            shutil.copytree(os.path.join(ROOT, 'p1'), os.path.join(ROOT, f'p{p}'))
            for n in EXPECTED:
                folder = os.path.join(ROOT, f'p{p}', f'a{n}')
                with open(os.path.join(folder, 'manifest.json')) as f:
                    m = json.load(f)
                old, new = m['tag'], f'p{p}a{n}-{int(m["tag"][5:], 16) ^ p:08x}'
                spis = {x['ispi'] for s in m['steps'] for x in analyse.ike_messages(Attempt(folder, n, p, RUN).capture(s['step']))}
                for name in os.listdir(folder):
                    with open(os.path.join(folder, name), 'rb') as f:
                        data = f.read()
                    data = data.replace(old.encode(), new.encode())
                    for s in spis:
                        t = f'{int(s, 16) ^ p:016x}'
                        data = data.replace(s.encode(), t.encode()).replace(bytes.fromhex(s), bytes.fromhex(t))
                    with open(os.path.join(folder, name), 'wb') as f:
                        f.write(data)
                with open(os.path.join(folder, 'manifest.json')) as f:
                    m = json.load(f)
                m['pass'] = p
                m['records'] = {name: sha256(open(os.path.join(folder, name), 'rb').read()) for name in os.listdir(folder) if name != 'manifest.json'}
                with open(os.path.join(folder, 'manifest.json'), 'w') as f:
                    json.dump(m, f)
        with open(os.path.join(ROOT, 'run.json'), 'w') as f:
            json.dump(RUN, f)

    def whole(change=None, after_seal=None):
        three_passes()
        if change:
            change()
        if os.path.exists(os.path.join(ROOT, 'SHA256SUMS')):
            os.remove(os.path.join(ROOT, 'SHA256SUMS'))
        seal(ROOT)
        if after_seal:
            after_seal()
        return analyse.analyse(ROOT)

    r = whole()
    check(set(r['answers'].values()) == {'Yes'} and 'TEST ONLY' in analyse.report(r), f'three agreeing passes: {r["answers"]}')
    r = whole(lambda: relabel(4, 8))
    check(all(r['passes'][1][n]['verdict'] == UNRESOLVED and 'shares' in r['passes'][1][n]['reason'] for n in (4, 8)),
          f'wrong: attempt 4 relabelled as attempt 8. {r["passes"][1][8]["reason"]}')
    r = whole(lambda: shutil.rmtree(path(6)))
    check(r['answers'] == {1: 'Yes', 2: UNRESOLVED, 3: 'Yes'}, f'one attempt missing in one pass: {r["answers"]}')
    r = whole(after_seal=lambda: put(1, '0.cmd', b'changed'))
    check(set(r['answers'].values()) == {UNRESOLVED}, 'wrong: record changed after the seal')
    r = whole(after_seal=lambda: put(1, 'extra.txt', b'added'))
    check(set(r['answers'].values()) == {UNRESOLVED}, 'wrong: record added after the seal')

    def rewrite(name, change):
        with open(os.path.join(ROOT, name)) as f:
            text = f.read()
        with open(os.path.join(ROOT, name), 'w') as f:
            f.write(change(text))
    def all_unresolved(text, change=None, after_seal=None, reason=''):
        r = whole(change, after_seal)
        why = r['passes'][1][1]['reason']
        check(set(r['answers'].values()) == {UNRESOLVED} and {v['verdict'] for p in r['passes'].values() for v in p.values()} == {UNRESOLVED} and reason in why, f'wrong: {text}. {why}')
    all_unresolved('seal that is not text the program knows', after_seal=lambda: rewrite('SHA256SUMS', lambda t: 'not a seal\n' + t), reason='cannot be read')
    all_unresolved('seal with a short hash', after_seal=lambda: rewrite('SHA256SUMS', lambda t: t[1:]), reason='cannot be read')
    all_unresolved('seal that lists a record twice', after_seal=lambda: rewrite('SHA256SUMS', lambda t: t + t.splitlines()[0] + '\n'), reason='twice')
    all_unresolved('empty seal', after_seal=lambda: rewrite('SHA256SUMS', lambda t: ''), reason='exactly the records')
    all_unresolved('seal that is not even text', after_seal=lambda: open(os.path.join(ROOT, 'SHA256SUMS'), 'wb').write(b'\xff\xfe\0'), reason='seal')
    all_unresolved('seal missing', after_seal=lambda: os.remove(os.path.join(ROOT, 'SHA256SUMS')), reason='seal')
    all_unresolved('run.json that cannot be read', lambda: rewrite('run.json', lambda t: t[:50]), reason='run.json cannot be used')
    all_unresolved('run.json missing', lambda: os.remove(os.path.join(ROOT, 'run.json')), reason='run.json cannot be used')
    def run_json(**changes):
        return lambda: rewrite('run.json', lambda t: json.dumps(dict(json.loads(t), **changes)))
    all_unresolved('run.json of another run', run_json(run='openlab1-20260101T000000Z'), reason='another run')
    all_unresolved('formal run without an approved revision', run_json(test_only=False), reason='no approved revision')
    all_unresolved('formal run on an image that did not pass the preflight', run_json(test_only=False, revision='0' * 40), reason='did not pass the preflight')
    all_unresolved('run made with another run.py', run_json(code=dict(RUN['code'], **{'run.py': '0' * 64})), reason='another run.py')
    r = whole(lambda: [run_json(code=dict(RUN['code'], **{'analyse.py': '0' * 64}))()] + [
        rewrite(f'p{p}/a{n}/manifest.json', lambda t: json.dumps(dict(json.loads(t), code=dict(RUN['code'], **{'analyse.py': '0' * 64})))) for p in (1, 2, 3) for n in EXPECTED])
    check(not r['approved_analysis'] and 'NOTE: analyse.py is not the version' in analyse.report(r), 'a later change to analyse.py is reported')

    base = {n: dict(verdict=v, start=CONNECTED if n == 9 else None) for n, v in EXPECTED.items()}
    def with_(**changes):
        v = {n: dict(x) for n, x in base.items()}
        for key, verdict in changes.items():
            v[int(key[1:])]['verdict'] = verdict
        return analyse.answers(v)
    check(with_() == {1: 'Yes', 2: 'Yes', 3: 'Yes'}, 'answers: everything as expected')
    check(with_(a2=CONNECTED) == {1: 'Not yes', 2: 'Yes', 3: 'Yes'}, 'answers: attempt 2 connects')
    check(with_(a5=CONNECTED) == {1: 'Yes', 2: 'Not yes', 3: 'Yes'}, 'answers: attempt 5 connects')
    check(with_(a9=UNRESOLVED) == {1: 'Yes', 2: 'Yes', 3: UNRESOLVED}, 'answers: attempt 9 fails after its start connected')
    check(with_(a3=UNRESOLVED) == {1: UNRESOLVED, 2: 'Yes', 3: 'Yes'}, 'answers: the control in attempt 3 is unresolved')
finally:
    shutil.rmtree(work, ignore_errors=True)
print(f'{len(WRONG) + 16} wrong records, {len(CORRECT)} harmless changes, {len(failures)} failures')
sys.exit(1 if failures else 0)
