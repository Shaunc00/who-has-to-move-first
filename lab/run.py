#!/usr/bin/env python3
"""Runs the 27 attempts of the published test plan and records them. It gives no verdicts; analyse.py does that later.

Usage: python3 run.py --approved GIT-REVISION
       python3 run.py --tool-check      only attempt 1, to see that the tools work here; it answers no question
It needs Docker, git and the exact image that passed the preflight. It creates two containers and one private network,
all named openlab1-*, and removes them at the end. Records go to runs/RUN-ID, next to this folder. No private key
leaves a container.
"""
import argparse, datetime, hashlib, json, os, platform, secrets, signal, subprocess, sys, time

import analyse
from analyse import COMMANDS, CONNECTED, GATEWAY, PEER, GATEWAY_SERVICE, PEER_SERVICE, GATEWAY_NAME, PEER_NAME, PLAN, QUALIFIED_IMAGE, WAIT, Unresolved

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = {'gw': 'openlab1-gateway', 'peer': 'openlab1-peer'}
NETWORK = 'openlab1-net'
NO_NEW_ATTEMPT_AFTER = 55 * 60  # seconds from the start of the run
NODE = '/usr/local/bin/lab-node.sh'


class HostFailure(Exception):
    """Docker, a container or a tool failed. This is never about the result of an attempt."""


class Interrupted(BaseException):
    """Someone or something asked the run to stop."""


SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def ignore_signals(*_):
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)


def interrupt(number, _):
    """The first signal stops the run. Later ones are ignored, so that the records are kept and the containers removed."""
    ignore_signals()
    raise Interrupted(signal.Signals(number).name)


def say(text):
    """Prints, but never fails: after a hang-up there may be no terminal left."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        # Python would try to write the unsent text again when it ends, fail, and change the exit code to 120
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def docker(*args, data=None, limit=90, ok=True):
    try:
        r = subprocess.run(['docker', *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=limit,
                           start_new_session=True)            # a signal sent to run.py must not reach the clean-up commands
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HostFailure(f'docker {" ".join(args[:4])}: {type(e).__name__}')
    if ok and r.returncode:
        raise HostFailure(f'docker {" ".join(args[:5])} ended with {r.returncode}: {r.stderr.decode(errors="replace").strip()[-300:]}')
    return r


def node(end, *args, data=None):
    """One command of lab-node.sh in a container. Returns its output as bytes."""
    return docker('exec', *(['-i'] if data is not None else []), NAMES[end], 'bash', NODE, *args, data=data).stdout


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def config(end, tag, named):
    me, other, mine, theirs = (GATEWAY, PEER, GATEWAY_SERVICE, PEER_SERVICE) if end == 'gw' else (PEER, GATEWAY, PEER_SERVICE, GATEWAY_SERVICE)
    my_name, other_name = (GATEWAY_NAME, PEER_NAME) if end == 'gw' else (PEER_NAME, GATEWAY_NAME)
    cas = f'\n    cacerts = {", ".join(ca + ".crt" for ca in named)}' if named else ''
    return f'''connections {{ {tag} {{
  version = 2
  local_addrs = {me}
  remote_addrs = {other}
  proposals = aes256gcm16-prfsha384-ecp384
  send_cert = always
  local {{
    auth = pubkey
    certs = own.crt
    id = {my_name} }}
  remote {{
    auth = pubkey
    id = {other_name}{cas} }}
  children {{ {tag} {{
    local_ts = {mine}/32
    remote_ts = {theirs}/32
    esp_proposals = aes256gcm16-ecp384 }} }} }} }}
'''


# ---- one pass: new containers and new certificates ----

def remove_everything(looks=1):
    """Removes the containers and the network. After an interruption, a container may still appear, so it looks several times."""
    problems, clean = [], 0
    for _ in range(looks + 4):
        problems = []
        try:
            docker('rm', '-f', *NAMES.values(), ok=False)
            docker('network', 'rm', NETWORK, ok=False)
            if docker('ps', '-aq', '--filter', 'name=openlab1-').stdout.strip() or docker('network', 'ls', '-q', '--filter', 'name=openlab1-').stdout.strip():
                problems = ['containers or a network named openlab1-* are still there']
        except HostFailure as e:
            problems = [str(e)]
        clean = 0 if problems else clean + 1
        if clean == looks:
            return []
        time.sleep(1)
    return problems


def start_pass(image):
    """Returns the public certificates of this pass."""
    docker('network', 'create', '--internal', '--subnet', '10.77.0.0/24', NETWORK)
    for end, address in (('gw', GATEWAY), ('peer', PEER)):
        docker('run', '-d', '--name', NAMES[end], '--network', NETWORK, '--ip', address, '--cap-add', 'NET_ADMIN', image, 'sleep', 'infinity')
        with open(os.path.join(HERE, 'lab-node.sh'), 'rb') as f:
            docker('exec', '-i', NAMES[end], 'bash', '-c', f'cat > {NODE}', data=f.read())
    node('gw', 'address', GATEWAY_SERVICE, PEER_SERVICE)
    node('peer', 'address', PEER_SERVICE, GATEWAY_SERVICE)
    node('gw', 'make-cas')
    today = datetime.datetime.now(datetime.timezone.utc)
    dates = [(today + datetime.timedelta(hours=h)).strftime('%Y%m%d%H%M%SZ') for h in (-1, 48)]
    certs = {ca: node('gw', 'ca', ca) for ca in ('gateway-ca', 'old-ca', 'new-ca')}
    certs['gateway'] = node('gw', 'sign', 'gateway-ca', *dates, data=node('gw', 'request', GATEWAY_NAME))
    request = node('peer', 'request', PEER_NAME)          # one key and one request for both peer certificates
    for which in ('old', 'new'):
        certs[f'peer-{which}'] = node('gw', 'sign', f'{which}-ca', *dates, data=request)
    for ca in ('old-ca', 'new-ca'):                        # both always installed at the gateway
        node('gw', 'put', f'/etc/swanctl/x509ca/{ca}.crt', data=certs[ca])
    node('peer', 'put', '/etc/swanctl/x509ca/gateway-ca.crt', data=certs['gateway-ca'])
    node('gw', 'put', '/etc/swanctl/x509/own.crt', data=certs['gateway'])
    return certs


# ---- one attempt ----

class Recorder:
    def __init__(self, folder, record, passed, n, certs):
        os.makedirs(folder)
        self.folder, self.n, self.certs, self.step = folder, n, certs, 0
        self.tag = f'p{passed}a{n}-{secrets.token_hex(4)}'
        self.manifest = dict(attempt=n, tag=self.tag, setup=[], steps=[], records={}, **{k: record[k] for k in ('run', 'image', 'revision', 'code')})
        self.manifest['pass'] = passed

    def save(self, name, data):
        path = os.path.join(self.folder, name)
        if os.path.exists(path):
            raise RuntimeError(f'{name} would be written twice')
        with open(path, 'wb') as f:
            f.write(data)
        return data

    def read(self, moment):
        for end in ('gw', 'peer'):
            self.save(f'{moment}.{end}.txt', node(end, 'read'))

    def ping(self, moment):
        return self.save(f'{moment}.ping', node('peer', 'ping', PEER_SERVICE, GATEWAY_SERVICE))

    def own(self, moment):
        self.save(f'{moment}.own.txt', node('peer', 'own'))

    def ledger(self, end, *command):
        """Notes a command when it is really run, so that the analysis can compare it with the plan and strongSwan's log."""
        (self.manifest['steps'][-1]['commands'] if self.manifest['steps'] else self.manifest['setup']).append([end, *command])

    def load(self, end):
        self.ledger(end, '--load-all', '--clear')
        node(end, 'load')

    def show(self, which):
        """Makes `which` the only certificate of its own that the peer has loaded."""
        node('peer', 'put', '/etc/swanctl/x509/own.crt', data=self.certs[f'peer-{which}'])
        self.load('peer')

    def begin(self, step):
        self.step = step
        lines = {f'{end}_log_line': int(node(end, 'lines')) for end in ('gw', 'peer')}
        self.manifest['steps'].append(dict(step=step, start=now(), commands=[], **lines))
        docker('exec', '-d', NAMES['gw'], 'bash', NODE, 'capture', str(step))
        end = time.monotonic() + WAIT
        while len(node('gw', 'file', f'/captures/{step}.pcap')) < 24:
            if time.monotonic() > end:
                raise HostFailure('the packet capture did not start')
            time.sleep(0.2)
        if not self.mark(2):
            raise HostFailure('the marker did not reach the packet capture')

    def mark(self, packets):
        """Sends the marker ping and waits until its reply is the last packet that can be read from the capture."""
        text = f'{self.tag}.{self.step}'
        node('peer', 'marker', GATEWAY, text)
        end = time.monotonic() + WAIT
        while True:
            try:
                seen = analyse.frames(node('gw', 'file', f'/captures/{self.step}.pcap'))
                if len(seen) >= packets and analyse.marker(seen[-2], text, False) and analyse.marker(seen[-1], text, True):
                    return True
            except Unresolved:
                pass                                       # the last packet is still being written
            if time.monotonic() > end:
                return False
            time.sleep(0.2)

    def finish(self):
        self.mark(4)                                       # without its end marker, the attempt is Unresolved
        node('gw', 'end-capture')
        self.save(f'{self.step}.pcap', node('gw', 'file', f'/captures/{self.step}.pcap'))
        self.save(f'{self.step}.capture.txt', node('gw', 'file', f'/captures/{self.step}.txt'))
        self.manifest['steps'][-1]['end'] = now()

    def do(self, name, template):
        command = [word.format(tag=self.tag) for word in template]
        self.ledger('peer', *command)
        self.save(f'{name}.cmd', node('peer', 'do', *command))

    def initiate(self, name):
        self.do(name, analyse.INITIATE)
        self.wait(lambda gw, peer: tunnel(gw, peer) or holds(analyse.no_tunnel, gw, peer))

    def wait(self, settled):
        """B: reads both ends once a second until they are as the appendix requires, for at most 20 seconds."""
        end = time.monotonic() + WAIT
        while True:
            started = time.monotonic()
            if settled(*(analyse.sections(node(e, 'quick').decode(errors='replace')) for e in ('gw', 'peer'))):
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(max(0, min(1 - (time.monotonic() - started), end - time.monotonic())))

    def close(self, moment='after'):
        """Logs, final configurations and the manifest."""
        for end in ('gw', 'peer'):
            self.save(f'{end}.log', node(end, 'file', '/var/log/lab-charon.log'))
            self.save(f'{moment}.{end}.conf', node(end, 'file', '/etc/swanctl/swanctl.conf'))

    def write_manifest(self):
        records = {}
        for name in sorted(os.listdir(self.folder)):
            with open(os.path.join(self.folder, name), 'rb') as f:
                records[name] = sha256(f.read())
        self.manifest['records'] = records
        self.save('manifest.json', json.dumps(self.manifest, indent=1).encode())


def holds(rule, gw, peer):
    try:
        return rule(gw, peer) or True
    except Unresolved:
        return False


def tunnel(gw, peer):
    """The four identifiers if there is exactly one tunnel, or None."""
    try:
        return analyse.pair_state(gw, peer)
    except Unresolved:
        return None


def ready_to_start(folder, n, passed, record):
    """B: the conditions before an attempt. Returns why it may not start, or None."""
    a = analyse.Attempt(folder, n, passed, record)
    try:
        analyse.before(a)
    except Unresolved as e:
        return str(e)


def keep_interrupted(r, reason):
    """Keeps what there is of an attempt that did not finish."""
    if r and not os.path.exists(os.path.join(r.folder, 'manifest.json')):
        for end in ('gw', 'peer'):
            try:
                if not os.path.exists(os.path.join(r.folder, f'{end}.log')):
                    r.save(f'{end}.log', node(end, 'file', '/var/log/lab-charon.log'))
            except HostFailure:
                pass
        r.manifest['interrupted'] = reason
        r.write_manifest()


def attempt(r, passed, record):
    """Records one attempt."""
    which, named = PLAN[r.n]
    for end in ('gw', 'peer'):
        node(end, 'stop')
    node('peer', 'put', '/etc/swanctl/x509/own.crt', data=r.certs[f'peer-{which}'])
    for end in ('gw', 'peer'):
        node(end, 'put', '/etc/swanctl/swanctl.conf', data=config(end, r.tag, named if end == 'gw' else ['gateway-ca']).encode())
        r.save(f'before.{end}.conf', node(end, 'file', '/etc/swanctl/swanctl.conf'))
        docker('exec', '-d', NAMES[end], '/opt/ss/libexec/ipsec/charon')
        node(end, 'ready')
        r.load(end)
    r.own('before')
    r.ping('before')
    r.read('before')
    problem = ready_to_start(r.folder, r.n, passed, record)
    if problem:
        r.manifest['not_started'] = problem
        r.close()
        return
    r.begin(0)
    r.initiate('0')
    r.ping('0')
    r.read('0')
    r.finish()
    if r.n == 9:
        switch_renew_restart(r)
    r.close()


def switch_renew_restart(r):
    r.begin(1)
    r.show('new')
    r.ping('1')
    r.own('1')
    r.read('1')
    r.finish()

    r.begin(2)
    first = tunnel(*(analyse.sections(node(e, 'quick').decode(errors='replace')) for e in ('gw', 'peer')))
    r.do('2', COMMANDS[2][0])

    def renewed(gw, peer):
        ids = tunnel(gw, peer)
        return bool(first and ids and ids[0] != first[0] and ids[1] != first[1])
    r.wait(renewed)
    r.ping('2')
    r.read('2')
    r.finish()

    r.begin(3)
    r.do('close', COMMANDS[3][0])
    r.wait(lambda gw, peer: holds(analyse.nothing, gw, peer))
    r.ping('close')
    r.own('close')
    r.read('close')
    r.initiate('3')
    r.ping('3')
    r.read('3')
    r.finish()


# ---- the run ----

def approved_revision(wanted):
    """The exact approved version, with nothing changed since."""
    def git(*args):
        r = subprocess.run(['git', '-C', HERE, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode:
            sys.exit('NOT STARTED: this folder is not in a git repository')
        return r.stdout.decode().strip()
    head = git('rev-parse', 'HEAD')
    if wanted != head:
        sys.exit(f'NOT STARTED: the approved revision is {wanted}, but this is {head}')
    if git('status', '--porcelain', '--', HERE):
        sys.exit('NOT STARTED: files in this folder differ from the approved revision')
    return head


def seal(root):
    lines = []
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            with open(path, 'rb') as f:
                lines.append(f'{sha256(f.read())}  {os.path.relpath(path, root).replace(os.sep, "/")}\n')
    data = ''.join(sorted(lines, key=lambda l: l.split('  ', 1)[1])).encode()
    with open(os.path.join(root, 'SHA256SUMS'), 'xb') as f:
        f.write(data)
    return sha256(data)


def main():
    p = argparse.ArgumentParser(description='Runs the 27 attempts of the published test plan.')
    p.add_argument('--approved', metavar='GIT-REVISION', help='the revision the Principal approved')
    p.add_argument('--tool-check', action='store_true', help='run only attempt 1, marked TEST ONLY')
    options = p.parse_args()
    test_image = os.environ.get('OPENLAB_TEST_IMAGE')      # for trying the code elsewhere; one pass, marked TEST ONLY
    if bool(options.approved) == bool(options.tool_check or test_image):
        sys.exit('NOT STARTED: give either --approved GIT-REVISION or --tool-check, and unset OPENLAB_TEST_IMAGE for a formal run')
    test_only = not options.approved
    revision = 'not checked, test only' if test_only else approved_revision(options.approved)
    passes, attempts = ([1] if test_only else [1, 2, 3]), ([1] if options.tool_check else list(PLAN))

    try:
        image = docker('image', 'inspect', '--format', '{{.Id}}', test_image or QUALIFIED_IMAGE).stdout.decode().strip()
        if not test_image and image != QUALIFIED_IMAGE:
            sys.exit('NOT STARTED: this is not the image that passed the preflight')
        if docker('ps', '-aq', '--filter', 'name=openlab1-').stdout.strip() or docker('network', 'ls', '-q', '--filter', 'name=openlab1-').stdout.strip():
            sys.exit('NOT STARTED: containers or a network named openlab1-* already exist')
        versions = docker('run', '--rm', '-i', image, 'bash', '-s', 'versions', data=open(os.path.join(HERE, 'lab-node.sh'), 'rb').read()).stdout.decode()
        engine = docker('version', '--format', '{{.Server.Version}} on {{.Server.Os}}/{{.Server.Arch}}, kernel {{.Server.KernelVersion}}').stdout.decode().strip()
    except HostFailure as e:
        sys.exit(f'NOT STARTED: {e}')

    began, started = time.monotonic(), now()
    run = 'openlab1-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    root = os.path.join(os.path.dirname(HERE), 'runs', run)
    os.makedirs(root)
    record = dict(run=run, test_only=test_only, revision=revision, started=started, image=image, docker=engine,
                  host=f'{platform.system()} {platform.machine()}', software=versions.splitlines(), plugins={}, events=[],
                  code={n: sha256(open(os.path.join(HERE, n), 'rb').read()) for n in ('run.py', 'analyse.py', 'lab-node.sh')})
    say(f'{run}{" (TEST ONLY)" if test_only else ""}: {len(passes) * len(attempts)} attempts')

    def event(text):
        record['events'].append(f'{now()} {text}')
        say(text)

    complete, r = True, None

    def recorded_passes():
        nonlocal complete, r
        for passed in passes:
            os.makedirs(os.path.join(root, f'p{passed}'))
            certs = start_pass(image)
            for name, pem in certs.items():
                with open(os.path.join(root, f'p{passed}', f'{name}.crt'), 'xb') as f:
                    f.write(pem)
            for n in attempts:
                if time.monotonic() - began > NO_NEW_ATTEMPT_AFTER:
                    raise HostFailure('the time limit for starting attempts has passed')
                r = Recorder(os.path.join(root, f'p{passed}', f'a{n}'), record, passed, n, certs)
                attempt(r, passed, record)
                r.write_manifest()
                if n == 1:
                    for end in ('gw', 'peer'):
                        with open(os.path.join(r.folder, f'{end}.log')) as f:
                            loaded = [l.split('loaded plugins: ')[1].strip() for l in f if 'loaded plugins: ' in l]
                        record['plugins'][f'p{passed} {end}'] = loaded
                        if len(loaded) != 1 or 'kernel-netlink' not in loaded[0].split() or 'kernel-libipsec' in loaded[0].split():
                            raise HostFailure('strongSwan is not using the Linux kernel for IPsec')
                event(f'Pass {passed}, attempt {n}: recorded' + (f', but it did not start: {r.manifest["not_started"]}' if r.manifest.get('not_started') else ''))
                folder, r = r.folder, None
                if n == 1:                                 # the plan's stop rule. The analysis after sealing judges attempt 1 again
                    v = analyse.judge(analyse.Attempt(folder, 1, passed, record))
                    if v['verdict'] != CONNECTED:
                        event(f'Pass {passed} ends here, because attempt 1 is not judged Connected: {v["reason"] or v["verdict"]}')
                        complete = False
                        break
            problems = remove_everything()
            if problems:
                raise HostFailure('; '.join(problems))

    for number in SIGNALS:
        if signal.getsignal(number) != signal.SIG_IGN:         # started with nohup: a hang-up stays ignored
            signal.signal(number, interrupt)
    stopped = None
    try:
        try:
            recorded_passes()
        finally:
            ignore_signals()                                   # from here on, nothing may cut the clean-up short
    except BaseException as e:
        stopped = f'{type(e).__name__}: {e}'
    if stopped:
        complete = False
        event(f'STOPPED: {stopped}')
        try:
            keep_interrupted(r, stopped)
        except Exception as e:
            event(f'RECORDS NOT COMPLETE: {type(e).__name__}: {e}')
    for problem in remove_everything(looks=4 if stopped else 1):
        event(f'CLEAN-UP FAILED: {problem}')
        complete = False
    record.update(ended=now(), complete=complete)
    with open(os.path.join(root, 'run.json'), 'x') as f:
        json.dump(record, f, indent=1)
    if options.tool_check:
        v = analyse.judge(analyse.Attempt(os.path.join(root, 'p1', 'a1'), 1, 1, record))
        say(f'Tool check: attempt 1 is judged {v["verdict"]}{". Reason: " + v["reason"] if v["reason"] else ""}')
        complete = complete and v['verdict'] == CONNECTED
    say(f'Seal of this run: {seal(root)}')
    say(f'{"COMPLETE" if complete else "NOT COMPLETE"}: records are in {root}')
    return 0 if complete else 3


if __name__ == '__main__':
    sys.exit(main())
