#!/usr/bin/env python3
"""Stops run.py in the middle of an attempt in several ways and checks that it keeps its records and cleans up.

Usage: python3 test_run.py
It uses a stand-in for Docker, so it starts no containers and needs no image. It works on a copy in a temporary folder.
"""
import glob, json, os, shutil, signal, subprocess, sys, tempfile, time

import analyse

HERE = os.path.dirname(os.path.abspath(__file__))
STAND_IN = '''#!%s
import os, subprocess, sys, time
state, a = os.environ['STAND_IN_STATE'], sys.argv[1:]
def there(kind): return [f for f in os.listdir(state) if f.startswith(kind + ' ')]
open(os.path.join(state, 'calls'), 'a').write(' '.join(a[:6]) + '\\n')
if a[0] == 'image': print('sha256:stand-in')
elif a[0] == 'version': print('stand-in')
elif a[0] == 'network' and a[1] == 'create': open(os.path.join(state, 'network ' + a[-1]), 'w').close()
elif a[0] == 'network' and a[1] == 'rm': [os.remove(os.path.join(state, f)) for f in there('network')]
elif a[0] == 'network': print('\\n'.join(there('network')))
elif a[0] == 'ps': print('\\n'.join(there('container')))
elif a[0] == 'rm': [os.remove(os.path.join(state, f)) for f in there('container')]
elif a[0] == 'run' and '--rm' in a: print('strongSwan stand-in')
elif a[0] == 'run':
    name = a[a.index('--name') + 1]
    late = os.environ.get('STAND_IN_LATE') == name
    if late:                                   # like the real service, it finishes the job even if its client is stopped
        subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2); open(%%r, "w").close()' %% os.path.join(state, 'container ' + name)], start_new_session=True)
        time.sleep(4)
    else: open(os.path.join(state, 'container ' + name), 'w').close()
elif a[0] == 'exec':
    if '-i' in a: sys.stdin.buffer.read()
    if 'ready' in a:
        if os.environ.get('STAND_IN_FAIL'): sys.exit(125)
        time.sleep(3)
    if 'file' in a: print('a log line')
''' % sys.executable
failures = []


def check(ok, text):
    print(('ok      ' if ok else 'FAILED  ') + text)
    if not ok:
        failures.append(text)


def stopped(text, wait_for, signals=(), group=False, close_output=False, **extra):
    """Runs a tool check, sends `signals` once Docker has been asked for `wait_for`, and checks what is left."""
    work = tempfile.mkdtemp(prefix='openlab1-test-')
    try:
        lab, state, tools = (os.path.join(work, n) for n in ('lab', 'state', 'tools'))
        os.mkdir(lab), os.mkdir(state), os.mkdir(tools)
        for name in ('run.py', 'analyse.py', 'lab-node.sh'):
            shutil.copy(os.path.join(HERE, name), lab)
        with open(os.path.join(tools, 'docker'), 'w') as f:
            f.write(STAND_IN)
        os.chmod(os.path.join(tools, 'docker'), 0o755)
        plain = {k: v for k, v in os.environ.items() if not k.startswith('PYTHON')}   # such settings can hide a fault
        env = dict(plain, PATH=tools + os.pathsep + os.environ['PATH'], STAND_IN_STATE=state, OPENLAB_TEST_IMAGE='stand-in', PYTHONDONTWRITEBYTECODE='1', **extra)
        def as_in_a_terminal():
            os.setsid()
            for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(s, signal.SIG_DFL)
        p = subprocess.Popen([sys.executable, os.path.join(lab, 'run.py'), '--tool-check'], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=as_in_a_terminal)
        limit = time.monotonic() + 30
        while signals and time.monotonic() < limit:
            calls = os.path.join(state, 'calls')
            if os.path.exists(calls) and wait_for in open(calls).read():
                break
            time.sleep(0.05)
        if close_output:
            p.stdout.close()
        for s in signals:
            (os.killpg if group else os.kill)(p.pid, s)
            time.sleep(0.3)
        output = b'' if close_output else p.communicate(timeout=60)[0]
        code = p.wait(timeout=60)
        left = [f for f in os.listdir(state) if f != 'calls']
        runs = glob.glob(os.path.join(work, 'runs', '*'))
        record = json.load(open(os.path.join(runs[0], 'run.json'))) if runs and os.path.exists(os.path.join(runs[0], 'run.json')) else {}
        reason = ' '.join(record.get('events', []))
        good = code == 3 and not left and record.get('complete') is False and 'STOPPED' in reason and 'CLEAN-UP FAILED' not in reason
        if good:
            good = analyse.check_seal(runs[0]) == []
        attempt = os.path.join(runs[0], 'p1', 'a1') if runs else ''
        if good and os.path.isdir(attempt):
            m = json.load(open(os.path.join(attempt, 'manifest.json')))
            good = bool(m.get('interrupted')) and analyse.judge(analyse.Attempt(attempt, 1, 1, record))['verdict'] == analyse.UNRESOLVED
        check(good, f'{text}: exit {code}, left behind {left or "nothing"}, {reason[28:120] or output[-200:]}')
    finally:
        shutil.rmtree(work, ignore_errors=True)


stopped('stopped by SIGINT', ' ready', [signal.SIGINT])
stopped('stopped by SIGTERM', ' ready', [signal.SIGTERM])
stopped('stopped by SIGHUP', ' ready', [signal.SIGHUP])
stopped('Ctrl-C sent to every process, three times', ' ready', [signal.SIGINT] * 3, group=True)
stopped('SIGTERM followed by SIGHUP and SIGINT', ' ready', [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
stopped('terminal gone', ' ready', [signal.SIGHUP], close_output=True)
stopped('container that appears after the stop', 'run -d --name openlab1-peer', [signal.SIGTERM], STAND_IN_LATE='openlab1-peer')
stopped('Docker fails during an attempt', '', STAND_IN_FAIL='1')
print(f'8 stops, {len(failures)} failures')
sys.exit(1 if failures else 0)
