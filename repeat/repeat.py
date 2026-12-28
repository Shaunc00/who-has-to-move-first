#!/usr/bin/env python3
"""Repeats the published lab on your own image. It changes no rule and no file in lab/.

The published run accepted only the one image that had passed its preflight. An image that you build has another ID,
so this script uses the ID in your own preflight report instead. Everything else is the published code.

Usage, after preflight/preflight.sh has reported QUALIFIED:
  python3 repeat/repeat.py run                 all 27 attempts. The records go to runs/
  python3 repeat/repeat.py judge runs/RUN-ID   verdicts, next to the records
"""
import json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, 'lab')
sys.dont_write_bytecode = True
sys.path.insert(0, LAB)
import analyse, run                                            # the published code, unchanged

NOTE = 'REPEAT RUN on an image built and qualified by the person who ran it. This is not the published run.\n'


def qualified_image():
    """The image ID in the preflight report, if that preflight passed."""
    try:
        with open(os.path.join(ROOT, 'preflight', 'preflight-report.txt')) as f:
            report = f.read()
    except OSError:
        sys.exit('NOT STARTED: run preflight/preflight.sh first')
    ids = re.findall(r'^Lab image: (sha256:[0-9a-f]{64})$', report, re.M)
    results = re.findall(r'^RESULT: (.*)$', report, re.M)
    if len(ids) != 1 or results != ['QUALIFIED with Linux kernel IPsec']:
        sys.exit('NOT STARTED: the preflight did not report QUALIFIED')
    return ids[0]


def main():
    if len(sys.argv) == 2 and sys.argv[1] == 'run':
        run.QUALIFIED_IMAGE = analyse.QUALIFIED_IMAGE = qualified_image()
        head = subprocess.run(['git', '-C', LAB, 'rev-parse', 'HEAD'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if head.returncode:
            sys.exit('NOT STARTED: use a git clone of this repository, not a downloaded archive')
        print(NOTE, end='', flush=True)
        sys.argv = ['run.py', '--approved', head.stdout.decode().strip()]
        return run.main()
    if len(sys.argv) == 3 and sys.argv[1] == 'judge' and os.path.isdir(sys.argv[2]):
        analyse.QUALIFIED_IMAGE = qualified_image()
        folder = sys.argv[2].rstrip('/')
        result = analyse.analyse(folder)
        with open(folder + '-verdicts.json', 'w') as f:
            json.dump(dict(result, repeat=True), f, indent=1)
        with open(folder + '-verdicts.txt', 'w') as f:
            f.write(NOTE + analyse.report(result))
        print(NOTE + analyse.report(result), end='')
        return 0
    sys.exit(__doc__)


if __name__ == '__main__':
    sys.exit(main())
