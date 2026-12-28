# Lab code for "Who has to move first?"

This code runs the published test plan and judges the records by its appendix.

| File | What it does |
| --- | --- |
| `run.py` | Runs the attempts and records them. It gives no verdicts |
| `lab-node.sh` | The commands `run.py` uses inside the two containers |
| `analyse.py` | Judges the records by appendix sections A to G. Needs no Docker |
| `test_analyse.py` | Tries `analyse.py` on `example-run` and on deliberately wrong copies of it |
| `test_run.py` | Stops `run.py` in several ways and checks that it keeps its records and cleans up. Uses a stand-in for Docker |
| `example-run/` | A trial run of one pass on an emulated machine, for testing only. It may come from an earlier version of `run.py`. **It is not evidence** |

It needs Docker, git and Python 3.6 or later, with no extra packages. It also needs the image built by the preflight.

```
python3 lab/test_analyse.py                      # a few seconds
python3 lab/test_run.py                          # about half a minute
python3 lab/run.py --tool-check                  # attempt 1 only, marked TEST ONLY
python3 lab/run.py --approved GIT-REVISION       # the formal run: 27 attempts
python3 lab/analyse.py runs/RUN-ID               # verdicts
```

- `run.py` starts a formal run only from the exact approved revision, with no changed files, on the exact image that passed the preflight.
- If Docker or a container fails, the run stops, keeps its records and removes the containers. It never repeats an attempt by itself.
- Ctrl-C, SIGTERM and SIGHUP stop the run in the same way. SIGKILL, a crash of the computer or a power cut cannot be handled: remove any containers and networks named `openlab1-*` by hand, and treat the run as interrupted.
- If attempt 1 of a pass is not judged Connected by the full rules, that pass ends.
- No private key leaves a container. The kernel listings leave out the session keys.
