# Who has to move first?

A small lab about changing the certificate issuer of a VPN peer. It tests whether the peer can change alone, or whether the owner of the gateway has to act first. Both ends run strongSwan 6.1.0 in containers.

> [!WARNING]
> **For lab use only. Every certificate, name and address here is synthetic.**
>
> - **strongSwan 6.1.0 has known vulnerabilities, fixed in 6.2.0.** The lab keeps 6.1.0 because that is the version we tested. Do not use the image for anything else. See the [6.2.0 release notes](https://strongswan.org/blog/2026/12/07/strongswan-6.2.0-released.html).
> - **Do not use these certificates, settings or scripts on a real network.** The certificate authorities were made for this test and nobody maintains them. There is no revocation checking.
> - **Attempt 3 removes the CA limit on purpose,** as a control. It is not a recommended setting.
> - The containers run with the `NET_ADMIN` capability, on a private Docker network with no route out. Use a machine where that is acceptable.
> - The lab shows how one version of one product behaved on one machine. It is not a product certification or advice for a production change, and it makes no post-quantum claim.

## Start here

| If you want to | Go to |
| --- | --- |
| Read the result | [Result page](docs/who-has-to-move-first.md) |
| Read the method and the exact rules | [Test plan](docs/who-has-to-move-first-test-plan.md) |
| Check the published verdicts yourself | [Check the records](#check-the-records). It needs no Docker |
| Run the lab yourself | [Repeat the lab](#repeat-the-lab) |

## What is in each folder, and its licence

| Path | Contents | Licence |
| --- | --- | --- |
| `README.md` | This page | CC BY 4.0 |
| `docs/` | The result page, the test plan and the diagrams | CC BY 4.0 |
| `evidence/` | The sealed records of the published run, the automatic verdicts and the preflight report. This includes the saved copies of the configurations | CC BY 4.0 |
| `lab/`, except the next two rows | The code that ran the test and judged the records, and its tests. `run.py` writes the strongSwan configurations | MIT |
| `lab/README.md` | Notes on the code | CC BY 4.0 |
| `lab/example-run/` | A trial run that the tests use. **It is not evidence** | CC BY 4.0 |
| `preflight/` | The build file, and the script that builds the image and checks your machine | MIT |
| `repeat/` | A script that repeats the lab on your own image | MIT |
| `.gitattributes`, `.gitignore` | Settings for git | MIT |

The full texts are in [`LICENSE`](LICENSE) (MIT) and [`LICENSE-CONTENT`](LICENSE-CONTENT) (CC BY 4.0). Copyright 2026 Shaun Chen.

To credit the text, diagrams or records: *“Who has to move first?” by Shaun Chen, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).* Add a link to this repository, and say if you changed anything.

**strongSwan is not included.** This repository holds no strongSwan source code or binaries, and we publish no container image. When you build the image, the build file downloads the 6.1.0 release from the strongSwan project and checks its SHA-256 hash. The base image and the other packages come from Debian. All of them keep their own licences. strongSwan is released under the GPLv2, so if you pass on an image that you built, check what those licences ask of you.

## Check the records

You need Python 3.6 or later.

```
python3 lab/test_analyse.py
python3 lab/analyse.py evidence/RUN-ID
```

The first command tests the analysis code on deliberately wrong records. The second checks the seal and judges all 27 attempts again. Replace `RUN-ID` with the name of the run folder in `evidence/`. It writes the two verdict files again, and `git status` should then show no change.

A seal shows whether the records changed after they were sealed. It cannot prove how they were made. To check that for yourself, repeat the lab.

## Repeat the lab

You need Docker, git, Bash, OpenSSL, Python 3.6 or later, and a clone of this repository. Building the image needs internet access, because it downloads packages and the strongSwan source. The published run used Docker on an Apple silicon Mac. Earlier trials included an emulated machine.

```
./preflight/preflight.sh
python3 repeat/repeat.py run
python3 repeat/repeat.py judge runs/RUN-ID
```

1. **The preflight** builds the image and checks that your machine can carry the tunnel. Go on only if it reports `QUALIFIED`. If it prints `NOT STARTED` because names are already in use, it has changed nothing.
2. **The run** makes 27 attempts. The published run took about seven minutes. Keep the computer awake and leave it alone until the run ends.
3. **The judging** applies the rules of the test plan to your records.

Your image will not be identical to ours. The strongSwan release and the base image are fixed, but Debian’s other packages may be newer. `run.json` in each run folder records the versions used. `repeat.py` accepts your own image and uses the published code for everything else.

Nobody outside the project has repeated the lab yet, so we do not call it reproducible. **If you repeat it, please open an issue with your verdict files, whatever the result.**

## About the records

- **No private keys.** The keys never left the containers, and the containers were removed after each pass. The listings leave out the session keys.
- **Revision.** The records name the revision of a private working repository, which you will not find here. To check that this is the same code, compare the files in `lab/` with the hashes in the run’s `run.json`.
- **Newer preflight script.** The script in `preflight/` waits longer on slow machines and does not count repeated messages twice. Since version 1.0.2, it does not start if the names it needs are in use, and it removes only what it created itself. An earlier version, with the same tests, produced `evidence/preflight-report.txt`. The build file has not changed.
- **One long gap.** The computer paused for about 87 seconds before one attempt. The cause is unconfirmed, and it affected no verdict.

*Independent research on a synthetic lab. Views are personal, not my employer’s. This work is not affiliated with or endorsed by the strongSwan project.*
