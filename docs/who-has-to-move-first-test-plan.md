# Who has to move first? Open test plan

Shaun Chen · 28 December 2026 · Version 1.0

**Status.** The rules on this page were fixed and reviewed on 27 December 2026. The run took place on 28 December 2026. We meant to publish this plan before the run, but did not. It is published together with [the result](https://shaunchen.sg/demos/who-has-to-move-first).

**This plan tests whether a VPN peer can change its certificate issuer alone, or whether the gateway owner has to act first.** It uses open-source software at both ends, so anyone can check the method and repeat it. The rules below are fixed before the run.

## Questions

1. **Who moves first?** If the gateway names one certificate authority (CA) for a peer, is a valid certificate from another installed CA refused?
2. **Can both sides avoid switching together?** If the gateway names both CAs for a while, can the peer move at its own time?
3. **Can the failure come late?** If the peer switches while a tunnel is up, does the tunnel survive the switch and one IKE key renewal, then fail at the next full restart?

This is a synthetic lab. It will show how one version of one open-source product behaves. It will not show how commercial gateways behave, and it says nothing about post-quantum security.

## Setup

![Test setup. One Linux host runs two containers on a private network. The peer starts every connection and has one key and two certificates, one from each CA. The gateway always has both CAs installed. Only the certificate shown and the CA named change.](test-setup.svg)

| Part | Choice |
| --- | --- |
| VPN software | strongSwan 6.1.0 at both ends. The formal run uses the upstream release without changes. Release file SHA-256: `fe6c97481298767213cfc2e9a1da29fdd8018d481ff4cb9cf0283099654f20d4` |
| Host | An Apple silicon Mac running Docker 29.2.1, with Linux kernel 6.12.69. The Linux kernel provides IPsec. The formal run uses the exact image that passed the preflight |
| Containers | One gateway and one peer, from the same image. The base image is pinned by digest |
| IKEv2 | AES-256-GCM, PRF SHA-384, ECP-384 |
| ESP | AES-256-GCM |
| Certificates | ECDSA P-256, created for each pass and thrown away afterwards |
| Identities | `gw.lab.invalid` and `peer.lab.invalid` |

The gateway names a CA with strongSwan’s [`cacerts` setting](https://manpages.debian.org/trixie/strongswan-swanctl/swanctl.conf.5.en.html), which lists the CAs to accept for a peer:

```
remote {
    auth = pubkey
    id = peer.lab.invalid
    cacerts = old-ca.crt
}
```

Three design choices matter:

- **The peer uses one key for both certificates.** Name, alternative name, key, key usage and validity period are also the same. Only the issuer details, serial number and signature differ, as they must.
- **Traffic outside the tunnel is blocked.** Without this, a ping can succeed over the ordinary network and look like a working tunnel.
- **Each attempt changes one thing from the one before.** The connection’s name also changes, because it carries a tag for that attempt. The name plays no part in authentication.

## Attempts

Attempts 1 to 8 each start a new connection and change one thing from the attempt before. Attempt 9 returns to the starting settings and then works on a tunnel that is already up.

| # | Peer shows | Gateway names | Why we run it | Expected |
| --- | --- | --- | --- | --- |
| 1 | Old | Old | Working baseline | Connects |
| 2 | New | Old | The peer changes alone | Refused |
| 3 | New | No CA limit, so any acceptable chain to an installed CA may match | Control: shows the new certificate works when no CA is named | Connects |
| 4 | New | New | The gateway owner acts | Connects |
| 5 | Old | New | Control: shows the old CA can really be retired | Refused |
| 6 | Old | Old and new | Overlap: the gateway prepares | Connects |
| 7 | New | Old and new | Overlap: the peer moves | Connects |
| 8 | New | New | Overlap: the gateway retires the old CA | Connects |
| 9 | Old, then new | Old | The peer switches while the tunnel is up. See below | Stays up, then refused |

Attempt 3 is the key control. If the new certificate connects when no CA is named and fails when the old CA is named, the naming made the difference. Attempt 3 is not a recommended setting.

### The overlap pattern

![The overlap pattern in four steps. Today: the peer shows the old CA and the gateway names the old CA. Prepare gateway: the gateway names both CAs. Migrate peer: the peer shows the new CA. Retire old CA: the gateway names only the new CA. This pattern is under test, not yet proven.](overlap-pattern.svg)

**An overlap widens trust, so it needs limits.** While it lasts, certificates from two CAs are accepted for this peer. The gateway still requires the same peer name throughout. In real use, an overlap also needs an owner and an agreed end date. It is not a reason to accept every installed CA.

### Attempt 9 in three steps

1. **Switch.** Start the tunnel with the old certificate, then replace it with the new one on the peer. The tunnel should stay up.
2. **Renew the IKE keys.** The tunnel should still stay up, because [renewing keys does not authenticate the peer again](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8.3).
3. **Restart.** Close the tunnel fully and start it again. The gateway should refuse.

Reauthentication is outside this test. A complete close and a fresh start give a clear new sign-in.

**These expectations are informed, not blind.** The architect agent ran feasibility trials on another machine while writing this plan. Nobody has reviewed them independently, so they are not evidence and this plan does not report their results.

On 27 and 28 December, before the run, the test code also ran attempt 1 three times on the same Mac as a tool check. Those three are not part of the run.

## Rules for the result

These rules are fixed before the run. This section explains them in plain words. **The appendix gives the exact fields and log lines, and it decides if the two ever differ.** The analysis code must apply the appendix exactly, and is tested first with deliberately wrong records.

**An attempt counts as connected only if all of these hold:**

1. Just before the attempt, neither end has an IKE or IPsec session, and test traffic fails.
2. Afterwards, both ends show one and the same IKE session and one matching pair of IPsec sessions.
3. Five out of five test pings pass, the traffic counters rise by exactly those packets at both ends, and the capture shows the same number of encrypted packets each way.

**An attempt counts as refused because of the CA only if all of these hold, for the same connection:**

1. **Trusted chain.** The gateway logs that it traced the certificate to its issuing CA, which is installed and trusted.
2. **Key ownership.** The gateway logs that the peer’s signature was successful. This proves that the peer holds the private key. It does not prove that the certificate is acceptable for this connection.
3. **CA restriction.** The gateway then logs `constraint check failed: peer not authenticated by CA`, followed by the CA it names.
4. **No session.** No IKE session is established and no IPsec session is installed at either end. A leftover half-open entry does not change the result.
5. **No traffic.** Test traffic fails.

Points 1 and 2 matter because they rule out a bad certificate or a wrong key as the cause.

**Every sign-in must also prove which certificate was used.** Attempts 1 to 8 have one sign-in each. Attempt 9 has two, the start and the restart, and each is checked separately.

- Both ends start fresh for each of attempts 1 to 8, and once for attempt 9. A gateway keeps certificates from earlier connections in memory, and a fresh start clears them.
- The peer holds only one certificate of its own at a time.
- We record that certificate’s serial number and SHA-256 fingerprint. The certificate the gateway received must have the same fingerprint.
- The gateway’s log must show the matching issuing CA.

**Every record must belong to its attempt.** Each attempt has its own random tag. It appears in the configuration, logs, session listings and packet captures, so records from attempt 4 cannot stand in for attempt 8. This guards against mix-ups, not against someone who sets out to forge records.

**In attempt 9, step 2 counts as an IKE key renewal only if:**

- both IKE session identifiers change, the old IKE session is gone from both ends, and the log says the IKE session was rekeyed
- the IPsec session identifiers stay the same, so this was not only a renewal of the traffic keys
- the capture shows one renewal exchange and no new authentication exchange in that step. A message that was sent again because a packet was lost counts once
- test traffic still passes and the same counters keep rising

**Anything else is Unresolved.** That includes a refusal with a different log message. The reviewer then judges the raw records against these same rules. We publish both the automatic result and the reviewed one.

### How attempts answer the questions

| Question | Answered yes if |
| --- | --- |
| 1. Does the gateway owner have to act first? | 1, 3 and 4 connect, 2 is refused because of the CA, and the return to the old settings in 9 connects |
| 2. Can the peer move at its own time during an overlap? | 6, 7 and 8 connect, and 5 is refused because of the CA |
| 3. Can the failure come late? | In 9, the tunnel stays up through the switch and the key renewal, then the restart is refused because of the CA. “Stays up” means it still meets connected rules 2 and 3 |

We run the whole sequence three times, each with new containers and new certificates. That makes 27 attempts. A question is answered only if all three passes agree. Otherwise it is Unresolved.

## What we record

Each attempt keeps:

- the configuration of both ends, before and after
- a packet capture, which begins and ends with a marker that carries the attempt’s tag. On arrival, the gateway’s capture also shows each decrypted test ping. That is normal on Linux and does not mean the ping travelled in the clear
- the log files of both ends, with configuration messages at log level 2. Every line that decides a verdict carries the IKE session’s number
- session listings from both ends, before the attempt and after the test traffic
- a manifest with the tag, the commands and time of each step, and the SHA-256 hash of every record
- the ping output

All records are sealed with SHA-256 hashes before analysis. We also record the host, Docker and kernel versions, the image digest and the IPsec engine.

We also record two things that have no pass or fail:

- **What the peer’s own log says after a refusal,** and whether it names the CA as the reason.
- **Which CAs the gateway asks for in its first, unencrypted reply,** and whether that shows which one it names for this peer.

## How the run works

1. **Qualify the host.** A short preflight builds the image and tests one tunnel with a shared key and no certificates. It confirms that traffic is blocked without a tunnel, that the Linux kernel carries it, and that an IKE key renewal can be told apart from other events.
2. **Review the design.** The reviewer checks this plan and the preflight result.
3. **Publish this plan,** once the preflight and the design review have both passed. We missed this step. The plan was published with the result, after step 8.
4. **Build and test offline.** The test and analysis code is finished, then checked with deliberately wrong records.
5. **Review the code.** The reviewer checks the exact version and returns GO or NO-GO.
6. **Approve.** The Principal gives the go-ahead for that version only.
7. **Run** attempts 1 to 9, three times.
8. **Seal, analyse and review** the raw records.

**Only the Linux kernel’s IPsec is used.** The software is built without strongSwan’s own userspace engine, so that engine cannot take over unnoticed.

**Stop rules.** If attempt 1 is not judged connected by the full rules, that pass ends. This is the only judgement made before the records are sealed, and attempt 1 is judged again afterwards. An attempt is repeated only when the host or a container fails, never because of its result. Interrupted records are kept and reported. No rule changes once the run has started.

## Roles

The lab uses one person and three AI agents. No agent approves its own work.

| Role | Does | Does not |
| --- | --- | --- |
| Principal (Shaun Chen) | Sets the scope, approves the run, accepts the finding | – |
| Architect agent | Writes this plan, the test code and the analysis code | Approve or review its own work |
| Runner agent | Runs the approved version and returns the records | Change code, rules or records |
| Reviewer agent | Checks the code before the run and the raw records afterwards | Write or run the test |

## What we will publish

We will publish the result whichever way it goes.

| Outcome | What we will say |
| --- | --- |
| Question 1 is yes | In this lab, the gateway owner had to act before the peer could change issuer |
| Attempt 2 connects | In this lab, naming a CA did not restrict the peer. Test the setting before relying on it |
| Question 2 is yes | In this lab, overlapping the two accepted CAs allowed the gateway’s trust-policy change and the peer’s certificate change to happen at different times |
| Question 3 is yes | In this lab, one IKE key renewal did not expose the trust mismatch, but the full restart that followed did |
| Anything Unresolved | What we saw, and why we could not settle it |

The public kit will hold the build file, configurations, scripts, analysis code, this plan, and sanitised records with their hashes. It will not hold private keys. We will call the lab reproducible only after someone outside the project has repeated it from the kit.

The rules did not change between the final review of this plan and the run. Any later change is dated and explained here.

| Version | Date | Change |
| --- | --- | --- |
| 1.0 | 28 December 2026 | First published version. Since the final review of the rules on 27 December, only the publication notes, a note about three tool checks before the run, the byline and the format of the diagrams have changed. No rule has changed |

## Limits

- One open-source product at both ends, so this is not a test between different vendors.
- One version and one configuration style. Commercial gateways may name CAs, log refusals and handle overlaps differently.
- Containers on one machine, with no address translation and no real network faults.
- Classical cryptography only. Nothing here supports a post-quantum claim.
- Attempts 1 to 8 start new connections, so the overlap test shows separate change times, not a change without interruption. How long an overlap should last is a decision for the owners, not something this lab can answer.
- No claim about production, safety or operational technology (OT) sites.
- No revocation checking, and no test of whether the overlap still refuses a peer with a different name.
- The peer keeps the same private key throughout. This tests a change of issuer, not a change of key.
- One IKE key renewal and one full restart only. Other events that could expose a mismatch, such as certificate expiry, a policy reload or a network failure, are not tested.

## Appendix: exact verdict definitions

These definitions decide every verdict. Session fields come from `swanctl --list-sas --raw`, certificates from `swanctl --list-certs --pem`, and log lines from each end’s own log file. “The old CA” and “the new CA” stand for the CA names used in the run.

### A. Tags and records

1. **Tag.** Before each attempt, the test code makes a tag from the pass, the attempt and eight random hexadecimal characters, for example `p1a4-3f9c21ab`. At both ends, the tag is the name of the connection and of its IPsec session. Attempt 9 has one tag, and its steps are numbered 0 to 3. Attempts 1 to 8 have only step 0.
2. **Manifest.** When an attempt ends, the test code writes a manifest with the run, approved revision, code hashes, pass, attempt, tag and image ID. It also lists the commands and the start and end time of each step, the log line where each step starts, and the SHA-256 hash of every record.
3. **A record belongs to an attempt only if all of these hold:**
   - The pass and attempt in the tag are the ones being judged, and the record’s hash matches the manifest.
   - The run, approved revision, code hashes and image ID in the manifest are those of the run.
   - Both configurations, and the connection each end has loaded, use this tag and no other. Both stay the same throughout the attempt, and the gateway names exactly the CAs for this attempt in every listing.
   - Every session listed uses this tag as its name.
   - Each log is new for this attempt, and every session name in it is this tag.
   - Each step’s capture begins and ends with a marker: a ping and its reply, sent between the container addresses, that carry the tag and step number. A capture stops only once the last reply can be read from the file, so a cut-off capture fails.
   - The capture program reports that no packets were dropped.
   - For a sign-in that connects, the IKE identifiers in the capture equal those in the session listings.
4. **Nothing is used twice.** No tag, and no `initiator-spi` seen in a capture, appears in more than one attempt of the run. If one does, every attempt that shares it is Unresolved.
5. **The run as a whole.** If the seal is missing, cannot be read or does not match exactly the records there are, or if the run’s own record cannot be used, every attempt is Unresolved.

**Log lines and session numbers.** strongSwan starts each line about a session with its number. The gateway writes its first few lines, including `received end entity cert`, with the number alone, for example `<1>`. After it matches the connection, it writes `<p1a4-3f9c21ab|1>`. Lines with the same number are the same session. The gateway must log `selected peer config` with this tag exactly once for each sign-in. A later line that ends in `unacceptable` followed by a reason is not counted here.

### B. Attempts, sign-ins, counting and waiting

- **Attempts 1 to 8:** both strongSwan processes are stopped, all kernel IPsec state is cleared, and both start again with empty logs. There is exactly one `swanctl --initiate`.
- **Attempt 9:** both ends start fresh once. Each step has its own section of the logs and its own capture. Step 0 has one initiate, step 1 none, step 2 one IKE renewal, and step 3 one terminate and one initiate.
- **Commands:** each end loads its configuration exactly once before step 0. After that, only the peer is given commands: the ones above, and one reload of its configuration and certificate in step 1. The manifest’s list of commands and strongSwan’s own logs must both show exactly these. Commands that only read are not counted.
- **Sign-in:** one `swanctl --initiate` and everything it causes. In attempts 1 to 8, it is the whole of step 0. Attempt 9 has two, in step 0 and in step 3 after the close. Section D applies to each sign-in separately. Section E applies only when we judge whether a sign-in was refused because of the CA. Both use only that step’s records.
- **Counting messages in a capture:** we count IKE messages, not packets. A message is identified by its two IKE identifiers, exchange type, message number, whether it is a request or a response, and which end sent it. Repeats that are identical from the IKE header onward are one message. Two different messages with the same identity make the attempt Unresolved.
- **Counting lines in a log:** we count the lines named in this appendix. strongSwan logs a repeated packet with separate `retransmit` lines, which are allowed.
- **Waiting:** an initiate has a 20-second limit. After an initiate, a renewal or a close, the test code reads the sessions and the kernel’s IPsec state at both ends once a second. It stops when both are as section C, E or F requires at that point, or after 20 seconds. It then runs the pings once, takes the final listings and stops the capture. The verdict uses those final records. Pings are never repeated.

**Before each attempt,** all of these must hold, or the attempt does not start:

1. `--list-sas` returns no session of any kind at either end.
2. The kernel at both ends holds no IPsec states and no tunnel policies. The entries marked socket, which strongSwan adds for its own IKE messages, are expected.
3. Zero of five test pings pass.
4. The gateway’s loaded connection lists exactly the CAs named for this attempt.
5. The peer has exactly one certificate of its own loaded, with its private key.

### C. Connected

1. Each end lists exactly one IKE session, with `state=ESTABLISHED`.
2. `initiator-spi` and `responder-spi` are the same at both ends.
3. Each end lists exactly one IPsec session, with `state=INSTALLED`.
4. The peer’s `spi-out` equals the gateway’s `spi-in`, and the gateway’s `spi-out` equals the peer’s `spi-in`. The kernel at each end holds exactly these two.
5. `local-ts` and `remote-ts` are the two service addresses, mirrored between the ends.
6. Five of five test pings pass. `packets-in` and `packets-out` rise by exactly five at each end.
7. The step’s capture shows exactly five ESP packets from each end. Each carries the IPsec identifier the sender lists as its `spi-out`. Identical repeats count once.

**The four identifiers** are the two IKE identifiers, `initiator-spi` and `responder-spi`, and the two IPsec identifiers, the peer’s `spi-in` and `spi-out`.

### D. Which certificate was used, for each sign-in

1. Just before the sign-in, we record the peer certificate’s SHA-256 fingerprint, serial number, issuer, subject, alternative name and public-key fingerprint. We also record that it matches the loaded private key.
2. We list the certificates the gateway holds just before and just after the sign-in.
3. In this sign-in’s step, the peer logs `sending end entity cert` exactly once, and the gateway logs `received end entity cert` exactly once.
4. The list taken after has exactly one peer certificate that the list taken before does not. Its SHA-256 fingerprint equals the one recorded in point 1. In attempt 9, the old certificate is already in the list before the restart, and it stays there.
5. For this session, the gateway logs `using trusted ca certificate` exactly once, followed by that certificate’s issuer.
6. The step’s capture shows exactly one `IKE_SA_INIT` request and response, then exactly one `IKE_AUTH` request and response, counted as in B. The peer sends both requests, and all four messages belong to one IKE session.

### E. Refused because of the CA

The gateway’s log shows each of these lines exactly once, in this order, all for the same IKE session number:

1. `using trusted ca certificate` with the issuer of the certificate shown
2. `authentication of 'peer.lab.invalid' with … successful`
3. `constraint check failed: peer not authenticated by CA` with the CA the gateway names, on the same line
4. `generating IKE_AUTH response 1 [ N(AUTH_FAILED) ]`

The peer’s log shows `received AUTHENTICATION_FAILED notify error` exactly once. In this sign-in’s step, neither log has an `established between` line. Afterwards, neither end lists an `ESTABLISHED` IKE session or an `INSTALLED` IPsec session, neither kernel holds an IPsec state, and zero of five test pings pass. The step’s capture shows no ESP packet.

### F. Attempt 9

| Step | Must hold |
| --- | --- |
| 0. Start | C and D hold with the old certificate |
| 1. Switch | The new certificate is the only one loaded at the peer. The four identifiers are unchanged. C holds, with each counter five higher |
| 2. Renew, sessions | The command is `swanctl --rekey --ike`, without `--reauth`. `initiator-spi` and `responder-spi` both change, and each end lists only the new IKE session. The two IPsec identifiers are unchanged. C holds, with each counter five higher again |
| 2. Renew, capture | Under the old IKE identifiers, there is exactly one `CREATE_CHILD_SA` request from the peer and one response to it, counted as in B. There is no other `CREATE_CHILD_SA`, no `IKE_SA_INIT` and no `IKE_AUTH` message. The `INFORMATIONAL` messages that delete the old session are expected |
| 2. Renew, log | The peer logs `generating CREATE_CHILD_SA request` once, with no traffic selectors, then once that the IKE session was `rekeyed` |
| 3. Close | Neither end lists a session, neither kernel holds an IPsec state, and zero of five pings pass |
| 3. Restart | D holds with the new certificate, and E holds with the old CA as the one named |

### G. Everything else

If any condition is missing, unreadable or, counted as in B, appears more often than stated, the attempt is Unresolved. A condition is never assumed to hold because a record is absent.

## Sources

- [strongSwan `swanctl.conf` manual](https://manpages.debian.org/trixie/strongswan-swanctl/swanctl.conf.5.en.html), for `cacerts` and `rekey_time`. This page covers version 6.0.1. The 6.1.0 source describes both settings the same way
- [strongSwan 6.1.0 release](https://strongswan.org/blog/2026/09/07/strongswan-6.1.0-released.html)
- [RFC 7296, Internet Key Exchange Protocol Version 2](https://www.rfc-editor.org/rfc/rfc7296.html), section 2.8.3
- [RFC 7296, section 2.1](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.1), for repeated messages
- [strongSwan `swanctl --list-certs`](https://docs.strongswan.org/docs/latest/swanctl/swanctlListCerts.html), for reading the certificate the gateway received

*Independent research on a synthetic lab. Views are personal, not my employer’s. This work is not affiliated with or endorsed by the strongSwan project.*
