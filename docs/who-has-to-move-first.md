# Who has to move first?

A VPN peer wants to change its certificate issuer. In this lab, the gateway owner had to act first. When a tunnel was already up, skipping that step went unnoticed until the tunnel was restarted.

## The question

Two organisations share a VPN tunnel, and each side checks the other’s certificate. One side plans to move to a new certificate authority (CA). On its own equipment, that looks like a simple certificate swap.

But the other side’s gateway may name the CA it accepts for this peer. **So can the peer change its issuer alone, or must the gateway owner act first?**

## The setup

Two containers on one Linux host, both running strongSwan 6.1.0, connect with IKEv2/IPsec. The peer has one key and two certificates. They match except for the CA that issued them. The gateway always has both the old and the new CA installed. Only two things change: which certificate the peer shows, and which CA the gateway **names** for that peer.

![Test setup. One Linux host runs two containers on a private network. The peer starts every connection and has one key and two certificates, one from each CA. The gateway always has both CAs installed. Only the certificate shown and the CA named change.](test-setup.svg)

We ran nine attempts, three times over, each time with new containers and new certificates. The rules for judging them were fixed before the run and are in [the test plan](https://shaunchen.sg/demos/who-has-to-move-first-test-plan).

## Observed evidence

Run `openlab1-20261228T005622Z`, 28 December 2026. This is lab evidence, not a product certification.

| # | Peer’s certificate from | Gateway names | Result, 3 of 3 passes |
| --- | --- | --- | --- |
| 1 | Old | Old | Connected |
| 2 | New | Old | **Refused because of the CA** |
| 3 | New | No CA limit | Connected |
| 4 | New | New | Connected |
| 5 | Old | New | **Refused because of the CA** |
| 6 | Old | Old and new | Connected |
| 7 | New | Old and new | Connected |
| 8 | New | New | Connected |
| 9 | Old, then new | Old | Stayed up, then **refused because of the CA** |

**In this lab, the gateway owner had to act before the peer could change issuer.** The new certificate’s CA was installed on the gateway, and the certificate worked when the gateway named no CA (attempt 3). It was refused when the gateway named only the old CA (attempt 2).

**In this lab, overlapping the two accepted CAs allowed the gateway’s trust-policy change and the peer’s certificate change to happen at different times.** The gateway first named both CAs, then the peer moved, then the gateway dropped the old CA (attempts 6, 7 and 8).

**In this lab, one IKE key renewal did not expose the trust mismatch, but the full restart that followed did.** The peer switched certificates while the tunnel was up, and traffic kept flowing. [Renewing the keys does not authenticate the peer again](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8.3), so nothing looked wrong until the tunnel was closed and started again.

![Attempt 9 in four steps. Start: the peer has the certificate from the old CA and the tunnel is up. Switch: the peer has the certificate from the new CA and the tunnel stays up. Renew IKE keys: the tunnel stays up. Full restart: the gateway refuses. The gateway named only the old CA throughout. All three passes gave the same result.](late-failure.svg)

We also saw two things that make this harder to diagnose:

- **The peer was not told why.** In all nine refusals, its log said only that authentication failed. The reason was in the gateway’s log.
- **The gateway’s certificate request did not help.** It asked for both CAs every time, whichever one it named for this peer.

## What this means for a change plan

A certificate change on one side can depend on a trust setting on the other. Before a peer changes its issuer, these questions are worth asking:

1. **Who owns the gateway at the other end,** and which CA does it name for this peer?
2. **Can it accept both CAs for a short time?** An overlap widens trust, so it needs an owner and an end date.
3. **How will you test the change?** A tunnel that stays up, even through a key renewal, does not prove that the new certificate is accepted. In this lab, the refusal appeared only at the full restart.
4. **Who can read the gateway’s log** if the connection is refused?

## How it was checked

One person and three AI agents did the work, each in a separate role. The architect agent wrote the plan and the code. The runner agent ran the approved version once. The reviewer agent checked the plan and code before the run, and judged the raw records afterwards without using the analysis code. **Its verdicts matched the automatic ones in all 27 attempts.** The Principal, Shaun Chen, approved the run and accepted the finding.

Two things did not go to plan:

- **The test plan was not published before the run.** We meant to publish it first. Its rules were fixed and reviewed the day before, but only our own records show that.
- **The computer paused for about 87 seconds** before one of the 27 attempts connected. The cause is unconfirmed. No tunnel was open, and the attempt then ran normally. It did not affect the verdict under the fixed rules.

The code and the records are in this repository.

## Limitations

- **Product:** one open-source product, one version and one configuration style, at both ends. Commercial gateways may name CAs, log refusals and handle overlaps differently.
- **Environment:** two containers on one machine, with no address translation and no real network faults.
- **Overlap:** attempts 6 to 8 each started a new connection. They show separate change times, not a change without interruption.
- **Trust checks:** no revocation checking, and no test of whether the overlap still refuses a peer with a different name.
- **Keys:** the peer kept the same private key. This tests a change of issuer, not a change of key.
- **Late failure:** one key renewal and one full restart. Certificate expiry, policy reloads and network failures were not tested.
- **Cryptography:** classical only. Nothing here supports a post-quantum claim.
- **Use:** no claim about production, safety or operational technology (OT) sites.
- **Repeatability:** nobody outside the project has repeated this yet, so we do not call it reproducible.

## Related

- [Test plan: Who has to move first?](https://shaunchen.sg/demos/who-has-to-move-first-test-plan) The full method, the exact rules and the limits.
- [Hybrid PQC at the Network Boundary](https://shaunchen.sg/demos/hybrid-pqc-network-boundary) An earlier demo about changing how keys are agreed. This lab is about which certificates are trusted.

## Sources

1. [strongSwan `swanctl.conf` manual](https://manpages.debian.org/trixie/strongswan-swanctl/swanctl.conf.5.en.html), for the `cacerts` setting
2. [strongSwan 6.1.0 release](https://strongswan.org/blog/2026/09/07/strongswan-6.1.0-released.html)
3. [RFC 7296, section 2.8.3](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8.3), on renewing keys and authenticating again

*Independent research on a synthetic lab. Views are personal, not my employer’s. This work is not affiliated with or endorsed by the strongSwan project.*
