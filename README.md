# Coordinated software activation for network devices

A Python simulation accompanying the individual Internet-Draft *Coordinated Vulnerability-Triggered Software Activation for Network Devices* by Barış Kapıyoldaş. The current published revision is [draft-kapiyoldas-opsawg-avr-01](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/01/). [Revision history](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/). This independent repository and Internet-Draft are not an RFC or an IETF working-group specification.

The existing reference simulation was introduced with [revision 00](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/00/). It illustrates selected admission and recovery behavior; it is not a complete implementation or conformance test of revision 01.

## Why coordinate updates?

Two routers both need a security fix. Each can carry 100 units of traffic and their shared service needs 75. If both agents check the other path before either drains, both may proceed. This example serializes admission across the shared service. A reservation stays in effect after its start deadline if the outcome is uncertain.

## Review experiment for revision 01

This branch explores a working revision. The Datatracker link above identifies the submitted document. The experiment uses temporary keys, synthetic device state and an HTTPS server bound to loopback. It never installs software or connects to a router.

Use Python 3.10 or later with SQLite, plus the OpenSSL CLI with support for the -addext option. In an isolated environment on Linux, install the dependencies once.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Run the example and test suite together with `python verify.py`. Run `python guarded_demo.py` for the example alone. The clock advances in simulated minutes.

```text
02:00 R1 reserved
02:03 R1 activation started, reply lost
02:06 R2 blocked after R1 start deadline
02:11 R1 verified after two simulated minutes
02:11 R2 admitted on a new request
```

## What can be reproduced?

| Command | Observation |
| --- | --- |
| `python reproduce.py` | The baseline admits the peer in four deliberately incomplete scenarios. |
| `python -m unittest -v test_guarded test_revision` | A missing terminal record, an unresolved drain, a restart or changed group membership prevents premature release. Withdrawals survive restart. |
| `python -m unittest -v test_delivery` | Local HTTPS transfer of inert bytes, interrupted reads, redirects, digest errors and staged file replacement. |
| `python -m unittest -v test_policy_01 test_advisory` | Illustrative policy inputs and manually encoded historical vendor conditions. No live advisory lookup. |
| `python -m unittest -v test_avr test_bridge` | Original coordinator and comparison fixtures. |

The guarded model binds an executor receipt and an independent service observation to the same grant. It checks the running and next-boot images, outstanding work and the observation interval. The two-minute interval is an example. A verified recovery to an affected image leaves exposure open.

## Limits and review questions

SQLite persists a single outstanding token and withdrawn digests. This deliberately serializes all jobs within the lab domain. A process exit with a pending operation stops further admission. The lab cannot reconstruct the lost job or reconcile it automatically. Do not discard the guard database to resume a real rollout. Use a fresh directory for each isolated experiment.

The tests assume a trusted clock, correct inventory and honest signed observations. Signatures alone cannot prove that a device has no queued command. The examples provide no distributed fencing, live routing probes, real installation or rollback. The original `avr.py` and `demo.py` remain available for comparison. Use the guarded example for this branch. Do not deploy either model on production equipment.

Which device evidence can rule out a delayed reboot after a lost acknowledgement? How would an operator reconcile an orphaned reservation after losing the coordinator?

## Review

[Open review question: When can a router’s maintenance reservation be released after contact is lost?](https://github.com/bariskapiyoldas/ietf-avr/issues/1)

See [review scenarios](REVIEW.md) for questions and ways to reproduce the behaviors. Feedback through GitHub Issues is welcome. Please use synthetic examples and omit real device names, logs, credentials and internal topology.
