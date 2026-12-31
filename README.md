# Coordinated software activation for network devices

A Python simulation accompanying [draft-kapiyoldas-opsawg-avr-01](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/01/), an individual Internet-Draft by Baris Kapiyoldas. This repository is maintained independently of the IETF. [Current draft and revision history](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/)

The draft's local experiment refers to [commit ca1d01a](https://github.com/bariskapiyoldas/ietf-avr/tree/ca1d01a0e7fff55702c4d9d3b4a0ea5ba3673ec0), with 114 tests. This branch keeps that history and continues from it. The persistent coordinator in `journal.py` and the device agent in `agent.py` are newer than the draft. The draft describes the behavior they try out, not this code.

## Why coordinate updates?

Two routers both need a security fix. Each can carry 100 units of traffic and their shared service needs 75. If both agents check the other path before either drains, both may proceed. This example serializes admission across the shared service. A reservation stays in effect after its start deadline if the outcome is uncertain.

## Run it

The experiment uses temporary keys, synthetic device state and an HTTPS server bound to loopback. It never installs software or connects to a router.

Use Python 3.10 or later with SQLite, plus the OpenSSL CLI with support for the -addext option. In an isolated environment on Linux, install the dependencies once.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

`python verify.py` runs both examples and the whole test suite. The clock advances in simulated minutes. The persistent example (`python journal_demo.py`) prints:

```text
02:00 R1 reserved
02:03 R1 activation started, reply lost
02:04 coordinator restarted; R1 reservation reloaded
02:06 R2 refused: unavailability budget exceeded
02:11 R1 verified from signed evidence
02:11 R2 admitted on a new request
```

## Three models

| Model | Outstanding operations | After a coordinator restart |
| --- | --- | --- |
| `avr.py`, baseline | Limited by capacity groups, in memory | Reservations are forgotten and the peer can be admitted |
| `guarded.py`, the draft's experiment | One across the whole domain | Admission stays blocked; the lost job cannot be reconciled |
| `journal.py` | Limited by capacity groups, stored in SQLite | The job is reloaded and released only by cancellation or signed evidence |

In `journal.py` every job is committed before the caller is told it may proceed. A newer coordinator takes over the journal under a higher epoch, the older one is refused, and grants signed by it can no longer start anything. A reservation that never authorized a drain can be cancelled. Anything further needs the same executor receipt and service observation as before. A change to the capacity groups stops new admissions while any operation is open.

## The device agent

`agent.py` stands in for the software on the router. `start_drain` gives it an order to withdraw traffic, which it also records before acting. The coordinator turns a grant into one signed start decision with `start_decision`; repeating the request returns the same decision. The agent commits its intent before calling the installer, so a decision is run at most once. It refuses a decision that arrives at or after the latest start time, names another device or running image, or comes from a coordinator older than one it has already heard from.

| What happened to the reply or the job | How capacity can be released |
| --- | --- |
| Installed | The agent's receipt and an independent health observation |
| Never delivered, or delivered too late | The coordinator sends a revocation, the agent returns the traffic, records that the operation is barred, and only then signs a "never started" receipt. A health observation is still required |
| Drained, but never activated | The agent returns the traffic, bars the operation for good and signs a "drain cancelled" receipt. A health observation is still required |
| Drain, installer or device stopped mid-way | Restart the device. Its agent reads the running and next-boot images, returns the traffic and signs what happened: installed, interrupted or drain cancelled. A health observation is still required. No operator is needed |
| The device does not come back, or runs an unknown image | It is not released. The redundant device keeps the traffic and its update waits until this one is repaired or replaced |

A missing reply, a timeout or an expired grant is never enough on its own. `overdue` lists operations open for longer than a limit, with the next step, so that waiting is never silent. Triggering the restart is left to a watchdog or management controller and is not modeled. Recovery assumes that no installer survives a restart.

These properties depend on the agent keeping its journal and on a trusted clock.

## What can be reproduced?

| Command | Observation |
| --- | --- |
| `python reproduce.py` | The baseline admits the peer in four deliberately incomplete scenarios. |
| `python -m unittest -v test_journal` | Restart and abrupt exit followed by reconciliation, stale coordinator, concurrent requests, unrelated service groups, refusal history. |
| `python -m unittest -v test_agent` | Repeated and late delivery, installer failure, revocation before release, fencing of an older coordinator. |
| `python -m unittest -v test_guarded test_revision` | A missing terminal record, an unresolved drain, a restart or changed group membership prevents premature release. Withdrawals survive restart. |
| `python -m unittest -v test_delivery` | Local HTTPS transfer of inert bytes, interrupted reads, redirects, digest errors and staged file replacement. |
| `python -m unittest -v test_policy_01 test_advisory` | Illustrative policy inputs and manually encoded historical vendor conditions. No live advisory lookup. |
| `python -m unittest -v test_avr test_bridge` | Original coordinator and comparison fixtures. |

The guarded and persistent models bind an executor receipt and an independent service observation to the same grant. They check the running and next-boot images, outstanding work and the observation interval. The two-minute interval is an example. A verified recovery to an affected image leaves exposure open.

## Limits and review questions

The tests assume a trusted clock, correct inventory and honest signed observations. Signatures alone cannot prove that a device has no queued command. The journal protects one coordinator file on one host: it provides no replication or consensus, and it trusts the file's contents. The inventory is supplied again at each start. The agent is a simulation: it hears of a newer coordinator only from a message, drains only through a callable supplied by the test, and simulates a restart by changing `boot_id`. There are no live routing probes, real installation or rollback. Do not discard a journal or guard database to resume a real rollout. Do not deploy any of these models on production equipment.

Which device evidence can rule out a delayed reboot after a lost acknowledgement? How would an operator reconcile a reservation after losing the journal itself?

## Review

[Open review question: When can a router’s maintenance reservation be released after contact is lost?](https://github.com/bariskapiyoldas/ietf-avr/issues/1)

See [review scenarios](REVIEW.md) for questions and ways to reproduce the behaviors. Feedback through GitHub Issues is welcome. Please use synthetic examples and omit real device names, logs, credentials and internal topology.

## License

The code and documentation in this repository are licensed under the [Apache License 2.0](LICENSE). The Internet-Draft is subject to the IETF Trust Legal Provisions, not this license.
