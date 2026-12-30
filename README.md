# Coordinated software activation for network devices

A Python simulation accompanying the individual Internet-Draft *Coordinated Vulnerability-Triggered Software Activation for Network Devices* by Barış Kapıyoldaş. The current published revision is [draft-kapiyoldas-opsawg-avr-01](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/01/). [Revision history](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/). This independent repository and Internet-Draft are not an RFC or an IETF working-group specification.

The existing reference simulation was introduced with [revision 00](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/00/). It illustrates selected admission and recovery behavior; it is not a complete implementation or conformance test of revision 01.

## Why coordinate updates?

Two routers both need a security fix. Each can carry 100 units of traffic and their shared service needs 75. If both agents check the other path before either drains, both may proceed. This example serializes admission across the shared service. A reservation stays in effect after its start deadline if the outcome is uncertain.

## Run the example

Use Python 3.10 or later. From the repository root on macOS or Linux, run the following commands.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
python -m unittest -v
```

The demo uses synthetic timestamps, temporary signing keys and simulated health reports. Neither the tests nor the demo contact network equipment.

```text
10 R1 reserved
10 R2 deferred: unavailability budget exceeded
12 R1 verified
13 R2 reserved
15 R2 verified
```

## Model boundaries

The coordinator checks a supplier signature, matches the source image, verifies the target digest and reserves capacity across configured groups. It checks the budget again before authorizing traffic drain and before activation. A separate fixture supplies restoration evidence. A failed verification freezes the simulated rollout.

The lock and replay history live in one process. The model trusts its clock, inventory, group definitions, and health fixtures. It does not implement durable recovery, distributed fencing, advisory discovery, real BGP sessions, telemetry, software installation, or rollback. The synthetic signed data has no standardized wire format. Do not connect this model to production devices.

## Review

[Open review question: When can a router’s maintenance reservation be released after contact is lost?](https://github.com/bariskapiyoldas/ietf-avr/issues/1)

See [review scenarios](REVIEW.md) for questions and ways to reproduce the behaviors. Feedback through GitHub Issues is welcome. Please use synthetic examples and omit real device names, logs, credentials and internal topology.
