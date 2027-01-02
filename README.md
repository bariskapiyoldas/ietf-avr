# Coordinated Software Activation for Network Devices

**[Barış Kapıyoldaş](https://github.com/bariskapiyoldas)** · Author and Developer  
Independent Researcher, Türkiye · [ORCID 0009-0007-5217-6138](https://orcid.org/0009-0007-5217-6138)

**Internet Engineering Task Force** (IETF) · [Datatracker](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/01/) · [Revision history](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/) · [Review scenarios](REVIEW.md)

## Abstract

A coordinator authorizes a router to activate a software image and then loses contact with it. The router may have completed the installation, stopped midway, or never received the instruction. Each outcome requires a different recovery action. A second router carrying the same service must remain available while the first router’s state is uncertain.

This study compares three ways to retain maintenance reservations across a coordinator restart. The persistent model records the authorization before issuing it and requires evidence from both the device and an independent service observer before releasing a reservation after activation.

## Notation and Definitions

| Term | Meaning in the activation model |
| --- | --- |
| R1, R2 | The two routers carrying the service in the restart experiment. Either router can serve the full demand on its own. |
| Capacity group | Devices that jointly provide capacity for a service. A device may affect more than one group. |
| Unavailability budget | Maximum number of group members that may be unavailable at once. The example permits one. |
| Minimum service capacity | Capacity that the remaining usable members must supply. The example requires at least 75 units. |
| Reservation | A record that accounts for the potential unavailability of a device in each affected group. |
| Epoch | The generation of coordinator authority. The journal uses it to reject writes from a superseded coordinator. |
| Grant | A signed authorization for a particular job. The device also needs a valid start decision before invoking the installer. |
| Drain | Withdrawal of service traffic from a device before activation. |
| Start deadline | The latest time boundary for starting an operation. Reaching it leaves the outcome of earlier work unresolved. |
| Executor receipt | A signed statement from the device agent describing the outcome of a specific operation. |
| Service observation | An independent record of service health over an interval associated with the same grant. |
| Reconciliation | The coordinator’s assessment of the stored job, device receipt and service observation to determine whether it can release the reservation. |

## 1. Capacity during maintenance

Two routers each have capacity for 100 units of traffic. Their shared service requires 75 units. Either router can carry the entire load while its peer undergoes maintenance. If both agents check the alternate path before either withdraws traffic, each may conclude that it can proceed.

A coordinator serializes these decisions across the service group. The latest permitted start time limits when a router may begin activation. Once the coordinator has authorized work, the reservation can outlive that deadline.

## 2. Coordinator models

| Model | Admission rule | State after restart |
| --- | --- | --- |
| [Baseline](avr.py) | Check each capacity group against reservations held in memory. | The coordinator loses outstanding reservations and may admit the peer. |
| [Guarded](guarded.py) | Allow one operation across the entire domain. | Admission remains blocked when the coordinator cannot reconstruct the job. |
| [Journaled](journal.py) | Check capacity groups and commit each reservation to SQLite before returning a grant. | The successor reloads open jobs and reconciles their outcomes. |

The [individual Internet-Draft](https://datatracker.ietf.org/doc/draft-kapiyoldas-opsawg-avr/01/) cites the [114-test revision](https://github.com/bariskapiyoldas/ietf-avr/tree/ca1d01a0e7fff55702c4d9d3b4a0ea5ba3673ec0). The journaled coordinator and device agent were developed after that revision. This repository is maintained independently of the IETF.

### 2.1. Change of coordinator

The successor takes ownership of the journal under a higher epoch. The journal rejects further writes from the previous coordinator. The device agent rejects an older epoch once it has observed a newer one. Until that message arrives, the agent cannot infer that ownership has changed.

The coordinator can cancel a reservation directly if it never authorized a drain. Once it has authorized one, it retains the reservation until it can reconcile the device and service records. A change in group membership blocks new admissions while any operation remains open.

### 2.2. Loss of the journal

A new empty journal knows of no reservations and would admit the peer while a device is still drained. [rebuild.py](rebuild.py) rebuilds from the devices instead.

1. Every device in the inventory adopts a new authority key and reports its operations in one local transaction. Commands signed with the old key are refused from then on, including commands still in transit. The enrollment channel numbers each attempt, and a device never returns to a lower number.
2. A missing report stops the rebuild. Silence is not evidence that a device is idle.
3. Each unfinished operation holds the device's capacity until a signed terminal receipt and a later health observation release it.

Ordering successors by a number is a known technique, not a contribution of this study: it serves the same purpose as the [sequencers of the Chubby lock service](https://www.usenix.org/legacy/events/osdi06/tech/full_papers/burrows/burrows_html/index.html), which let a server reject requests from an earlier lock holder.

The number matters when two successors recover at once. Without it, a late enrollment from one can take back a device that the other has already read. [test_successors.py](test_successors.py) runs every ordering of two successors, two devices and one drain each, with all four choices of router:

| Enrollment rule | Runs that drained both routers |
| --- | ---: |
| Last request wins | 36 of 320 |
| Higher number only | 0 of 320 |
| Both successors given the same number | 0 of 320, some runs stall |

An earlier revision of this model had no number and allowed the first case. The counts cover event orders and carry no probabilities. The number has to be issued and kept outside the coordinator journal.

Reading the devices without changing the key is not enough: a drain order can arrive after the reading. Raising the epoch also falls short, because the lost journal may have issued a higher epoch than any device has seen.

The devices cannot supply everything. The operator must provide a complete inventory, the capacity groups, the policy, health observations made after the reports and the list of withdrawn targets. A forgotten device or withdrawal is not detected. The key change assumes an enrollment channel outside the coordinator's messages, which this model does not implement. Audit history is lost. One silent device halts new work for the whole domain.

## 3. Device state and recovery

The [device agent](agent.py) records a drain instruction before withdrawing traffic. The coordinator issues a signed start decision for the grant. A retry returns the same decision. The agent records its intent before invoking the installer, so repeated delivery cannot start a second installation. It rejects decisions for a different device or running image and decisions received at or after the start deadline.

The executor’s receipt and the independent service observation must refer to the same grant. The coordinator checks the running image, the next-boot image, any outstanding work and the observation interval. The example uses two minutes of observation.

| Device outcome | Evidence required before release |
| --- | --- |
| Installation completed | Installation receipt and independent confirmation of service health |
| Start decision missing or late | Revocation, restoration of traffic, a durable prohibition on starting the operation, a signed “never started” receipt and a health observation |
| Traffic withdrawn without activation | Traffic restored, operation barred, signed “drain cancelled” receipt and a health observation |
| Restart during withdrawal or installation | Reconcile running and next-boot images, restore traffic, record the outcome and verify service health |
| Device unavailable or running an unknown image | Keep the reservation open. The peer continues to carry traffic while repair or replacement is pending. |

Recovery can restore service while leaving the device on an affected image. In that case the software exposure remains open. The `overdue` query lists unresolved operations and the next recovery action.

## 4. Reproducing a lost activation reply

The experiment uses synthetic device state, temporary keys and a loopback HTTPS server. It runs on Linux with Python 3.10 or later, SQLite and an OpenSSL CLI that supports `-addext`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python verify.py
```

Run `python journal_demo.py` to isolate the restart experiment. The timestamps below are simulated.

```text
02:00 R1 reserved
02:03 R1 activation started, reply lost
02:04 coordinator restarted; R1 reservation reloaded
02:06 R2 refused: unavailability budget exceeded
02:11 R1 verified from signed evidence
02:11 R2 admitted on a new request
```

At 02:06, the successor still holds R1’s reservation. At 02:11, the signed receipt and health observation allow it to release the reservation. R2 can then proceed on a fresh request.

### 4.1. Additional experiments

| Command | Observation |
| --- | --- |
| `python reproduce.py` | The baseline admits the peer in four deliberately incomplete scenarios. |
| `python -m unittest -v test_journal` | Restart and abrupt exit followed by reconciliation, stale coordinator, concurrent requests, unrelated service groups, refusal history. |
| `python -m unittest -v test_rebuild` | Lost journal: key change, delayed orders, a silent device, held capacity and release on evidence. |
| `python -m unittest -v test_successors` | Two successors recovering at once, every ordering, with and without enrollment numbers. |
| `python -m unittest -v test_agent` | Repeated and late delivery, installer failure, revocation before release, fencing of an older coordinator. |
| `python -m unittest -v test_guarded test_revision` | A missing terminal record, an unresolved drain, a restart or changed group membership prevents premature release. Withdrawals survive restart. |
| `python -m unittest -v test_delivery` | Local HTTPS transfer of inert bytes, interrupted reads, redirects, digest errors and staged file replacement. |
| `python -m unittest -v test_policy_01 test_advisory` | Illustrative policy inputs and manually encoded historical vendor conditions. No live advisory lookup. |
| `python -m unittest -v test_avr test_bridge` | Original coordinator and comparison fixtures. |

## 5. Assumptions and limitations

The experiment assumes a trusted clock, accurate inventory, durable journals and truthful observations. A signature authenticates the report’s source. Whether a command remains queued on a device depends on what the observer can actually inspect.

The journal uses one file on one host. The model assumes that the file remains intact and that the operator supplies inventory on restart. It provides neither replication nor distributed consensus. The simulated agent changes `boot_id` to represent a restart and assumes that no installer survives it. An external watchdog or management controller would have to initiate the restart.

The tests perform no live route probes, firmware installations or rollbacks. These models are intended for isolated experiments. Discarding the journal to unblock a rollout would erase the evidence needed to assess outstanding work.

## 6. Open questions

Which device records can exclude a delayed reboot after an acknowledgment is lost? After a lost journal, which enrollment mechanisms can replace a device's authority key and report its operations as one step?

The [review scenarios](REVIEW.md) describe the failure cases. Contributions to the [discussion of reservation release](https://github.com/bariskapiyoldas/ietf-avr/issues/1) should use synthetic examples and omit credentials, production logs, device names and internal topology.

## License

The [Apache License 2.0](LICENSE) covers the code and documentation in this repository. The IETF Trust Legal Provisions apply to the Internet-Draft.
