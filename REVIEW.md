# Review scenarios for revision 01

Please identify the draft section, an operational assumption, a counterexample and a suggested change. An anonymized diagram or synthetic sequence is enough.

| Question | Exercise |
| --- | --- |
| Can both independent agents start when they share a service? | Run test_parallel_reservations_atomic and inspect the lock scope in reserve. |
| What happens if the alternate path fails between admission and drain? | Run test_peer_failure_before_drain and test_topology_change. |
| When is it safe to release a reservation after the start deadline? | Compare test_expiry_after_drain and test_expiry_does_not_release_inflight. |
| What does a restarted coordinator need before it can release a reservation? | Compare test_restart in test_guarded with test_restart_then_reconcile_releases in test_journal. |
| When may capacity be released if the start decision was lost? | Run test_undelivered_decision_is_revoked_then_released and test_installer_failure_is_not_retried_or_released. |
| What can a successor reconstruct if the journal is lost? | Run test_rebuild. Is the key change available on your devices, and what would the operator have to supply? |
| Can two replacement coordinators drain both routers? | Run test_successors. Which component in your network could issue the enrollment number? |
| Should an uncertain activation freeze only affected services? | Inspect test_uncertain_freezes (the baseline freezes the whole domain) and test_unrelated_service_is_not_blocked (the journal limits the block to shared groups). |
| Can service return while the vulnerability remains open? | The baseline requires the target digest to release. The other models accept an approved fallback with signed evidence and keep the exposure open (test_fallback). Is that evidence enough? |

Run a single case with the following command.

```sh
python -m unittest -v test_avr.AVRTests.test_expiry_after_drain
```

## Open design questions

1. Which existing multi-vendor interface already binds a remediation request to service admission and verified release? Please include the relevant specification or deployment example.
2. How should two coordinators reconcile overlapping groups after a partition? The journal replaces one coordinator with another on the same file; it does not cover two copies. The [rebuild model](rebuild.py) covers a lost journal, including two successors that enrol under numbered requests. Two coordinators that both keep working after a partition are still not covered.
3. Which independent measurements would show forwarding recovery after a BGP drain when the session is established but relevant routes are missing?

These are topics for review before a future revision. No protocol extension or real-device test result is claimed.
