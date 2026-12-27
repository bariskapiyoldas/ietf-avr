# Review scenarios for revision 00

Please identify the draft section, an operational assumption, a counterexample and a suggested change. An anonymized diagram or synthetic sequence is enough.

| Question | Exercise |
| --- | --- |
| Can both independent agents start when they share a service? | Run test_parallel_reservations_atomic and inspect the lock scope in reserve. |
| What happens if the alternate path fails between admission and drain? | Run test_peer_failure_before_drain and test_topology_change. |
| When is it safe to release a reservation after the start deadline? | Compare test_expiry_after_drain and test_expiry_does_not_release_inflight. |
| Should an uncertain activation freeze only affected services? | Inspect test_uncertain_freezes. The example conservatively freezes the entire domain. |
| Can service return while the vulnerability remains open? | The model currently requires the target digest to release after activation. Suggest evidence for an operator-managed recovery that restores traffic separately. |

Run a single case with the following command.

```sh
python -m unittest -v test_avr.AVRTests.test_expiry_after_drain
```

## Open design questions

1. Which existing multi-vendor interface already binds a remediation request to service admission and verified release? Please include the relevant specification or deployment example.
2. How should two coordinators reconcile overlapping groups after a partition? The simulation has only one coordinator.
3. Which independent measurements would show forwarding recovery after a BGP drain when the session is established but relevant routes are missing?

These are topics for review before a future revision. No protocol extension or real-device test result is claimed.
