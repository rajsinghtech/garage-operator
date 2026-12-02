# One importer when two committed sites federate

Status: Proposed.

## Problem

With `layoutManagement.siteRole` unset every site is a layout writer. When two
sites that each already hold a committed layout configure `remoteClusters` for
each other, both operators run the federated import
(`addRemoteNodesToLayoutLocked`) on their first federation pass. Each stages the
other's roles on its own layout and applies the next version. `ApplyClusterLayout`
checks the version against the local copy only, so the sites commit two
different layouts of the same version, and every process logs:

```text
ERROR garage_rpc::layout::history: Inconsistent layout histories: different
layout compositions for version 2. Your cluster will be broken as long as this
layout version is not replaced.
```

The [layout-writer design record](2026-10-02-federation-layout-writer-design.md)
documents the mechanism; `siteRole: Follower` avoids it, but the default
configuration races. The main flow of `hack/e2e-multicluster.sh` reproduces it:
over 20 runs of that flow on `main`, Garage logged post-federation version
conflicts in 9 runs (298 lines), and one full suite run failed
`test_automatic_layout_management` because site 1's layout never gained site
2's roles within the window.

## Decision

When both sites hold a committed layout (version above 0) and both need to
import each other, exactly one imports. `federatedImportPeerIsImporter` picks the
site whose `GarageCluster` UID is lexicographically smaller. The UID of the
remote site is read from the `cluster-uid:` tag on the committed roles of the
remote zone in the remote's own layout, which the import already fetches; it
must be the only UID in that zone.

The other site defers: `addRemoteNodesToLayoutLocked` logs "Deferring federated
import to the remote site that imports for both" and returns without staging.
The importer's merged layout reaches it through Garage's gossip as the next
version on top of its own (`LayoutHistory::merge` appends a version equal to
`current + 1`), so both sites hold one history from version 2 on.

The deferral is bounded. A process-local record of when it started lets the
site import itself after `federatedImportDeferral` (2 minutes), so a peer that
never imports (one-directional federation, an operator that is down or older)
cannot block the layout. The record is cleared when nothing is left to import
or after an apply. After an operator restart the site simply defers once more.

The tie-break applies only when it can be decided safely; otherwise behavior is
exactly as before:

- either layout still at version 0 (a shared bootstrap, including the
  staged-peer-role path in `garageNodeStagingIntent`);
- no remote layout (the recovery path that imports from local status);
- the remote zone has untagged roles or roles of several GarageClusters;
- a local cluster without a UID or a remote with the same UID.

## Compatibility and data safety

No API, CRD, status, or generated-file change. The only behavioral difference
is that the higher-UID site withholds an import for at most two minutes while
the lower-UID site performs it, which removes a write that would have created a
conflicting layout version. `siteRole: Follower` keeps its current behavior (a
Follower never imports). Rolling back restores the race.

## Alternatives considered

- **Require `siteRole` for federation.** A breaking change for every existing
  multi-writer deployment and for the default configuration.
- **Detect a conflict and re-apply a union layout.** Both sites would detect it
  at the same time and could race again on the next version; the conflict is
  still logged first.
- **Random backoff.** Reduces but does not remove the race and makes tests
  nondeterministic.

## Test plan

- Unit (`federated_import_tiebreak_test.go`): UID extraction (single UID, other
  zones ignored, mixed or untagged roles rejected), the tie-break truth table,
  and the bounded deferral with a test clock (defers within the bound, imports at
  it, resets when the tie-break stops applying, per remote).
- envtest (`federated_import_tiebreak_envtest_test.go`): the real import
  performs no layout write when the peer has the lower UID, stages and applies
  when this site has the lower UID, and imports itself once the bound has passed;
  the existing `addRemoteNodesToLayout` specs are unchanged.
- e2e (`hack/e2e-multicluster.sh`): new `test_federated_layout_history_consistent`
  in the main flow fails when either site's Garage logged a conflict for any
  version from 2 on. Version 1 is excluded because both sites bootstrapped their
  own version 1 before federation.
