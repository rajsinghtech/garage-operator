/*
Copyright 2026 Raj Singh.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"fmt"

	garagev1beta2 "github.com/rajsinghtech/garage-operator/api/v1beta2"
	"github.com/rajsinghtech/garage-operator/internal/garage"
)

const eventReasonFederationReplicationFactorMismatch = "FederationReplicationFactorMismatch"

// garagePartitionCount is 1 << PARTITION_BITS (garage v2.6.0
// src/rpc/layout/mod.rs:35-37).
const garagePartitionCount = 256

// layoutReplicationFactor derives the replication factor a committed Garage
// layout was computed with. The Admin API does not return it directly, but
// every committed version stores replication_factor node slots per partition
// (LayoutVersion::check requires ring_assignment_data.len() ==
// 256 * replication_factor, src/rpc/layout/version.rs:186-195) and each role's
// storedPartitions is that node's count of slots (get_node_usage,
// src/rpc/layout/version.rs:81-92; GetClusterLayout, src/api/admin/layout.rs:38).
// The second return is false when the layout is uncommitted or a storage role
// does not report storedPartitions.
func layoutReplicationFactor(layout *garage.ClusterLayout) (int, bool) {
	if layout == nil || layout.Version == 0 {
		return 0, false
	}
	var slots uint64
	for i := range layout.Roles {
		role := &layout.Roles[i]
		if role.Capacity == nil {
			continue
		}
		if role.StoredPartitions == nil {
			return 0, false
		}
		slots += *role.StoredPartitions
	}
	if slots == 0 || slots%garagePartitionCount != 0 {
		return 0, false
	}
	return int(slots / garagePartitionCount), true
}

// requireMatchingFederatedReplicationFactor refuses a federated role import
// when the two sites run different replication factors.
//
// Garage discards any layout advertised by a peer whose replication factor
// differs from its own (LayoutManager::handle_advertise_cluster_layout,
// garage v2.6.0 src/rpc/layout/manager.rs:300-308), so the sites can never
// converge on one layout. Importing the remote nodes anyway commits a local
// layout that places partitions on nodes which do not share it: those nodes
// keep syncing and offloading data according to their own layout while this
// site writes to them according to ours. A joining site at version 0 would
// instead wait forever for a shared layout that Garage will never accept.
//
// The local factor comes from the committed local layout, or from
// spec.replication.factor while the local layout is still uncommitted and no
// factor migration is in progress. When either side cannot be determined the
// import proceeds as before.
func requireMatchingFederatedReplicationFactor(
	cluster *garagev1beta2.GarageCluster,
	local, remote *garage.ClusterLayout,
) error {
	remoteFactor, ok := layoutReplicationFactor(remote)
	if !ok {
		return nil
	}
	localFactor, ok := layoutReplicationFactor(local)
	source := "committed local layout"
	if !ok {
		if cluster == nil || cluster.Spec.Replication == nil || cluster.Spec.Replication.Factor <= 0 ||
			cluster.Status.FactorMigration != nil {
			return nil
		}
		localFactor, source = cluster.Spec.Replication.Factor, "spec.replication.factor"
	}
	if localFactor == remoteFactor {
		return nil
	}
	return fmt.Errorf(
		"remote site's committed layout uses replication factor %d but this site uses %d (%s); "+
			"Garage discards layouts from peers with a different replication factor, so the sites cannot share a layout. "+
			"Set the same spec.replication.factor on every federated site",
		remoteFactor, localFactor, source,
	)
}
