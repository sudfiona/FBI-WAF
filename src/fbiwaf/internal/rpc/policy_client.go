package rpc

import (
	"context"
	"fbiwaf/internal/fusion"
	wafpb "fbiwaf/internal/pb"
	"fmt"
	"strconv"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// FollowPolicies consumes validated snapshots into the existing last-good cache.
// It retries broken streams until cancellation; the Center marks remote entries
// stale after ten minutes without a successful snapshot.
func FollowPolicies(ctx context.Context, client wafpb.PolicySyncServiceClient, center *fusion.Center, nodeID string) error {
	return FollowSitePolicies(ctx, client, center, nodeID, "")
}

// FollowSitePolicies follows one certificate-authorized site. Empty siteID is
// compatible with legacy servers and pins the first snapshot's site across
// reconnects. Snapshots from any other site are rejected before cache mutation.
func FollowSitePolicies(ctx context.Context, client wafpb.PolicySyncServiceClient, center *fusion.Center, nodeID, siteID string) error {
	if client == nil || center == nil {
		return fmt.Errorf("policy client and center are required")
	}
	expectedSite := siteID
	for {
		streamCtx, cancel := context.WithCancel(ctx)
		stream, err := client.WatchPolicyChange(streamCtx, &wafpb.WatchPolicyReq{NodeId: nodeID, SiteId: siteID, SupportedSchemaVersion: PolicySchemaVersion})
		if err == nil {
			for {
				snapshot, e := stream.Recv()
				if e != nil {
					err = e
					break
				}
				if snapshot == nil || snapshot.SiteId == "" || (expectedSite != "" && snapshot.SiteId != expectedSite) {
					cancel()
					return fmt.Errorf("policy snapshot is outside requested site scope")
				}
				expectedSite = snapshot.SiteId
				if e := validatePolicySchema(snapshot, center.Policy(expectedSite)); e != nil {
					cancel()
					return e
				}
				revision, e := strconv.ParseUint(snapshot.Version, 10, 64)
				if e != nil || revision == 0 {
					cancel()
					return fmt.Errorf("invalid policy revision %q", snapshot.Version)
				}
				if e = center.SetRemotePolicy(snapshot.SiteId, revision, fromPolicy(snapshot)); e != nil {
					cancel()
					return e
				}
			}
		}
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch status.Code(err) {
		case codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument, codes.Unimplemented, codes.FailedPrecondition:
			return err
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func validatePolicySchema(snapshot *wafpb.SitePolicySnapshot, current fusion.Policy) error {
	if snapshot.SchemaVersion > PolicySchemaVersion {
		return fmt.Errorf("unsupported policy schema_version %d", snapshot.SchemaVersion)
	}
	if (snapshot.DecisionProfile == fusion.DecisionProfileNormalizedV1 || current.DecisionProfile == fusion.DecisionProfileNormalizedV1) && snapshot.SchemaVersion != PolicySchemaVersion {
		return fmt.Errorf("normalized-v1 requires policy schema_version %d", PolicySchemaVersion)
	}
	// A decision profile is a startup capability, not a live policy toggle.
	// In particular, remote policy cannot bypass local evidence-store validation.
	if snapshot.DecisionProfile != current.DecisionProfile {
		return fmt.Errorf("policy schema profile mismatch: local %q, remote %q; update local configuration and restart before migration", current.DecisionProfile, snapshot.DecisionProfile)
	}
	return nil
}
