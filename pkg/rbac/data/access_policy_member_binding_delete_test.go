package data

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	shareddata "github.com/langgenius/rbac/pkg/data"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicy"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	errors2 "github.com/langgenius/rbac/pkg/rbac/errors"
	"github.com/langgenius/rbac/test/testdb"
)

func newMemberBindingDeleteFixture(t *testing.T) (context.Context, *enterprise_ent.Client, biz.AccessPolicyRepo, string) {
	t.Helper()
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	t.Cleanup(func() { _ = client.Close() })
	data := &Data{enterpriseClient: client}
	repo := NewAccessPolicyRepo(data, nil, NewAccessPolicyTemplateRepo(data, nil))
	tenantID := uuid.NewString()
	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("EnsureBuiltinAccessPolicies: %v", err)
	}
	return ctx, client, repo, tenantID
}

func memberBindingDeletePolicyID(t *testing.T, client *enterprise_ent.Client, tenantID, policyKey string) string {
	t.Helper()
	row, err := client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ(policyKey),
		).
		Only(context.Background())
	if err != nil {
		t.Fatalf("query %s: %v", policyKey, err)
	}
	return row.ID.String()
}

func TestDeleteAccessPolicyMemberBindingsRejectsLockedBindings(t *testing.T) {
	ctx, client, repo, tenantID := newMemberBindingDeleteFixture(t)
	fullAccess := memberBindingDeletePolicyID(t, client, tenantID, "app.full_access")
	appID, lockedAccount, otherAccount := uuid.NewString(), uuid.NewString(), uuid.NewString()

	// Mirror the whitelist/members/batch handler: whitelist first, then bindings.
	if err := repo.ReplaceResourceWhitelistMembers(ctx, tenantID, biz.RBACResourceTypeApp, appID, []string{lockedAccount, otherAccount}); err != nil {
		t.Fatalf("ReplaceResourceWhitelistMembers: %v", err)
	}
	if _, err := repo.CreateAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, fullAccess, []string{lockedAccount, otherAccount}); err != nil {
		t.Fatalf("CreateAccessPolicyMemberBindings: %v", err)
	}
	bindings, err := repo.ListAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, fullAccess)
	if err != nil {
		t.Fatalf("ListAccessPolicyMemberBindings: %v", err)
	}
	for _, binding := range bindings {
		if binding.AccountID == lockedAccount {
			if _, err := repo.SetAccessPolicyBindingLockState(ctx, binding.ID, true); err != nil {
				t.Fatalf("lock binding: %v", err)
			}
		}
	}

	err = repo.DeleteAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, fullAccess, []string{lockedAccount, otherAccount})
	if !errors.Is(err, errors2.ErrorRBACAccessPolicyBindingLocked) {
		t.Fatalf("expected locked binding error, got %v", err)
	}

	// The request is rejected as a whole: nothing is deleted.
	for _, accountID := range []string{lockedAccount, otherAccount} {
		in, err := repo.IsAccountInResourceWhitelist(ctx, tenantID, biz.RBACResourceTypeApp, appID, accountID)
		if err != nil {
			t.Fatalf("IsAccountInResourceWhitelist: %v", err)
		}
		if !in {
			t.Fatalf("expected account %s to stay whitelisted", accountID)
		}
	}
	remaining, err := repo.ListAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, fullAccess)
	if err != nil {
		t.Fatalf("ListAccessPolicyMemberBindings: %v", err)
	}
	if len(remaining) != 2 {
		t.Fatalf("expected both bindings to remain, got %d", len(remaining))
	}

	// Unlocked bindings can still be deleted.
	if err := repo.DeleteAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, fullAccess, []string{otherAccount}); err != nil {
		t.Fatalf("delete unlocked binding: %v", err)
	}
	if in, _ := repo.IsAccountInResourceWhitelist(ctx, tenantID, biz.RBACResourceTypeApp, appID, otherAccount); in {
		t.Fatalf("expected unlocked account to be removed")
	}
}

// Dify's "remove member" sends only the member's first policy id, so the
// delete has to take the member off the resource completely.
func TestDeleteAccessPolicyMemberBindingsRemovesBindingsOnOtherPolicies(t *testing.T) {
	ctx, client, repo, tenantID := newMemberBindingDeleteFixture(t)
	preview := memberBindingDeletePolicyID(t, client, tenantID, "app.can_preview")
	monitor := memberBindingDeletePolicyID(t, client, tenantID, "app.can_view_and_use")
	appID, accountID := uuid.NewString(), uuid.NewString()

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, appID, accountID, []string{preview, monitor}); err != nil {
		t.Fatalf("bind two policies: %v", err)
	}
	if err := repo.DeleteAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, preview, []string{accountID}); err != nil {
		t.Fatalf("DeleteAccessPolicyMemberBindings: %v", err)
	}
	if in, _ := repo.IsAccountInResourceWhitelist(ctx, tenantID, biz.RBACResourceTypeApp, appID, accountID); in {
		t.Fatalf("expected account to be removed from the whitelist")
	}
	left, err := repo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, appID, accountID)
	if err != nil {
		t.Fatalf("ListAccessPoliciesForAccountOnResource: %v", err)
	}
	if len(left) != 0 {
		t.Fatalf("expected no bindings after removal, got %d", len(left))
	}

	// Re-adding with the default policy (as automatic member inclusion does)
	// must not resurrect the earlier explicit policy.
	if err := repo.ReplaceResourceWhitelistMembers(ctx, tenantID, biz.RBACResourceTypeApp, appID, []string{accountID}); err != nil {
		t.Fatalf("re-add whitelist: %v", err)
	}
	if _, err := repo.CreateAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, "default", []string{accountID}); err != nil {
		t.Fatalf("re-add default binding: %v", err)
	}
	policies, err := repo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, appID, accountID)
	if err != nil {
		t.Fatalf("ListAccessPoliciesForAccountOnResource: %v", err)
	}
	for _, p := range policies {
		if !p.IsDefault {
			t.Fatalf("re-added member inherited stale policy %q", p.PolicyKey)
		}
	}
}

func TestDeleteAccessPolicyMemberBindingsRejectsLockedBindingOnOtherPolicy(t *testing.T) {
	ctx, client, repo, tenantID := newMemberBindingDeleteFixture(t)
	preview := memberBindingDeletePolicyID(t, client, tenantID, "app.can_preview")
	fullAccess := memberBindingDeletePolicyID(t, client, tenantID, "app.full_access")
	appID, accountID := uuid.NewString(), uuid.NewString()

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, appID, accountID, []string{preview, fullAccess}); err != nil {
		t.Fatalf("bind two policies: %v", err)
	}
	bindings, err := repo.ListAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, fullAccess)
	if err != nil || len(bindings) != 1 {
		t.Fatalf("ListAccessPolicyMemberBindings: %v (%d)", err, len(bindings))
	}
	if _, err := repo.SetAccessPolicyBindingLockState(ctx, bindings[0].ID, true); err != nil {
		t.Fatalf("lock binding: %v", err)
	}

	err = repo.DeleteAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, appID, preview, []string{accountID})
	if !errors.Is(err, errors2.ErrorRBACAccessPolicyBindingLocked) {
		t.Fatalf("expected locked binding error, got %v", err)
	}
	if in, _ := repo.IsAccountInResourceWhitelist(ctx, tenantID, biz.RBACResourceTypeApp, appID, accountID); !in {
		t.Fatalf("expected account to stay whitelisted")
	}
}
