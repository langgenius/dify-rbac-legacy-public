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
