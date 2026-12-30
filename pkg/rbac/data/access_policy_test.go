package data

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	shareddata "github.com/langgenius/rbac/pkg/data"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicy"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaudit"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	bizpagination "github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	"github.com/langgenius/rbac/test/testdb"
)

func TestEnsureBuiltinRolesBackfillsAppAndSnippetsPermissions(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	repo := NewRBACRepo(data, nil).(*rbacRepo)
	tenantID := uuid.New()

	for _, roleKey := range []biz.RBACRoleCode{
		biz.RBACRoleCodeWorkspaceOwner,
		biz.RBACRoleCodeWorkspaceManager,
		biz.RBACRoleCodeWorkspaceEditor,
		biz.RBACRoleCodeWorkspaceMember,
		biz.RBACRoleCodeWorkspaceDatasetOperator,
		biz.RBACRoleCodeWorkspaceNoAccess,
	} {
		if err := client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(biz.BuiltinRBACRoleTemplateID(roleKey)).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName(string(roleKey)).
			SetDescription("stale").
			SetPermissionKeys([]string{"workspace.member.manage", "app.acl.access_config", "app.acl.access_point_manage", "skill.delete", "tool.manage", "api_extension.manage", "credential.use", "skill.view"}).
			SetIsBuiltin(true).
			Exec(ctx); err != nil {
			t.Fatalf("seed stale role %s: %v", roleKey, err)
		}
	}

	if err := repo.ensureBuiltinRoles(ctx, tenantID.String()); err != nil {
		t.Fatalf("ensureBuiltinRoles: %v", err)
	}

	roles, err := client.RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tenantID)).
		All(ctx)
	if err != nil {
		t.Fatalf("query roles: %v", err)
	}
	roleByKey := make(map[string]*enterprise_ent.RBACRole, len(roles))
	for _, role := range roles {
		if role.RoleTemplateID == nil {
			continue
		}
		roleByKey[role.RoleTemplateID.String()] = role
	}

	for _, roleKey := range []biz.RBACRoleCode{biz.RBACRoleCodeWorkspaceOwner, biz.RBACRoleCodeWorkspaceManager, biz.RBACRoleCodeWorkspaceEditor} {
		role := roleByKey[biz.BuiltinRBACRoleTemplateID(roleKey).String()]
		if role == nil {
			t.Fatalf("missing role %s", roleKey)
		}
		if !containsPermissionKey(role.PermissionKeys, biz.RBACPermissionSnippetsCreateAndModify) {
			t.Fatalf("expected %s to include %q, got %+v", roleKey, biz.RBACPermissionSnippetsCreateAndModify, role.PermissionKeys)
		}
	}

	for _, roleKey := range []biz.RBACRoleCode{biz.RBACRoleCodeWorkspaceManager, biz.RBACRoleCodeWorkspaceEditor} {
		role := roleByKey[biz.BuiltinRBACRoleTemplateID(roleKey).String()]
		for _, key := range biz.ListAccessPolicyPermissionKeys(biz.RBACResourceTypeApp) {
			if roleKey == biz.RBACRoleCodeWorkspaceEditor && (key == biz.RBACPermissionAppACLAccessConfig || key == biz.RBACPermissionAppACLAccessPointManage) {
				if containsPermissionKey(role.PermissionKeys, key) {
					t.Errorf("existing editor retained removed permission %q", key)
				}
				continue
			}
			if !containsPermissionKey(role.PermissionKeys, key) {
				t.Errorf("existing role %s was not backfilled with %q", roleKey, key)
			}
		}
	}

	for _, roleKey := range []biz.RBACRoleCode{biz.RBACRoleCodeWorkspaceEditor, biz.RBACRoleCodeWorkspaceMember} {
		role := roleByKey[biz.BuiltinRBACRoleTemplateID(roleKey).String()]
		for _, key := range []string{biz.RBACPermissionSkillDelete, biz.RBACPermissionToolManage, biz.RBACPermissionAPIExtensionManage} {
			if containsPermissionKey(role.PermissionKeys, key) {
				t.Errorf("existing role %s retained removed permission %q", roleKey, key)
			}
		}
	}
	member := roleByKey[biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceMember).String()]
	if containsPermissionKey(member.PermissionKeys, biz.RBACPermissionCredentialUse) || containsPermissionKey(member.PermissionKeys, biz.RBACPermissionSkillView) {
		t.Error("existing normal role retained credential or skill access")
	}
	if !containsPermissionKey(member.PermissionKeys, biz.RBACPermissionAgentACLMonitor) {
		t.Error("existing normal role missing agent monitoring")
	}

	for _, roleKey := range []biz.RBACRoleCode{biz.RBACRoleCodeWorkspaceMember, biz.RBACRoleCodeWorkspaceDatasetOperator, biz.RBACRoleCodeWorkspaceNoAccess} {
		role := roleByKey[biz.BuiltinRBACRoleTemplateID(roleKey).String()]
		if role == nil {
			t.Fatalf("missing role %s", roleKey)
		}
		if containsPermissionKey(role.PermissionKeys, biz.RBACPermissionSnippetsCreateAndModify) {
			t.Fatalf("expected %s not to include %q, got %+v", roleKey, biz.RBACPermissionSnippetsCreateAndModify, role.PermissionKeys)
		}
		if containsPermissionKey(role.PermissionKeys, biz.RBACPermissionSnippetsManagement) {
			t.Fatalf("expected %s not to include %q, got %+v", roleKey, biz.RBACPermissionSnippetsManagement, role.PermissionKeys)
		}
	}
}

func TestEnsureBuiltinRolesDedupesTemplateRoleRows(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	repo := NewRBACRepo(data, nil).(*rbacRepo)
	tenantID := uuid.New()
	tmpl := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceNoAccess)

	if err := client.RBACRole.CreateBulk(
		client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(tmpl).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName("duplicate-legacy-no-access").
			SetDescription("legacy copy should be cleaned").
			SetPermissionKeys([]string{}).
			SetIsBuiltin(false),
		client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(tmpl).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName("duplicate-built-in-no-access").
			SetDescription("legacy built-in copy").
			SetPermissionKeys([]string{}).
			SetIsBuiltin(true),
	).Exec(ctx); err != nil {
		t.Fatalf("seed duplicate roles: %v", err)
	}

	if err := repo.ensureBuiltinRoles(ctx, tenantID.String()); err != nil {
		t.Fatalf("ensureBuiltinRoles: %v", err)
	}

	roles, err := client.RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tenantID)).
		All(ctx)
	if err != nil {
		t.Fatalf("query tenant roles: %v", err)
	}
	var templateRows []*enterprise_ent.RBACRole
	var legacyRows []*enterprise_ent.RBACRole
	for _, role := range roles {
		if role.RoleTemplateID != nil && *role.RoleTemplateID == tmpl {
			templateRows = append(templateRows, role)
			continue
		}
		if role.Name == "duplicate-legacy-no-access" || role.Name == "duplicate-built-in-no-access" {
			legacyRows = append(legacyRows, role)
		}
	}

	if len(templateRows) != 1 {
		t.Fatalf("expected one canonical role to keep template id %s, got %d", tmpl, len(templateRows))
	}
	if len(legacyRows) != 1 {
		t.Fatalf("expected deduped duplicate copy to remain as another row, got %d", len(legacyRows))
	}

	var canonicalCount, dedupCount int
	for _, role := range templateRows {
		if role.IsBuiltin {
			canonicalCount++
			if role.Name != "无权限成员" || role.Category != rbacrole.CategoryGlobalSystemDefault || role.RoleTemplateID == nil {
				t.Fatalf("expected canonical role to be repaired as built-in global_system_default, got %+v", role)
			}
		}
	}

	if canonicalCount != 1 {
		t.Fatalf("expected one canonical builtin role, got %d", canonicalCount)
	}

	for _, role := range legacyRows {
		dedupCount++
		if role.IsBuiltin {
			t.Fatalf("expected deduped role to be non-built-in, got %+v", role)
		}
		if role.Category != rbacrole.CategoryGlobalCustom || role.RoleTemplateID != nil {
			t.Fatalf("expected deduped role to become custom and detach template, got %+v", role)
		}
	}
	if dedupCount != 1 {
		t.Fatalf("expected one deduped role, got %d", dedupCount)
	}
}

func TestEnsureBuiltinRolesPreservesTemplateLinkForCustomCopyRoles(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	repo := NewRBACRepo(data, nil).(*rbacRepo)
	tenantID := uuid.New()
	tmpl := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner)

	if err := client.RBACRole.CreateBulk(
		client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(tmpl).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName("Owner").
			SetDescription("").
			SetPermissionKeys(biz.BuiltinRolePermissionKeys(biz.RBACRoleCodeWorkspaceOwner)).
			SetIsBuiltin(true),
		client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(tmpl).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalCustom).
			SetName("Owner copy").
			SetDescription("").
			SetPermissionKeys(biz.BuiltinRolePermissionKeys(biz.RBACRoleCodeWorkspaceOwner)).
			SetIsBuiltin(false),
	).Exec(ctx); err != nil {
		t.Fatalf("seed owner + copy roles: %v", err)
	}

	if err := repo.ensureBuiltinRoles(ctx, tenantID.String()); err != nil {
		t.Fatalf("ensureBuiltinRoles: %v", err)
	}

	roles, err := client.RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tenantID)).
		All(ctx)
	if err != nil {
		t.Fatalf("query tenant roles: %v", err)
	}

	var canonical *enterprise_ent.RBACRole
	var copied *enterprise_ent.RBACRole
	for _, role := range roles {
		if role.RoleTemplateID == nil || *role.RoleTemplateID != tmpl {
			continue
		}
		if role.IsBuiltin && role.Category == rbacrole.CategoryGlobalSystemDefault {
			canonical = role
		}
		if role.Name == "Owner copy" {
			copied = role
		}
	}

	if canonical == nil {
		t.Fatal("expected canonical owner role to exist")
	}
	if copied == nil {
		t.Fatal("expected copied owner role to exist")
	}

	if canonical.IsBuiltin != true || canonical.Category != rbacrole.CategoryGlobalSystemDefault {
		t.Fatalf("expected canonical role repaired to builtin system-default, got %+v", canonical)
	}
	if canonical.RoleTemplateID == nil || *canonical.RoleTemplateID != tmpl {
		t.Fatalf("expected canonical role to keep template id, got %v", canonical.RoleTemplateID)
	}
	if copied.Category != rbacrole.CategoryGlobalCustom || copied.IsBuiltin {
		t.Fatalf("expected copied role to stay custom and non-builtin, got %+v", copied)
	}
	if copied.RoleTemplateID == nil || *copied.RoleTemplateID != tmpl {
		t.Fatalf("expected copied role to keep template id, got %v", copied.RoleTemplateID)
	}
}

func containsPermissionKey(keys []string, want string) bool {
	for _, key := range keys {
		if key == want {
			return true
		}
	}
	return false
}

func sameStringSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	seen := make(map[string]int, len(got))
	for _, value := range got {
		seen[value]++
	}
	for _, value := range want {
		if seen[value] == 0 {
			return false
		}
		seen[value]--
	}
	return true
}

func TestAccessPolicyRepo_CreateSameNameAcrossResourceTypesAllowed(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.NewString()
	name := "Shared Permission Set"

	appPolicy, err := repo.CreateAccessPolicy(ctx, &biz.AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   biz.RBACResourceTypeApp,
		PolicyKey:      "app.custom.shared",
		Name:           name,
		PermissionKeys: []string{biz.RBACPermissionAppACLViewLayout},
		Category:       biz.RBACRoleCategoryGlobalCustom,
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy app failed: %v", err)
	}
	datasetPolicy, err := repo.CreateAccessPolicy(ctx, &biz.AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   biz.RBACResourceTypeDataset,
		PolicyKey:      "dataset.custom.shared",
		Name:           name,
		PermissionKeys: []string{biz.RBACPermissionDatasetACLReadonly},
		Category:       biz.RBACRoleCategoryGlobalCustom,
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy dataset with same name failed: %v", err)
	}
	if appPolicy.Name != datasetPolicy.Name {
		t.Fatalf("expected same name, got app=%q dataset=%q", appPolicy.Name, datasetPolicy.Name)
	}

	exists, err := repo.AccessPolicyNameExists(ctx, tenantID, biz.RBACResourceTypeApp, name)
	if err != nil {
		t.Fatalf("AccessPolicyNameExists app: %v", err)
	}
	if !exists {
		t.Fatal("expected app access policy name to exist")
	}
	exists, err = repo.AccessPolicyNameExists(ctx, tenantID, biz.RBACResourceTypeDataset, name)
	if err != nil {
		t.Fatalf("AccessPolicyNameExists dataset: %v", err)
	}
	if !exists {
		t.Fatal("expected dataset access policy name to exist")
	}
}

func TestReplaceResourceWhitelistScopeClearsMembersAndPolicyBindings(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.NewString()
	resourceID := uuid.NewString()
	otherResourceID := uuid.NewString()
	accountID1 := uuid.NewString()
	accountID2 := uuid.NewString()

	if err := client.RBACResourceWhitelistMember.CreateBulk(
		client.RBACResourceWhitelistMember.Create().
			SetTenantID(uuid.MustParse(tenantID)).
			SetResourceType(string(biz.RBACResourceTypeApp)).
			SetResourceID(uuid.MustParse(resourceID)).
			SetAccountID(uuid.MustParse(accountID1)),
		client.RBACResourceWhitelistMember.Create().
			SetTenantID(uuid.MustParse(tenantID)).
			SetResourceType(string(biz.RBACResourceTypeApp)).
			SetResourceID(uuid.MustParse(resourceID)).
			SetAccountID(uuid.MustParse(accountID2)),
	).Exec(ctx); err != nil {
		t.Fatalf("seed resource whitelist: %v", err)
	}
	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID1,
		[]string{"default"},
	); err != nil {
		t.Fatalf("seed default access policy binding: %v", err)
	}
	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID2,
		[]string{"default"},
	); err != nil {
		t.Fatalf("seed second default access policy binding: %v", err)
	}
	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		otherResourceID,
		accountID1,
		[]string{"default"},
	); err != nil {
		t.Fatalf("seed access policy binding on other resource: %v", err)
	}
	inWhitelist, err := repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID1,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist: %v", err)
	}
	if !inWhitelist {
		t.Fatal("expected account to be in resource whitelist")
	}
	resourceIDs, err := repo.ListResourceWhitelistResourceIDs(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		accountID1,
	)
	if err != nil {
		t.Fatalf("ListResourceWhitelistResourceIDs: %v", err)
	}
	if !sameStringSet(resourceIDs, []string{resourceID, otherResourceID}) {
		t.Fatalf("unexpected whitelist resource ids: %#v", resourceIDs)
	}

	if err := repo.ReplaceResourceWhitelistScope(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, "specific"); err != nil {
		t.Fatalf("ReplaceResourceWhitelistScope: %v", err)
	}
	inWhitelist, err = repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID1,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist after clear: %v", err)
	}
	if inWhitelist {
		t.Fatal("expected account to be removed from resource whitelist")
	}
	config, err := repo.GetResourceWhitelistConfig(ctx, tenantID, biz.RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("GetResourceWhitelistConfig: %v", err)
	}
	if config.Scope != "specific" || config.AutomaticIncludeWorkspaceMembers || len(config.AccountIDs) != 0 {
		t.Fatalf("unexpected whitelist config: %#v", config)
	}
	policies, err := repo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, accountID1)
	if err != nil {
		t.Fatalf("ListAccessPoliciesForAccountOnResource: %v", err)
	}
	if len(policies) != 0 {
		t.Fatalf("expected access policy bindings to be cleared, got %#v", policies)
	}
	policies, err = repo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, accountID2)
	if err != nil {
		t.Fatalf("ListAccessPoliciesForAccountOnResource(second account): %v", err)
	}
	if len(policies) != 0 {
		t.Fatalf("expected all access policy bindings to be cleared, got %#v", policies)
	}
	policies, err = repo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, otherResourceID, accountID1)
	if err != nil {
		t.Fatalf("ListAccessPoliciesForAccountOnResource(other resource): %v", err)
	}
	if len(policies) != 1 || !policies[0].IsDefault {
		t.Fatalf("expected access policy binding on other resource to be preserved, got %#v", policies)
	}
	inWhitelist, err = repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		otherResourceID,
		accountID1,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist(other resource): %v", err)
	}
	if !inWhitelist {
		t.Fatal("expected whitelist entry on other resource to be preserved")
	}

	if err := repo.ReplaceResourceWhitelistConfig(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, true); err != nil {
		t.Fatalf("ReplaceResourceWhitelistConfig automatic include: %v", err)
	}
	config, err = repo.GetResourceWhitelistConfig(ctx, tenantID, biz.RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("GetResourceWhitelistConfig automatic include: %v", err)
	}
	if config.Scope != "all" || !config.AutomaticIncludeWorkspaceMembers || len(config.AccountIDs) != 0 {
		t.Fatalf("unexpected automatic include whitelist config: %#v", config)
	}
	inWhitelist, err = repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID1,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist automatic include: %v", err)
	}
	if inWhitelist {
		t.Fatal("expected automatic include to still require synced whitelist membership")
	}
	resourceIDs, err = repo.ListResourceWhitelistResourceIDs(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		accountID1,
	)
	if err != nil {
		t.Fatalf("ListResourceWhitelistResourceIDs automatic include: %v", err)
	}
	if !sameStringSet(resourceIDs, []string{otherResourceID}) {
		t.Fatalf("unexpected automatic include whitelist resource ids: %#v", resourceIDs)
	}
}

func TestReplaceResourceWhitelistConfigPreservesMembersAndPolicyBindings(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.NewString()
	resourceID := uuid.NewString()
	accountID := uuid.NewString()

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
		[]string{"default"},
	); err != nil {
		t.Fatalf("seed default access policy binding: %v", err)
	}

	if err := repo.ReplaceResourceWhitelistConfig(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, true); err != nil {
		t.Fatalf("ReplaceResourceWhitelistConfig: %v", err)
	}
	config, err := repo.GetResourceWhitelistConfig(ctx, tenantID, biz.RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("GetResourceWhitelistConfig: %v", err)
	}
	if !config.AutomaticIncludeWorkspaceMembers || !sameStringSet(config.AccountIDs, []string{accountID}) {
		t.Fatalf("expected config update to preserve account ids, got %#v", config)
	}
	policies, err := repo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, accountID)
	if err != nil {
		t.Fatalf("ListAccessPoliciesForAccountOnResource: %v", err)
	}
	if len(policies) != 1 || !policies[0].IsDefault {
		t.Fatalf("expected config update to preserve policy binding, got %#v", policies)
	}
}

func TestReplaceAccessPolicyIDsForAccountOnResourceDoesNotAffectOtherAccounts(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.New()
	resourceID := uuid.NewString()
	accountID1 := uuid.NewString()
	accountID2 := uuid.NewString()
	policy1, err := client.RBACAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacaccesspolicy.ResourceTypeApp).
		SetPolicyKey("app.policy.one").
		SetName("Policy one").
		Save(ctx)
	if err != nil {
		t.Fatalf("create policy one: %v", err)
	}
	policy2, err := client.RBACAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacaccesspolicy.ResourceTypeApp).
		SetPolicyKey("app.policy.two").
		SetName("Policy two").
		Save(ctx)
	if err != nil {
		t.Fatalf("create policy two: %v", err)
	}

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		accountID2,
		[]string{policy1.ID.String()},
	); err != nil {
		t.Fatalf("seed second account policy: %v", err)
	}
	got, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		accountID1,
		[]string{policy1.ID.String(), policy2.ID.String()},
	)
	if err != nil {
		t.Fatalf("replace first account policies: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected two policies for first account, got %#v", got)
	}

	otherPolicies, err := repo.ListAccessPoliciesForAccountOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		accountID2,
	)
	if err != nil {
		t.Fatalf("list second account policies: %v", err)
	}
	if len(otherPolicies) != 1 || otherPolicies[0].ID != policy1.ID.String() {
		t.Fatalf("expected second account binding to remain unchanged, got %#v", otherPolicies)
	}
}

func TestReplaceAccessPolicyIDsForAccountOnResourceMaintainsWhitelist(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.NewString()
	resourceID := uuid.NewString()
	accountID := uuid.NewString()

	inWhitelist, err := repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist before replace: %v", err)
	}
	if inWhitelist {
		t.Fatal("expected account to start outside resource whitelist")
	}

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
		[]string{"default"},
	); err != nil {
		t.Fatalf("replace account policies: %v", err)
	}

	inWhitelist, err = repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist after replace: %v", err)
	}
	if !inWhitelist {
		t.Fatal("expected non-empty access policies to add account to whitelist")
	}

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
		nil,
	); err != nil {
		t.Fatalf("clear account policies: %v", err)
	}

	inWhitelist, err = repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist after clear: %v", err)
	}
	if inWhitelist {
		t.Fatal("expected clearing access policies to remove account from whitelist")
	}
}

func TestListResourceAccessPolicyAccountIDsPaginatesDistinctAccounts(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := "00000000-0000-0000-0000-000000000001"
	resourceID := "00000000-0000-0000-0000-000000000010"
	otherResourceID := "00000000-0000-0000-0000-000000000011"
	accountIDs := []string{
		"00000000-0000-0000-0000-000000000101",
		"00000000-0000-0000-0000-000000000102",
		"00000000-0000-0000-0000-000000000103",
	}
	for _, accountID := range accountIDs {
		if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
			ctx,
			tenantID,
			biz.RBACResourceTypeApp,
			resourceID,
			accountID,
			[]string{"default"},
		); err != nil {
			t.Fatalf("seed access policy binding for %s: %v", accountID, err)
		}
	}
	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		biz.RBACResourceTypeApp,
		otherResourceID,
		accountIDs[0],
		[]string{"default"},
	); err != nil {
		t.Fatalf("seed other resource binding: %v", err)
	}

	got, page, err := repo.ListResourceAccessPolicyAccountIDs(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, bizpagination.PageOption{
		PageNumber:    2,
		ResultPerPage: 2,
	})
	if err != nil {
		t.Fatalf("ListResourceAccessPolicyAccountIDs: %v", err)
	}
	if len(got) != 1 || got[0] != accountIDs[2] {
		t.Fatalf("unexpected paged account ids: %#v", got)
	}
	if page == nil || page.TotalCount != 3 || page.PerPage != 2 || page.CurrentPage != 2 || page.TotalPages != 2 {
		t.Fatalf("unexpected pagination: %#v", page)
	}
	// Large valid int32 pagination inputs must return an empty page, not panic.
	got, page, err = repo.ListResourceAccessPolicyAccountIDs(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, bizpagination.PageOption{
		PageNumber: 2147483647, ResultPerPage: 20,
	})
	if err != nil || len(got) != 0 || page == nil || page.TotalCount != 3 {
		t.Fatalf("large page: ids=%v page=%+v err=%v", got, page, err)
	}

}

func TestReplaceAccessPolicyIDsForAccountsOnResourceBatchesAccounts(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.New()
	resourceID := uuid.NewString()
	accountID1 := uuid.NewString()
	accountID2 := uuid.NewString()
	untouchedAccountID := uuid.NewString()
	policy1, err := client.RBACAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacaccesspolicy.ResourceTypeApp).
		SetPolicyKey("app.policy.batch.one").
		SetName("Batch policy one").
		Save(ctx)
	if err != nil {
		t.Fatalf("create policy one: %v", err)
	}
	policy2, err := client.RBACAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacaccesspolicy.ResourceTypeApp).
		SetPolicyKey("app.policy.batch.two").
		SetName("Batch policy two").
		Save(ctx)
	if err != nil {
		t.Fatalf("create policy two: %v", err)
	}

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		accountID1,
		[]string{policy1.ID.String()},
	); err != nil {
		t.Fatalf("seed first account policies: %v", err)
	}
	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		untouchedAccountID,
		[]string{policy1.ID.String()},
	); err != nil {
		t.Fatalf("seed untouched account policies: %v", err)
	}

	got, err := repo.ReplaceAccessPolicyIDsForAccountsOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		[]string{accountID1, accountID2},
		[]string{policy2.ID.String()},
	)
	if err != nil {
		t.Fatalf("ReplaceAccessPolicyIDsForAccountsOnResource: %v", err)
	}
	if len(got) != 2 ||
		got[0].Account.ID != accountID1 ||
		got[1].Account.ID != accountID2 ||
		len(got[0].AccessPolicies) != 1 ||
		got[0].AccessPolicies[0].ID != policy2.ID.String() ||
		len(got[1].AccessPolicies) != 1 ||
		got[1].AccessPolicies[0].ID != policy2.ID.String() {
		t.Fatalf("unexpected batch replace result: %#v", got)
	}
	for _, accountID := range []string{accountID1, accountID2} {
		inWhitelist, err := repo.IsAccountInResourceWhitelist(ctx, tenantID.String(), biz.RBACResourceTypeApp, resourceID, accountID)
		if err != nil {
			t.Fatalf("IsAccountInResourceWhitelist(%s): %v", accountID, err)
		}
		if !inWhitelist {
			t.Fatalf("expected %s to be in whitelist", accountID)
		}
	}
	untouchedPolicies, err := repo.ListAccessPoliciesForAccountOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		untouchedAccountID,
	)
	if err != nil {
		t.Fatalf("list untouched account policies: %v", err)
	}
	if len(untouchedPolicies) != 1 || untouchedPolicies[0].ID != policy1.ID.String() {
		t.Fatalf("expected untouched account binding to remain unchanged, got %#v", untouchedPolicies)
	}

	cleared, err := repo.ReplaceAccessPolicyIDsForAccountsOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		[]string{accountID1, accountID2},
		nil,
	)
	if err != nil {
		t.Fatalf("clear batch account policies: %v", err)
	}
	if len(cleared) != 2 || len(cleared[0].AccessPolicies) != 0 || len(cleared[1].AccessPolicies) != 0 {
		t.Fatalf("expected cleared batch policies, got %#v", cleared)
	}
	for _, accountID := range []string{accountID1, accountID2} {
		inWhitelist, err := repo.IsAccountInResourceWhitelist(ctx, tenantID.String(), biz.RBACResourceTypeApp, resourceID, accountID)
		if err != nil {
			t.Fatalf("IsAccountInResourceWhitelist after clear(%s): %v", accountID, err)
		}
		if inWhitelist {
			t.Fatalf("expected %s to be removed from whitelist", accountID)
		}
	}
}

func TestReplaceAccessPolicyIDsForAccountsOnResourceFreshResource(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.New()
	resourceID := uuid.NewString()
	accountID1 := uuid.NewString()
	accountID2 := uuid.NewString()
	policy, err := client.RBACAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacaccesspolicy.ResourceTypeApp).
		SetPolicyKey("app.policy.fresh.batch").
		SetName("Fresh batch policy").
		Save(ctx)
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	got, err := repo.ReplaceAccessPolicyIDsForAccountsOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		[]string{accountID1, accountID2},
		[]string{policy.ID.String()},
	)
	if err != nil {
		t.Fatalf("ReplaceAccessPolicyIDsForAccountsOnResource: %v", err)
	}
	if len(got) != 2 ||
		got[0].Account.ID != accountID1 ||
		got[1].Account.ID != accountID2 ||
		len(got[0].AccessPolicies) != 1 ||
		got[0].AccessPolicies[0].ID != policy.ID.String() ||
		len(got[1].AccessPolicies) != 1 ||
		got[1].AccessPolicies[0].ID != policy.ID.String() {
		t.Fatalf("unexpected fresh resource batch result: %#v", got)
	}

	bindings, err := repo.ListAccessPolicyMemberBindings(ctx, tenantID.String(), biz.RBACResourceTypeApp, resourceID, policy.ID.String())
	if err != nil {
		t.Fatalf("ListAccessPolicyMemberBindings: %v", err)
	}
	if len(bindings) != 2 {
		t.Fatalf("expected two fresh resource bindings, got %#v", bindings)
	}
	for _, accountID := range []string{accountID1, accountID2} {
		inWhitelist, err := repo.IsAccountInResourceWhitelist(ctx, tenantID.String(), biz.RBACResourceTypeApp, resourceID, accountID)
		if err != nil {
			t.Fatalf("IsAccountInResourceWhitelist(%s): %v", accountID, err)
		}
		if !inWhitelist {
			t.Fatalf("expected %s to be in whitelist", accountID)
		}
	}
}

func TestDeleteAccessPolicyMemberBindingsDoesNotAffectOtherResources(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.NewString()
	resourceID := uuid.NewString()
	otherResourceID := uuid.NewString()
	accountID1 := uuid.NewString()
	accountID2 := uuid.NewString()
	policy, err := client.RBACAccessPolicy.Create().
		SetTenantID(uuid.MustParse(tenantID)).
		SetResourceType(rbacaccesspolicy.ResourceTypeApp).
		SetPolicyKey("app.policy.members").
		SetName("Policy members").
		Save(ctx)
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	if _, err := repo.ReplaceAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, policy.ID.String(), []string{accountID1, accountID2}); err != nil {
		t.Fatalf("seed resource bindings: %v", err)
	}
	if _, err := repo.ReplaceAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, otherResourceID, policy.ID.String(), []string{accountID1}); err != nil {
		t.Fatalf("seed other resource bindings: %v", err)
	}

	if err := repo.DeleteAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, policy.ID.String(), []string{accountID1}); err != nil {
		t.Fatalf("DeleteAccessPolicyMemberBindings: %v", err)
	}
	remaining, err := repo.ListAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, resourceID, policy.ID.String())
	if err != nil {
		t.Fatalf("ListAccessPolicyMemberBindings(resource): %v", err)
	}
	if len(remaining) != 1 || remaining[0].AccountID != accountID2 {
		t.Fatalf("unexpected remaining bindings on resource: %#v", remaining)
	}
	otherRemaining, err := repo.ListAccessPolicyMemberBindings(ctx, tenantID, biz.RBACResourceTypeApp, otherResourceID, policy.ID.String())
	if err != nil {
		t.Fatalf("ListAccessPolicyMemberBindings(other resource): %v", err)
	}
	if len(otherRemaining) != 1 || otherRemaining[0].AccountID != accountID1 {
		t.Fatalf("unexpected remaining bindings on other resource: %#v", otherRemaining)
	}
}

func TestDeleteAccessPolicyMemberBindingsMaintainsWhitelist(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenantID := uuid.New()
	resourceID := uuid.NewString()
	accountID := uuid.NewString()
	policy, err := client.RBACAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacaccesspolicy.ResourceTypeApp).
		SetPolicyKey("app.policy.delete").
		SetName("Delete policy").
		Save(ctx)
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
		[]string{policy.ID.String()},
	); err != nil {
		t.Fatalf("seed account policies: %v", err)
	}

	if err := repo.DeleteAccessPolicyMemberBindings(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		policy.ID.String(),
		[]string{accountID},
	); err != nil {
		t.Fatalf("delete policy member binding: %v", err)
	}
	inWhitelist, err := repo.IsAccountInResourceWhitelist(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		resourceID,
		accountID,
	)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist after delete: %v", err)
	}
	if inWhitelist {
		t.Fatal("expected whitelist entry to be removed after policy binding delete")
	}
}

func TestWorkspaceRoleIDByTemplateID(t *testing.T) {
	roleID := uuid.New()
	templateID := uuid.New()

	got := workspaceRoleIDByTemplateID([]*enterprise_ent.RBACRole{
		{
			ID:             roleID,
			RoleTemplateID: &templateID,
		},
	})
	if len(got) != 1 {
		t.Fatalf("expected 1 mapping, got %d", len(got))
	}
	if mapped := got[templateID.String()]; mapped != roleID {
		t.Fatalf("expected template %s to map to role %s, got %s", templateID, roleID, mapped)
	}
}

func TestWorkspaceRoleIDByTemplateIDPrefersTheBuiltinRole(t *testing.T) {
	templateID := uuid.New()
	builtin := uuid.New()
	copied := uuid.New()
	seeded := time.Date(2026, 6, 25, 8, 10, 34, 0, time.UTC)

	builtinRow := &enterprise_ent.RBACRole{
		ID:             builtin,
		RoleTemplateID: &templateID,
		IsBuiltin:      true,
		CreatedAt:      seeded,
	}
	copyRow := &enterprise_ent.RBACRole{
		ID:             copied,
		RoleTemplateID: &templateID,
		CreatedAt:      seeded.AddDate(0, 0, 4),
	}

	for _, rows := range [][]*enterprise_ent.RBACRole{
		{builtinRow, copyRow},
		{copyRow, builtinRow},
	} {
		got := workspaceRoleIDByTemplateID(rows)
		if mapped := got[templateID.String()]; mapped != builtin {
			t.Fatalf("expected builtin role %s to own template %s, got %s", builtin, templateID, mapped)
		}
	}
}

func TestWorkspaceRoleIDByTemplateIDPrefersTheOldestCustomRole(t *testing.T) {
	templateID := uuid.New()
	original := uuid.New()
	created := time.Date(2026, 6, 25, 8, 10, 34, 0, time.UTC)

	got := workspaceRoleIDByTemplateID([]*enterprise_ent.RBACRole{
		{
			ID:             uuid.New(),
			RoleTemplateID: &templateID,
			CreatedAt:      created.AddDate(0, 0, 4),
		},
		{
			ID:             original,
			RoleTemplateID: &templateID,
			CreatedAt:      created,
		},
	})
	if mapped := got[templateID.String()]; mapped != original {
		t.Fatalf("expected original role %s to own template %s, got %s", original, templateID, mapped)
	}
}

func TestWorkspaceRoleIDByTemplateIDIgnoresNilUUID(t *testing.T) {
	roleID := uuid.New()
	got := workspaceRoleIDByTemplateID([]*enterprise_ent.RBACRole{
		{
			ID:             roleID,
			RoleTemplateID: ptrUUID(uuid.Nil),
		},
	})
	if len(got) != 0 {
		t.Fatalf("expected nil UUID role template id to be ignored, got %d mappings", len(got))
	}
}

func ptrUUID(v uuid.UUID) *uuid.UUID {
	return &v
}

func TestSeedWorkspaceAccessPoliciesFromTemplatesDoesNotRestoreRemovedBindings(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	templateRepo := NewAccessPolicyTemplateRepo(data, nil)
	repo := NewAccessPolicyRepo(data, nil, templateRepo)
	tenantID := uuid.New()

	for _, roleKey := range []biz.RBACRoleCode{biz.RBACRoleCodeWorkspaceOwner, biz.RBACRoleCodeWorkspaceManager, biz.RBACRoleCodeWorkspaceEditor, biz.RBACRoleCodeWorkspaceMember, biz.RBACRoleCodeWorkspaceDatasetOperator} {
		templateID := biz.BuiltinRBACRoleTemplateID(roleKey)
		if err := client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(templateID).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName(string(roleKey)).
			SetPermissionKeys([]string{"workspace.member.manage"}).
			SetIsBuiltin(true).
			Exec(ctx); err != nil {
			t.Fatalf("create role %s: %v", roleKey, err)
		}
	}

	if err := repo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID.String()); err != nil {
		t.Fatalf("initial seed: %v", err)
	}
	policies, _, err := repo.ListAccessPolicies(ctx, tenantID.String(), biz.AccessPolicyListOption{
		PageOption:   paginationPage(),
		ResourceType: biz.RBACResourceTypeApp,
	})
	if err != nil {
		t.Fatalf("ListAccessPolicies: %v", err)
	}
	var fullAccess *biz.AccessPolicy
	for _, policy := range policies {
		if policy.PolicyKey == "app.full_access" {
			fullAccess = policy
			break
		}
	}
	if fullAccess == nil {
		t.Fatal("app.full_access policy was not seeded")
	}
	initialBindings, err := repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID.String(), biz.RBACResourceTypeApp, fullAccess.ID)
	if err != nil {
		t.Fatalf("ListWorkspaceAccessPolicyRoleBindings initial: %v", err)
	}
	if len(initialBindings) < 2 {
		t.Fatalf("expected at least two default role bindings, got %d", len(initialBindings))
	}
	keptRoleID := initialBindings[0].RoleID
	if _, err := repo.ReplaceWorkspaceAccessPolicyBindings(ctx, tenantID.String(), biz.RBACResourceTypeApp, fullAccess.ID, []string{keptRoleID}, nil); err != nil {
		t.Fatalf("ReplaceWorkspaceAccessPolicyBindings: %v", err)
	}
	if err := repo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID.String()); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	afterBindings, err := repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID.String(), biz.RBACResourceTypeApp, fullAccess.ID)
	if err != nil {
		t.Fatalf("ListWorkspaceAccessPolicyRoleBindings after: %v", err)
	}
	if len(afterBindings) != 1 || afterBindings[0].RoleID != keptRoleID {
		t.Fatalf("expected seed not to restore removed bindings, got %+v", afterBindings)
	}
}

func TestSeedWorkspaceAccessPoliciesFromTemplatesSeedsFamilyShippedAfterBootstrap(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	templateRepo := NewAccessPolicyTemplateRepo(data, nil)
	repo := NewAccessPolicyRepo(data, nil, templateRepo)
	tenantID := uuid.New()

	ownerTemplateID := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner)
	if err := client.RBACRole.Create().
		SetTenantID(tenantID).
		SetRoleTemplateID(ownerTemplateID).
		SetType(rbacrole.TypeWorkspace).
		SetCategory(rbacrole.CategoryGlobalSystemDefault).
		SetName(string(biz.RBACRoleCodeWorkspaceOwner)).
		SetPermissionKeys([]string{"workspace.member.manage"}).
		SetIsBuiltin(true).
		Exec(ctx); err != nil {
		t.Fatalf("create owner role: %v", err)
	}
	if err := repo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID.String()); err != nil {
		t.Fatalf("initial seed: %v", err)
	}

	tpl, err := templateRepo.CreateAccessPolicyTemplate(ctx, &biz.AccessPolicyTemplate{
		ResourceType:   biz.RBACResourceTypeAgent,
		PolicyKey:      "agent.shipped_later",
		Name:           "Shipped Later",
		PermissionKeys: []string{"agent.acl.preview"},
		IsBuiltin:      true,
		Category:       biz.RBACRoleCategoryGlobalSystemDefault,
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicyTemplate: %v", err)
	}
	if _, err := templateRepo.ReplaceAccessPolicyTemplateRoleBindings(ctx, tpl.ID, []string{ownerTemplateID.String()}); err != nil {
		t.Fatalf("ReplaceAccessPolicyTemplateRoleBindings: %v", err)
	}

	if err := repo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID.String()); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	policies, _, err := repo.ListAccessPolicies(ctx, tenantID.String(), biz.AccessPolicyListOption{
		PageOption:   paginationPage(),
		ResourceType: biz.RBACResourceTypeAgent,
	})
	if err != nil {
		t.Fatalf("ListAccessPolicies: %v", err)
	}
	var shipped *biz.AccessPolicy
	for _, policy := range policies {
		if policy.PolicyKey == "agent.shipped_later" {
			shipped = policy
			break
		}
	}
	if shipped == nil {
		t.Fatal("policy family shipped after bootstrap was not created")
	}
	bindings, err := repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID.String(), biz.RBACResourceTypeAgent, shipped.ID)
	if err != nil {
		t.Fatalf("ListWorkspaceAccessPolicyRoleBindings: %v", err)
	}
	if len(bindings) != 1 {
		t.Fatalf("expected the new family to receive its template binding, got %+v", bindings)
	}
	markers, err := client.RBACAudit.Query().
		Where(
			rbacaudit.TenantIDEQ(tenantID),
			rbacaudit.EventTypeEQ(workspaceAccessPolicyBootstrapEventType),
		).
		Count(ctx)
	if err != nil {
		t.Fatalf("count workspace bootstrap markers: %v", err)
	}
	if markers != 1 {
		t.Fatalf("expected one workspace bootstrap marker, got %d", markers)
	}
}

func TestSeedWorkspaceAccessPoliciesFromTemplatesSkipsOnlyAttachedPolicies(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	templateRepo := NewAccessPolicyTemplateRepo(data, nil)
	repo := NewAccessPolicyRepo(data, nil, templateRepo)
	tenantID := uuid.New()
	var ownerRole *enterprise_ent.RBACRole
	for _, roleKey := range []biz.RBACRoleCode{biz.RBACRoleCodeWorkspaceOwner, biz.RBACRoleCodeWorkspaceManager, biz.RBACRoleCodeWorkspaceEditor, biz.RBACRoleCodeWorkspaceMember, biz.RBACRoleCodeWorkspaceDatasetOperator} {
		templateID := biz.BuiltinRBACRoleTemplateID(roleKey)
		role, err := client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(templateID).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName(string(roleKey)).
			SetPermissionKeys([]string{"workspace.member.manage"}).
			SetIsBuiltin(true).
			Save(ctx)
		if err != nil {
			t.Fatalf("create role %s: %v", roleKey, err)
		}
		if roleKey == biz.RBACRoleCodeWorkspaceOwner {
			ownerRole = role
		}
	}
	if ownerRole == nil {
		t.Fatal("owner role was not created")
	}
	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID.String()); err != nil {
		t.Fatalf("EnsureBuiltinAccessPolicies: %v", err)
	}
	policies, _, err := repo.ListAccessPolicies(ctx, tenantID.String(), biz.AccessPolicyListOption{
		PageOption:   paginationPage(),
		ResourceType: biz.RBACResourceTypeApp,
	})
	if err != nil {
		t.Fatalf("ListAccessPolicies: %v", err)
	}
	var fullAccess *biz.AccessPolicy
	for _, policy := range policies {
		if policy.PolicyKey == "app.full_access" {
			fullAccess = policy
			break
		}
	}
	if fullAccess == nil {
		t.Fatal("app.full_access policy was not seeded")
	}
	if _, err := repo.ReplaceWorkspaceAccessPolicyBindings(ctx, tenantID.String(), biz.RBACResourceTypeApp, fullAccess.ID, []string{ownerRole.ID.String()}, nil); err != nil {
		t.Fatalf("ReplaceWorkspaceAccessPolicyBindings: %v", err)
	}
	if err := repo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID.String()); err != nil {
		t.Fatalf("SeedWorkspaceAccessPoliciesFromTemplates: %v", err)
	}
	bindings, err := repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID.String(), biz.RBACResourceTypeApp, fullAccess.ID)
	if err != nil {
		t.Fatalf("ListWorkspaceAccessPolicyRoleBindings: %v", err)
	}
	if len(bindings) != 1 || bindings[0].RoleID != ownerRole.ID.String() {
		t.Fatalf("expected attached policy bindings to be left alone, got %+v", bindings)
	}
	var canPreview *biz.AccessPolicy
	for _, policy := range policies {
		if policy.PolicyKey == "app.can_preview" {
			canPreview = policy
			break
		}
	}
	if canPreview == nil {
		t.Fatal("app.can_preview policy was not seeded")
	}
	unattached, err := repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID.String(), biz.RBACResourceTypeApp, canPreview.ID)
	if err != nil {
		t.Fatalf("ListWorkspaceAccessPolicyRoleBindings unattached: %v", err)
	}
	if len(unattached) == 0 {
		t.Fatal("expected a policy without an attachment to receive its template bindings")
	}
	markers, err := client.RBACAudit.Query().
		Where(
			rbacaudit.TenantIDEQ(tenantID),
			rbacaudit.EventTypeEQ(workspaceAccessPolicyBootstrapEventType),
		).
		Count(ctx)
	if err != nil {
		t.Fatalf("count workspace bootstrap markers: %v", err)
	}
	if markers != 1 {
		t.Fatalf("expected one workspace bootstrap marker, got %d", markers)
	}
}

func TestReplaceAccessPolicyBindingsInheritsWorkspaceLockOnFirstResourceOverride(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	templateRepo := NewAccessPolicyTemplateRepo(data, nil)
	repo := NewAccessPolicyRepo(data, nil, templateRepo)
	tenantID := uuid.New()
	roleID := uuid.New()
	accountID := uuid.New()

	if err := client.RBACRole.Create().
		SetID(roleID).
		SetTenantID(tenantID).
		SetType(rbacrole.TypeWorkspace).
		SetCategory(rbacrole.CategoryGlobalCustom).
		SetName("custom role").
		SetPermissionKeys([]string{"workspace.member.manage"}).
		Exec(ctx); err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID.String()); err != nil {
		t.Fatalf("EnsureBuiltinAccessPolicies: %v", err)
	}
	policies, _, err := repo.ListAccessPolicies(ctx, tenantID.String(), biz.AccessPolicyListOption{
		PageOption:   paginationPage(),
		ResourceType: biz.RBACResourceTypeApp,
	})
	if err != nil {
		t.Fatalf("ListAccessPolicies: %v", err)
	}
	var fullAccess *biz.AccessPolicy
	for _, policy := range policies {
		if policy.PolicyKey == "app.full_access" {
			fullAccess = policy
			break
		}
	}
	if fullAccess == nil {
		t.Fatal("app.full_access policy was not seeded")
	}
	workspaceBindings, err := repo.ReplaceWorkspaceAccessPolicyBindings(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		fullAccess.ID,
		[]string{roleID.String()},
		[]string{accountID.String()},
	)
	if err != nil {
		t.Fatalf("ReplaceWorkspaceAccessPolicyBindings: %v", err)
	}
	if len(workspaceBindings.RoleBindings) != 1 || len(workspaceBindings.MemberBindings) != 1 {
		t.Fatalf("expected workspace role/member bindings, got %+v", workspaceBindings)
	}
	if _, err := repo.SetAccessPolicyBindingLockState(ctx, workspaceBindings.RoleBindings[0].ID, true); err != nil {
		t.Fatalf("lock workspace role binding: %v", err)
	}
	if _, err := repo.SetAccessPolicyBindingLockState(ctx, workspaceBindings.MemberBindings[0].ID, true); err != nil {
		t.Fatalf("lock workspace member binding: %v", err)
	}

	resourceBindings, err := repo.ReplaceAccessPolicyBindings(
		ctx,
		tenantID.String(),
		biz.RBACResourceTypeApp,
		uuid.NewString(),
		fullAccess.ID,
		[]string{roleID.String()},
		[]string{accountID.String()},
	)
	if err != nil {
		t.Fatalf("ReplaceAccessPolicyBindings: %v", err)
	}
	if len(resourceBindings.RoleBindings) != 1 || !resourceBindings.RoleBindings[0].IsLocked {
		t.Fatalf("expected resource role binding to inherit lock, got %+v", resourceBindings.RoleBindings)
	}
	if len(resourceBindings.MemberBindings) != 1 || !resourceBindings.MemberBindings[0].IsLocked {
		t.Fatalf("expected resource member binding to inherit lock, got %+v", resourceBindings.MemberBindings)
	}
}

func TestEnsureBuiltinAccessPoliciesBackfillsPreviewPermissionKeys(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	templateRepo := NewAccessPolicyTemplateRepo(data, nil)
	repo := NewAccessPolicyRepo(data, nil, templateRepo)
	tenantID := uuid.New().String()

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("initial EnsureBuiltinAccessPolicies: %v", err)
	}
	markerCount, err := client.RBACAudit.Query().
		Where(
			rbacaudit.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaudit.EventTypeEQ(accessPolicyBootstrapEventType),
			rbacaudit.ResourceTypeEQ(accessPolicyBootstrapResourceType),
			rbacaudit.ActionEQ(accessPolicyBootstrapAction),
		).
		Count(ctx)
	if err != nil {
		t.Fatalf("count initial bootstrap markers: %v", err)
	}
	if markerCount != 1 {
		t.Fatalf("expected one initial bootstrap marker, got %d", markerCount)
	}

	appPreview, err := client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ("app.can_preview"),
		).
		Only(ctx)
	if err != nil {
		t.Fatalf("query app.can_preview: %v", err)
	}
	datasetPreview, err := client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ("dataset.can_preview"),
		).
		Only(ctx)
	if err != nil {
		t.Fatalf("query dataset.can_preview: %v", err)
	}

	if _, err := client.RBACAccessPolicy.UpdateOneID(appPreview.ID).
		SetPermissionKeys([]string{biz.RBACPermissionAppACLViewLayout}).
		Save(ctx); err != nil {
		t.Fatalf("stale app.can_preview: %v", err)
	}
	if _, err := client.RBACAccessPolicy.UpdateOneID(datasetPreview.ID).
		SetPermissionKeys([]string{biz.RBACPermissionDatasetACLReadonly}).
		Save(ctx); err != nil {
		t.Fatalf("stale dataset.can_preview: %v", err)
	}
	deletedPolicy, err := client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ("app.can_edit"),
		).
		Only(ctx)
	if err != nil {
		t.Fatalf("query app.can_edit: %v", err)
	}
	if err := client.RBACAccessPolicy.DeleteOneID(deletedPolicy.ID).Exec(ctx); err != nil {
		t.Fatalf("delete app.can_edit: %v", err)
	}

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("second EnsureBuiltinAccessPolicies: %v", err)
	}
	markerCount, err = client.RBACAudit.Query().
		Where(
			rbacaudit.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaudit.EventTypeEQ(accessPolicyBootstrapEventType),
			rbacaudit.ResourceTypeEQ(accessPolicyBootstrapResourceType),
			rbacaudit.ActionEQ(accessPolicyBootstrapAction),
		).
		Count(ctx)
	if err != nil {
		t.Fatalf("count final bootstrap markers: %v", err)
	}
	if markerCount != 1 {
		t.Fatalf("expected bootstrap marker not to be duplicated, got %d", markerCount)
	}
	deletedCount, err := client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ("app.can_edit"),
		).
		Count(ctx)
	if err != nil {
		t.Fatalf("count deleted app.can_edit: %v", err)
	}
	if deletedCount != 1 {
		t.Fatalf("expected missing system-owned app.can_edit to be reseeded, got %d rows", deletedCount)
	}

	appPreview, err = client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ("app.can_preview"),
		).
		Only(ctx)
	if err != nil {
		t.Fatalf("requery app.can_preview: %v", err)
	}
	if len(appPreview.PermissionKeys) != 1 || appPreview.PermissionKeys[0] != biz.RBACPermissionAppACLPreview {
		t.Fatalf("expected app preview permission to be backfilled, got %+v", appPreview.PermissionKeys)
	}
	datasetPreview, err = client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ("dataset.can_preview"),
		).
		Only(ctx)
	if err != nil {
		t.Fatalf("requery dataset.can_preview: %v", err)
	}
	if len(datasetPreview.PermissionKeys) != 1 || datasetPreview.PermissionKeys[0] != biz.RBACPermissionDatasetACLPreview {
		t.Fatalf("expected dataset preview permission to be backfilled, got %+v", datasetPreview.PermissionKeys)
	}
}

func paginationPage() bizpagination.PageOption {
	return bizpagination.PageOption{PageNumber: 1, ResultPerPage: 1000}
}

func memberBindingsContainAccount(bindings []*biz.AccessPolicyMemberBinding, accountID string) bool {
	for _, b := range bindings {
		if b != nil && b.AccountID == accountID {
			return true
		}
	}
	return false
}

// TestAccessPolicyRepo_DeleteMemberAccessPolicyBindings verifies the real
// (ent-backed) cleanup: deleting account A in tenant 1 removes A's per-resource
// member binding, workspace member binding, and app/dataset whitelist entries,
// while account B in tenant 1 and account A in tenant 2 are untouched
// (cross-workspace safe).
func TestAccessPolicyRepo_DeleteMemberAccessPolicyBindings(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenant1 := uuid.NewString()
	tenant2 := uuid.NewString()
	accountA := uuid.NewString()
	accountB := uuid.NewString()
	resource1 := uuid.NewString()
	resource2 := uuid.NewString()
	dataset1 := uuid.NewString()

	// Tenant 1: policy + per-resource member bindings for A and B on resource1.
	policy1, err := repo.CreateAccessPolicy(ctx, &biz.AccessPolicy{
		TenantID:       tenant1,
		ResourceType:   biz.RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "manage",
		PermissionKeys: []string{biz.RBACPermissionAppACLPreview},
		Category:       biz.RBACRoleCategoryGlobalCustom,
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy: %v", err)
	}
	if _, err := repo.CreateAccessPolicyMemberBindings(ctx, tenant1, biz.RBACResourceTypeApp, resource1, policy1.ID, []string{accountA, accountB}); err != nil {
		t.Fatalf("seed per-resource member bindings: %v", err)
	}
	// Tenant 1: workspace-level member binding for A.
	if _, err := repo.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, tenant1, biz.RBACResourceTypeApp, policy1.ID, []string{accountA}); err != nil {
		t.Fatalf("seed workspace member bindings: %v", err)
	}
	// Tenant 1: resource whitelist entries for A and B on app resource1,
	// plus A on dataset1.
	if err := client.RBACResourceWhitelistMember.CreateBulk(
		client.RBACResourceWhitelistMember.Create().
			SetTenantID(uuid.MustParse(tenant1)).
			SetResourceType(string(biz.RBACResourceTypeApp)).
			SetResourceID(uuid.MustParse(resource1)).
			SetAccountID(uuid.MustParse(accountA)),
		client.RBACResourceWhitelistMember.Create().
			SetTenantID(uuid.MustParse(tenant1)).
			SetResourceType(string(biz.RBACResourceTypeApp)).
			SetResourceID(uuid.MustParse(resource1)).
			SetAccountID(uuid.MustParse(accountB)),
		client.RBACResourceWhitelistMember.Create().
			SetTenantID(uuid.MustParse(tenant1)).
			SetResourceType(string(biz.RBACResourceTypeDataset)).
			SetResourceID(uuid.MustParse(dataset1)).
			SetAccountID(uuid.MustParse(accountA)),
	).Exec(ctx); err != nil {
		t.Fatalf("seed resource whitelist: %v", err)
	}
	// Tenant 2: policy + per-resource member binding for A on resource2 (must survive).
	policy2, err := repo.CreateAccessPolicy(ctx, &biz.AccessPolicy{
		TenantID:       tenant2,
		ResourceType:   biz.RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "manage",
		PermissionKeys: []string{biz.RBACPermissionAppACLPreview},
		Category:       biz.RBACRoleCategoryGlobalCustom,
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy tenant2: %v", err)
	}
	if _, err := repo.CreateAccessPolicyMemberBindings(ctx, tenant2, biz.RBACResourceTypeApp, resource2, policy2.ID, []string{accountA}); err != nil {
		t.Fatalf("seed tenant2 member binding: %v", err)
	}

	if err := repo.DeleteMemberAccessPolicyBindings(ctx, tenant1, accountA); err != nil {
		t.Fatalf("DeleteMemberAccessPolicyBindings: %v", err)
	}

	// Tenant 1 per-resource: A gone, B remains.
	memberBindings, err := repo.ListAccessPolicyMemberBindings(ctx, tenant1, biz.RBACResourceTypeApp, resource1, policy1.ID)
	if err != nil {
		t.Fatalf("ListAccessPolicyMemberBindings: %v", err)
	}
	if memberBindingsContainAccount(memberBindings, accountA) {
		t.Fatal("expected account A per-resource member binding to be deleted")
	}
	if !memberBindingsContainAccount(memberBindings, accountB) {
		t.Fatal("expected account B per-resource member binding to survive")
	}
	// Tenant 1 workspace: A gone.
	wsMemberBindings, err := repo.ListWorkspaceAccessPolicyMemberBindings(ctx, tenant1, biz.RBACResourceTypeApp, policy1.ID)
	if err != nil {
		t.Fatalf("ListWorkspaceAccessPolicyMemberBindings: %v", err)
	}
	if memberBindingsContainAccount(wsMemberBindings, accountA) {
		t.Fatal("expected account A workspace member binding to be deleted")
	}
	// Tenant 1 whitelist: A gone from app and dataset, B remains.
	inWhitelistA, err := repo.IsAccountInResourceWhitelist(ctx, tenant1, biz.RBACResourceTypeApp, resource1, accountA)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist A: %v", err)
	}
	if inWhitelistA {
		t.Fatal("expected account A removed from app resource whitelist")
	}
	inDatasetWhitelistA, err := repo.IsAccountInResourceWhitelist(ctx, tenant1, biz.RBACResourceTypeDataset, dataset1, accountA)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist dataset A: %v", err)
	}
	if inDatasetWhitelistA {
		t.Fatal("expected account A removed from dataset resource whitelist")
	}
	inWhitelistB, err := repo.IsAccountInResourceWhitelist(ctx, tenant1, biz.RBACResourceTypeApp, resource1, accountB)
	if err != nil {
		t.Fatalf("IsAccountInResourceWhitelist B: %v", err)
	}
	if !inWhitelistB {
		t.Fatal("expected account B to remain in resource whitelist")
	}
	// Tenant 2: A's member binding survives (no cross-workspace delete).
	tenant2Bindings, err := repo.ListAccessPolicyMemberBindings(ctx, tenant2, biz.RBACResourceTypeApp, resource2, policy2.ID)
	if err != nil {
		t.Fatalf("ListAccessPolicyMemberBindings tenant2: %v", err)
	}
	if !memberBindingsContainAccount(tenant2Bindings, accountA) {
		t.Fatal("expected account A tenant2 member binding to survive (cross-workspace safety)")
	}

	// Invalid ids are rejected.
	if err := repo.DeleteMemberAccessPolicyBindings(ctx, "not-a-uuid", accountA); err == nil {
		t.Fatal("expected error for invalid tenant id")
	}
	if err := repo.DeleteMemberAccessPolicyBindings(ctx, tenant1, "not-a-uuid"); err == nil {
		t.Fatal("expected error for invalid account id")
	}
}

// TestRBACRepo_DeleteBindingsByAccount verifies the ent-backed role-binding
// cleanup: deleting account A in tenant 1 removes only that edge, leaving B in
// tenant 1 and A in tenant 2 intact (cross-workspace safe).
func TestRBACRepo_DeleteBindingsByAccount(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	rbacRepo := NewRBACRepo(&Data{enterpriseClient: client}, nil)
	tenant1 := uuid.NewString()
	tenant2 := uuid.NewString()
	accountA := uuid.NewString()
	accountB := uuid.NewString()
	role1 := uuid.NewString()

	seedBinding := func(tenantID, accountID string) {
		if _, err := client.RBACBinding.Create().
			SetTenantID(uuid.MustParse(tenantID)).
			SetAccountID(uuid.MustParse(accountID)).
			SetRoleID(uuid.MustParse(role1)).
			Save(ctx); err != nil {
			t.Fatalf("seed binding %s/%s: %v", tenantID, accountID, err)
		}
	}
	seedBinding(tenant1, accountA)
	seedBinding(tenant1, accountB)
	seedBinding(tenant2, accountA)

	if err := rbacRepo.DeleteBindingsByAccount(ctx, tenant1, accountA); err != nil {
		t.Fatalf("DeleteBindingsByAccount: %v", err)
	}

	t1A, err := rbacRepo.ListBindingsByAccount(ctx, tenant1, accountA)
	if err != nil {
		t.Fatalf("ListBindingsByAccount t1/A: %v", err)
	}
	if len(t1A) != 0 {
		t.Fatalf("expected tenant1/accountA bindings deleted, got %d", len(t1A))
	}
	t1B, err := rbacRepo.ListBindingsByAccount(ctx, tenant1, accountB)
	if err != nil {
		t.Fatalf("ListBindingsByAccount t1/B: %v", err)
	}
	if len(t1B) != 1 {
		t.Fatalf("expected tenant1/accountB binding to survive, got %d", len(t1B))
	}
	t2A, err := rbacRepo.ListBindingsByAccount(ctx, tenant2, accountA)
	if err != nil {
		t.Fatalf("ListBindingsByAccount t2/A: %v", err)
	}
	if len(t2A) != 1 {
		t.Fatalf("expected tenant2/accountA binding to survive (cross-workspace safety), got %d", len(t2A))
	}

	if err := rbacRepo.DeleteBindingsByAccount(ctx, "not-a-uuid", accountA); err == nil {
		t.Fatal("expected error for invalid tenant id")
	}
}

func TestEnsureBuiltinAccessPoliciesKeepsTenantEditsOnCustomTemplatePolicies(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	templateRepo := NewAccessPolicyTemplateRepo(data, nil)
	repo := NewAccessPolicyRepo(data, nil, templateRepo)
	if err := templateRepo.EnsureBuiltinAccessPolicyTemplates(ctx); err != nil {
		t.Fatalf("EnsureBuiltinAccessPolicyTemplates: %v", err)
	}
	tpl, err := templateRepo.CreateAccessPolicyTemplate(ctx, &biz.AccessPolicyTemplate{
		ResourceType:   biz.RBACResourceTypeApp,
		PolicyKey:      "app.custom.enterprise",
		Name:           "Enterprise custom",
		PermissionKeys: []string{biz.RBACPermissionAppACLPreview},
		Category:       biz.RBACRoleCategoryGlobalCustom,
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicyTemplate: %v", err)
	}

	tenantID := uuid.NewString()
	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	row, err := client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(tenantID)),
			rbacaccesspolicy.PolicyKeyEQ("app.custom.enterprise"),
		).
		Only(ctx)
	if err != nil {
		t.Fatalf("query seeded custom policy: %v", err)
	}

	uc := biz.NewAccessPolicyUsecase(repo, templateRepo, nil)
	edited := []string{biz.RBACPermissionAppACLEdit, biz.RBACPermissionAppACLPreview}
	if _, err := uc.UpdateAccessPolicy(ctx, &biz.AccessPolicy{
		ID:             row.ID.String(),
		TenantID:       tenantID,
		ResourceType:   biz.RBACResourceTypeApp,
		Name:           "Workspace edit",
		PermissionKeys: edited,
	}); err != nil {
		t.Fatalf("UpdateAccessPolicy: %v", err)
	}
	if _, err := templateRepo.UpdateAccessPolicyTemplate(ctx, &biz.AccessPolicyTemplate{
		ID:             tpl.ID,
		Name:           "Template edit",
		PermissionKeys: []string{biz.RBACPermissionAppACLMonitor},
	}); err != nil {
		t.Fatalf("UpdateAccessPolicyTemplate: %v", err)
	}

	// List and matrix endpoints run this before every read.
	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("EnsureBuiltinAccessPolicies: %v", err)
	}
	got, err := repo.GetAccessPolicy(ctx, tenantID, row.ID.String())
	if err != nil {
		t.Fatalf("GetAccessPolicy: %v", err)
	}
	keys := append([]string(nil), got.PermissionKeys...)
	slices.Sort(keys)
	if got.Name != "Workspace edit" || !slices.Equal(keys, edited) {
		t.Fatalf("expected workspace edit to persist, got name=%q keys=%v", got.Name, keys)
	}

	// A workspace created after the template edit still inherits the new
	// template content.
	newTenantID := uuid.NewString()
	if err := repo.EnsureBuiltinAccessPolicies(ctx, newTenantID); err != nil {
		t.Fatalf("seed new tenant: %v", err)
	}
	fresh, err := client.RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(uuid.MustParse(newTenantID)),
			rbacaccesspolicy.PolicyKeyEQ("app.custom.enterprise"),
		).
		Only(ctx)
	if err != nil {
		t.Fatalf("query new tenant custom policy: %v", err)
	}
	if fresh.Name != "Template edit" || !slices.Equal(fresh.PermissionKeys, []string{biz.RBACPermissionAppACLMonitor}) {
		t.Fatalf("expected new workspace to inherit edited template, got name=%q keys=%v", fresh.Name, fresh.PermissionKeys)
	}
}
