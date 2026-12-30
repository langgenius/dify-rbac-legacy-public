package data

import (
	"context"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicy"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicymemberbinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicyrolebinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaudit"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacresourceaccesspolicy"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacresourcewhitelistmember"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacresourcewhitelistscope"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacworkspaceaccesspolicy"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacworkspaceaccesspolicymemberbinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacworkspaceaccesspolicyrolebinding"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	errors2 "github.com/langgenius/rbac/pkg/rbac/errors"
)

type accessPolicyRepo struct {
	data         EnterpriseData
	logger       *slog.Logger
	templateRepo biz.AccessPolicyTemplateRepo
}

const (
	accessPolicyBootstrapEventType          = "rbac_access_policy_bootstrap_completed"
	workspaceAccessPolicyBootstrapEventType = "rbac_workspace_access_policy_bootstrap_completed"
	accessPolicyBootstrapAction             = "seed"
	accessPolicyBootstrapResourceType       = string(biz.RBACResourceTypeGlobal)
	accessPolicyBootstrapAccountID          = "00000000-0000-0000-0000-000000000000"
	virtualDefaultAccessPolicyID            = "default"
)

// NewAccessPolicyRepo returns a biz.AccessPolicyRepo implementation backed
// by the rbac_access_policies / rbac_resource_access_policies /
// rbac_access_policy_role_bindings / rbac_access_policy_member_bindings
// tables. Role and member bindings hang off the
// rbac_resource_access_policies attachment so that the same policy can
// carry different role/member lists per (app / knowledge base).
func NewAccessPolicyRepo(data EnterpriseData, logger *slog.Logger, templateRepo biz.AccessPolicyTemplateRepo) biz.AccessPolicyRepo {
	return &accessPolicyRepo{
		data:         data,
		logger:       logger,
		templateRepo: templateRepo,
	}
}

func (r *accessPolicyRepo) EnsureBuiltinAccessPolicies(ctx context.Context, tenantID string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	if r.templateRepo == nil {
		return nil
	}
	done, err := r.hasAccessPolicyBootstrapMarker(ctx, tid)
	if err != nil {
		return err
	}
	if err := r.templateRepo.EnsureBuiltinAccessPolicyTemplates(ctx); err != nil {
		return err
	}
	templates, _, err := r.templateRepo.ListAccessPolicyTemplates(ctx, biz.AccessPolicyTemplateListOption{
		PageOption: pagination.PageOption{PageNumber: 1, ResultPerPage: 1000},
	})
	if err != nil {
		return err
	}
	if len(templates) == 0 {
		return nil
	}
	existing, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.TenantIDEQ(tid)).
		All(ctx)
	if err != nil {
		return err
	}
	existingRowsByKey := make(map[string]*enterprise_ent.RBACAccessPolicy, len(existing))
	for _, row := range existing {
		existingRowsByKey[row.PolicyKey] = row
	}
	builders := make([]*enterprise_ent.RBACAccessPolicyCreate, 0, len(templates))
	var updates []*enterprise_ent.RBACAccessPolicyUpdateOne
	for _, tpl := range templates {
		if row, ok := existingRowsByKey[tpl.PolicyKey]; ok {
			permissionKeys := append([]string(nil), tpl.PermissionKeys...)
			if row.Name != tpl.Name || row.Description != tpl.Description || row.ResourceType != rbacaccesspolicy.ResourceType(tpl.ResourceType) || row.Category != rbacaccesspolicy.Category(tpl.Category) || row.IsBuiltin != tpl.IsBuiltin || !slices.Equal(row.PermissionKeys, permissionKeys) {
				updates = append(updates,
					r.data.EnterpriseClient().RBACAccessPolicy.UpdateOneID(row.ID).
						SetResourceType(rbacaccesspolicy.ResourceType(tpl.ResourceType)).
						SetName(tpl.Name).
						SetDescription(tpl.Description).
						SetPermissionKeys(permissionKeys).
						SetIsBuiltin(tpl.IsBuiltin).
						SetCategory(rbacaccesspolicy.Category(tpl.Category)),
				)
			}
			continue
		}
		if done && !biz.SystemOwnedAccessPolicy(tpl.IsBuiltin, tpl.Category) {
			continue
		}
		builders = append(builders,
			r.data.EnterpriseClient().RBACAccessPolicy.Create().
				SetTenantID(tid).
				SetResourceType(rbacaccesspolicy.ResourceType(tpl.ResourceType)).
				SetPolicyKey(tpl.PolicyKey).
				SetName(tpl.Name).
				SetDescription(tpl.Description).
				SetPermissionKeys(append([]string(nil), tpl.PermissionKeys...)).
				SetIsBuiltin(tpl.IsBuiltin).
				SetCategory(rbacaccesspolicy.Category(tpl.Category)),
		)
	}
	if len(builders) == 0 {
		for _, update := range updates {
			if _, err := update.Save(ctx); err != nil {
				return err
			}
		}
		if done {
			return nil
		}
		return r.markAccessPolicyBootstrapCompleted(ctx, tid)
	}
	if err := r.data.EnterpriseClient().RBACAccessPolicy.CreateBulk(builders...).
		OnConflictColumns(
			rbacaccesspolicy.FieldTenantID,
			rbacaccesspolicy.FieldResourceType,
			rbacaccesspolicy.FieldPolicyKey,
		).
		Ignore().
		Exec(ctx); err != nil {
		return err
	}
	for _, update := range updates {
		if _, err := update.Save(ctx); err != nil {
			return err
		}
	}
	if done {
		return nil
	}
	return r.markAccessPolicyBootstrapCompleted(ctx, tid)
}

func (r *accessPolicyRepo) hasAccessPolicyBootstrapMarker(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	n, err := r.data.EnterpriseClient().RBACAudit.Query().
		Where(
			rbacaudit.TenantIDEQ(tenantID),
			rbacaudit.EventTypeEQ(accessPolicyBootstrapEventType),
			rbacaudit.ResourceTypeEQ(accessPolicyBootstrapResourceType),
			rbacaudit.ActionEQ(accessPolicyBootstrapAction),
		).
		Limit(1).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (r *accessPolicyRepo) markAccessPolicyBootstrapCompleted(ctx context.Context, tenantID uuid.UUID) error {
	_, err := r.data.EnterpriseClient().RBACAudit.Create().
		SetTenantID(tenantID).
		SetAccountID(uuid.MustParse(accessPolicyBootstrapAccountID)).
		SetEventType(accessPolicyBootstrapEventType).
		SetResourceType(accessPolicyBootstrapResourceType).
		SetAction(accessPolicyBootstrapAction).
		SetDetail(map[string]any{
			"scope": "access_policy_seed",
		}).
		Save(ctx)
	return err
}

func (r *accessPolicyRepo) hasWorkspaceAccessPolicyBootstrapMarker(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	n, err := r.data.EnterpriseClient().RBACAudit.Query().
		Where(
			rbacaudit.TenantIDEQ(tenantID),
			rbacaudit.EventTypeEQ(workspaceAccessPolicyBootstrapEventType),
			rbacaudit.ResourceTypeEQ(accessPolicyBootstrapResourceType),
			rbacaudit.ActionEQ(accessPolicyBootstrapAction),
		).
		Limit(1).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (r *accessPolicyRepo) workspaceAccessPolicyIDsWithAttachment(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(rbacworkspaceaccesspolicy.TenantIDEQ(tenantID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]bool, len(rows))
	for _, row := range rows {
		result[row.AccessPolicyID] = true
	}
	return result, nil
}

func (r *accessPolicyRepo) markWorkspaceAccessPolicyBootstrapOnce(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID, marked bool) error {
	if marked {
		return nil
	}
	return r.markWorkspaceAccessPolicyBootstrapCompleted(ctx, client, tenantID)
}

func (r *accessPolicyRepo) markWorkspaceAccessPolicyBootstrapCompleted(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID) error {
	_, err := client.RBACAudit.Create().
		SetTenantID(tenantID).
		SetAccountID(uuid.MustParse(accessPolicyBootstrapAccountID)).
		SetEventType(workspaceAccessPolicyBootstrapEventType).
		SetResourceType(accessPolicyBootstrapResourceType).
		SetAction(accessPolicyBootstrapAction).
		SetDetail(map[string]any{
			"scope": "workspace_access_policy_seed",
		}).
		Save(ctx)
	return err
}

func (r *accessPolicyRepo) ListAccessPolicies(ctx context.Context, tenantID string, opt biz.AccessPolicyListOption) ([]*biz.AccessPolicy, *pagination.Pagination, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, nil, errors2.ErrorInvalidID
	}
	query := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.TenantIDEQ(tid))
	if opt.ResourceType != "" {
		query = query.Where(rbacaccesspolicy.ResourceTypeEQ(rbacaccesspolicy.ResourceType(opt.ResourceType)))
	}
	totalCount, err := query.Clone().Count(ctx)
	if err != nil {
		return nil, nil, err
	}
	order := enterprise_ent.Asc(rbacaccesspolicy.FieldCreatedAt)
	if opt.Reverse {
		order = enterprise_ent.Desc(rbacaccesspolicy.FieldCreatedAt)
	}
	rows, err := query.
		Order(order).
		Offset(pagination.CalcOffset(opt.PageNumber, opt.ResultPerPage)).
		Limit(int(opt.ResultPerPage)).
		All(ctx)
	if err != nil {
		return nil, nil, err
	}
	policies := make([]*biz.AccessPolicy, 0, len(rows))
	for _, row := range rows {
		policies = append(policies, rowToAccessPolicy(row))
	}
	return policies, pagination.BuildPagination(int32(totalCount), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *accessPolicyRepo) GetAccessPolicy(ctx context.Context, tenantID, id string) (*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if strings.EqualFold(strings.TrimSpace(id), virtualDefaultAccessPolicyID) {
		return &biz.AccessPolicy{
			ID:             virtualDefaultAccessPolicyID,
			TenantID:       tid.String(),
			ResourceType:   biz.RBACResourceTypeGlobal,
			PolicyKey:      virtualDefaultAccessPolicyID,
			Name:           virtualDefaultAccessPolicyID,
			Description:    "",
			PermissionKeys: []string{},
			IsBuiltin:      false,
			IsDefault:      true,
			Category:       biz.RBACRoleCategoryGlobalCustom,
		}, nil
	}
	policyID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return nil, errors2.ErrorRBACAccessPolicyNotFound
	}
	row, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.TenantIDEQ(tid), rbacaccesspolicy.IDEQ(policyID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACAccessPolicyNotFound
		}
		return nil, err
	}
	return rowToAccessPolicy(row), nil
}

func (r *accessPolicyRepo) GetAccessPolicyByID(ctx context.Context, id string) (*biz.AccessPolicy, error) {
	policyID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return nil, errors2.ErrorRBACAccessPolicyNotFound
	}
	row, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDEQ(policyID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACAccessPolicyNotFound
		}
		return nil, err
	}
	return rowToAccessPolicy(row), nil
}

func (r *accessPolicyRepo) CreateAccessPolicy(ctx context.Context, policy *biz.AccessPolicy) (*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(policy.TenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	row, err := r.data.EnterpriseClient().RBACAccessPolicy.Create().
		SetTenantID(tid).
		SetResourceType(rbacaccesspolicy.ResourceType(policy.ResourceType)).
		SetPolicyKey(policy.PolicyKey).
		SetName(policy.Name).
		SetDescription(policy.Description).
		SetPermissionKeys(append([]string(nil), policy.PermissionKeys...)).
		SetIsBuiltin(policy.IsBuiltin).
		SetCategory(rbacaccesspolicy.Category(policy.Category)).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	return rowToAccessPolicy(row), nil
}

func (r *accessPolicyRepo) UpdateAccessPolicy(ctx context.Context, policy *biz.AccessPolicy) (*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(policy.TenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	policyID, err := uuid.Parse(strings.TrimSpace(policy.ID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	existing, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.TenantIDEQ(tid), rbacaccesspolicy.IDEQ(policyID)).
		Only(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.data.EnterpriseClient().RBACAccessPolicy.UpdateOneID(existing.ID).
		SetName(policy.Name).
		SetDescription(policy.Description).
		SetPermissionKeys(append([]string(nil), policy.PermissionKeys...)).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	return rowToAccessPolicy(row), nil
}

// DeleteAccessPolicy removes an access policy plus every downstream row
// that references it:
//  1. role/member bindings anchored to per-resource attachments
//  2. role/member bindings anchored to workspace-level attachments
//  3. rbac_resource_access_policies + rbac_workspace_access_policies rows
//  4. the access policy row
func (r *accessPolicyRepo) DeleteAccessPolicy(ctx context.Context, tenantID, id string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	policyID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	// --- per-resource attachments ---
	attachments, err := tx.RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.AccessPolicyIDEQ(policyID),
		).
		All(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if len(attachments) > 0 {
		attachmentIDs := make([]uuid.UUID, 0, len(attachments))
		for _, a := range attachments {
			attachmentIDs = append(attachmentIDs, a.ID)
		}
		if _, err := tx.RBACAccessPolicyRoleBinding.Delete().
			Where(rbacaccesspolicyrolebinding.ResourceAccessPolicyIDIn(attachmentIDs...)).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
		if _, err := tx.RBACAccessPolicyMemberBinding.Delete().
			Where(rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...)).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
		if _, err := tx.RBACResourceAccessPolicy.Delete().
			Where(rbacresourceaccesspolicy.IDIn(attachmentIDs...)).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	// --- workspace-level attachments ---
	wsAttachments, err := tx.RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tid),
			rbacworkspaceaccesspolicy.AccessPolicyIDEQ(policyID),
		).
		All(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if len(wsAttachments) > 0 {
		wsIDs := make([]uuid.UUID, 0, len(wsAttachments))
		for _, a := range wsAttachments {
			wsIDs = append(wsIDs, a.ID)
		}
		if _, err := tx.RBACWorkspaceAccessPolicyRoleBinding.Delete().
			Where(rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDIn(wsIDs...)).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
		if _, err := tx.RBACWorkspaceAccessPolicyMemberBinding.Delete().
			Where(rbacworkspaceaccesspolicymemberbinding.WorkspaceAccessPolicyIDIn(wsIDs...)).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
		if _, err := tx.RBACWorkspaceAccessPolicy.Delete().
			Where(rbacworkspaceaccesspolicy.IDIn(wsIDs...)).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	if _, err := tx.RBACAccessPolicy.Delete().
		Where(rbacaccesspolicy.TenantIDEQ(tid), rbacaccesspolicy.IDEQ(policyID)).
		Exec(ctx); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	return tx.Commit()
}

func (r *accessPolicyRepo) AccessPolicyNameExists(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, name string) (bool, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return false, errors2.ErrorInvalidID
	}
	n, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(
			rbacaccesspolicy.TenantIDEQ(tid),
			rbacaccesspolicy.ResourceTypeEQ(rbacaccesspolicy.ResourceType(resourceType)),
			rbacaccesspolicy.NameEQ(strings.TrimSpace(name)),
		).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// lookupAttachment returns the attachment row for (tenant, resource_type,
// resource_id, access_policy_id) if it exists, or nil when no attachment
// has been created yet.
func (r *accessPolicyRepo) lookupAttachment(ctx context.Context, tenantID uuid.UUID, resourceType biz.RBACResourceType, resourceID, accessPolicyID uuid.UUID) (*enterprise_ent.RBACResourceAccessPolicy, error) {
	row, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tenantID),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(resourceID),
			rbacresourceaccesspolicy.AccessPolicyIDEQ(accessPolicyID),
		).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return row, nil
}

func (r *accessPolicyRepo) upsertAttachment(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID, resourceType biz.RBACResourceType, resourceID, accessPolicyID uuid.UUID, isDefault bool) (*enterprise_ent.RBACResourceAccessPolicy, error) {
	existing, err := client.RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tenantID),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(resourceID),
			rbacresourceaccesspolicy.AccessPolicyIDEQ(accessPolicyID),
		).
		Only(ctx)
	if err == nil {
		return existing, nil
	}
	if !enterprise_ent.IsNotFound(err) {
		return nil, err
	}
	return client.RBACResourceAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacresourceaccesspolicy.ResourceType(resourceType)).
		SetResourceID(resourceID).
		SetAccessPolicyID(accessPolicyID).
		SetIsDefault(isDefault).
		Save(ctx)
}

func (r *accessPolicyRepo) resourceAttachmentExists(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID, resourceType biz.RBACResourceType, resourceID, accessPolicyID uuid.UUID) (bool, error) {
	n, err := client.RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tenantID),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(resourceID),
			rbacresourceaccesspolicy.AccessPolicyIDEQ(accessPolicyID),
		).
		Limit(1).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (r *accessPolicyRepo) workspaceRoleLockDefaults(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID, resourceType biz.RBACResourceType, accessPolicyID uuid.UUID) (map[uuid.UUID]bool, error) {
	attachment, err := client.RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tenantID),
			rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(resourceType)),
			rbacworkspaceaccesspolicy.AccessPolicyIDEQ(accessPolicyID),
		).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	rows, err := client.RBACWorkspaceAccessPolicyRoleBinding.Query().
		Where(rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDEQ(attachment.ID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]bool, len(rows))
	for _, row := range rows {
		result[row.RoleID] = row.IsLocked
	}
	return result, nil
}

func (r *accessPolicyRepo) workspaceMemberLockDefaults(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID, resourceType biz.RBACResourceType, accessPolicyID uuid.UUID) (map[uuid.UUID]bool, error) {
	attachment, err := client.RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tenantID),
			rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(resourceType)),
			rbacworkspaceaccesspolicy.AccessPolicyIDEQ(accessPolicyID),
		).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	rows, err := client.RBACWorkspaceAccessPolicyMemberBinding.Query().
		Where(rbacworkspaceaccesspolicymemberbinding.WorkspaceAccessPolicyIDEQ(attachment.ID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]bool, len(rows))
	for _, row := range rows {
		result[row.AccountID] = row.IsLocked
	}
	return result, nil
}

func parseUUIDSet(values []string) (map[uuid.UUID]struct{}, error) {
	result := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		id, err := uuid.Parse(strings.TrimSpace(value))
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		result[id] = struct{}{}
	}
	return result, nil
}

func parseUUIDList(values []string) ([]uuid.UUID, error) {
	seen := make(map[uuid.UUID]struct{}, len(values))
	result := make([]uuid.UUID, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		id, err := uuid.Parse(value)
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result, nil
}

func syncBindingRows(
	deleteRows func([]uuid.UUID) error,
	createRows func([]uuid.UUID) error,
	current map[uuid.UUID]uuid.UUID,
	desired map[uuid.UUID]struct{},
) error {
	deleteIDs := make([]uuid.UUID, 0)
	for key, rowID := range current {
		if _, ok := desired[key]; !ok {
			deleteIDs = append(deleteIDs, rowID)
		}
	}
	addIDs := make([]uuid.UUID, 0)
	for key := range desired {
		if _, ok := current[key]; !ok {
			addIDs = append(addIDs, key)
		}
	}
	if len(deleteIDs) > 0 {
		if err := deleteRows(deleteIDs); err != nil {
			return err
		}
	}
	if len(addIDs) > 0 {
		if err := createRows(addIDs); err != nil {
			return err
		}
	}
	return nil
}

func (r *accessPolicyRepo) replaceResourceRoleBindingsTx(ctx context.Context, tx *enterprise_ent.Tx, attachmentID uuid.UUID, roleIDs []string, lockDefaults map[uuid.UUID]bool) error {
	desired, err := parseUUIDSet(roleIDs)
	if err != nil {
		return err
	}
	rows, err := tx.RBACAccessPolicyRoleBinding.Query().
		Where(rbacaccesspolicyrolebinding.ResourceAccessPolicyIDEQ(attachmentID)).
		All(ctx)
	if err != nil {
		return err
	}
	current := make(map[uuid.UUID]uuid.UUID, len(rows))
	for _, row := range rows {
		current[row.RoleID] = row.ID
	}
	return syncBindingRows(
		func(deleteIDs []uuid.UUID) error {
			_, err := tx.RBACAccessPolicyRoleBinding.Delete().
				Where(rbacaccesspolicyrolebinding.IDIn(deleteIDs...)).
				Exec(ctx)
			return err
		},
		func(addIDs []uuid.UUID) error {
			builders := make([]*enterprise_ent.RBACAccessPolicyRoleBindingCreate, 0, len(addIDs))
			for _, roleID := range addIDs {
				builder := tx.RBACAccessPolicyRoleBinding.Create().
					SetResourceAccessPolicyID(attachmentID).
					SetRoleID(roleID)
				if locked, ok := lockDefaults[roleID]; ok {
					builder.SetIsLocked(locked)
				}
				builders = append(builders, builder)
			}
			return tx.RBACAccessPolicyRoleBinding.CreateBulk(builders...).Exec(ctx)
		},
		current,
		desired,
	)
}

func (r *accessPolicyRepo) replaceResourceMemberBindingsTx(ctx context.Context, tx *enterprise_ent.Tx, attachmentID uuid.UUID, accountIDs []string, lockDefaults map[uuid.UUID]bool) error {
	desired, err := parseUUIDSet(accountIDs)
	if err != nil {
		return err
	}
	rows, err := tx.RBACAccessPolicyMemberBinding.Query().
		Where(rbacaccesspolicymemberbinding.ResourceAccessPolicyIDEQ(attachmentID)).
		All(ctx)
	if err != nil {
		return err
	}
	current := make(map[uuid.UUID]uuid.UUID, len(rows))
	for _, row := range rows {
		current[row.AccountID] = row.ID
	}
	return syncBindingRows(
		func(deleteIDs []uuid.UUID) error {
			_, err := tx.RBACAccessPolicyMemberBinding.Delete().
				Where(rbacaccesspolicymemberbinding.IDIn(deleteIDs...)).
				Exec(ctx)
			return err
		},
		func(addIDs []uuid.UUID) error {
			builders := make([]*enterprise_ent.RBACAccessPolicyMemberBindingCreate, 0, len(addIDs))
			for _, accountID := range addIDs {
				builder := tx.RBACAccessPolicyMemberBinding.Create().
					SetResourceAccessPolicyID(attachmentID).
					SetAccountID(accountID)
				if locked, ok := lockDefaults[accountID]; ok {
					builder.SetIsLocked(locked)
				}
				builders = append(builders, builder)
			}
			return tx.RBACAccessPolicyMemberBinding.CreateBulk(builders...).Exec(ctx)
		},
		current,
		desired,
	)
}

func (r *accessPolicyRepo) replaceWorkspaceRoleBindingsTx(ctx context.Context, tx *enterprise_ent.Tx, attachmentID uuid.UUID, roleIDs []string) error {
	desired, err := parseUUIDSet(roleIDs)
	if err != nil {
		return err
	}
	rows, err := tx.RBACWorkspaceAccessPolicyRoleBinding.Query().
		Where(rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDEQ(attachmentID)).
		All(ctx)
	if err != nil {
		return err
	}
	current := make(map[uuid.UUID]uuid.UUID, len(rows))
	for _, row := range rows {
		current[row.RoleID] = row.ID
	}
	return syncBindingRows(
		func(deleteIDs []uuid.UUID) error {
			_, err := tx.RBACWorkspaceAccessPolicyRoleBinding.Delete().
				Where(rbacworkspaceaccesspolicyrolebinding.IDIn(deleteIDs...)).
				Exec(ctx)
			return err
		},
		func(addIDs []uuid.UUID) error {
			builders := make([]*enterprise_ent.RBACWorkspaceAccessPolicyRoleBindingCreate, 0, len(addIDs))
			for _, roleID := range addIDs {
				builders = append(builders,
					tx.RBACWorkspaceAccessPolicyRoleBinding.Create().
						SetWorkspaceAccessPolicyID(attachmentID).
						SetRoleID(roleID).
						SetIsLocked(false),
				)
			}
			return tx.RBACWorkspaceAccessPolicyRoleBinding.CreateBulk(builders...).Exec(ctx)
		},
		current,
		desired,
	)
}

func (r *accessPolicyRepo) replaceWorkspaceMemberBindingsTx(ctx context.Context, tx *enterprise_ent.Tx, attachmentID uuid.UUID, accountIDs []string) error {
	desired, err := parseUUIDSet(accountIDs)
	if err != nil {
		return err
	}
	rows, err := tx.RBACWorkspaceAccessPolicyMemberBinding.Query().
		Where(rbacworkspaceaccesspolicymemberbinding.WorkspaceAccessPolicyIDEQ(attachmentID)).
		All(ctx)
	if err != nil {
		return err
	}
	current := make(map[uuid.UUID]uuid.UUID, len(rows))
	for _, row := range rows {
		current[row.AccountID] = row.ID
	}
	return syncBindingRows(
		func(deleteIDs []uuid.UUID) error {
			_, err := tx.RBACWorkspaceAccessPolicyMemberBinding.Delete().
				Where(rbacworkspaceaccesspolicymemberbinding.IDIn(deleteIDs...)).
				Exec(ctx)
			return err
		},
		func(addIDs []uuid.UUID) error {
			builders := make([]*enterprise_ent.RBACWorkspaceAccessPolicyMemberBindingCreate, 0, len(addIDs))
			for _, accountID := range addIDs {
				builders = append(builders,
					tx.RBACWorkspaceAccessPolicyMemberBinding.Create().
						SetWorkspaceAccessPolicyID(attachmentID).
						SetAccountID(accountID).
						SetIsLocked(false),
				)
			}
			return tx.RBACWorkspaceAccessPolicyMemberBinding.CreateBulk(builders...).Exec(ctx)
		},
		current,
		desired,
	)
}

func (r *accessPolicyRepo) ListAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string) ([]*biz.AccessPolicyRoleBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachment, err := r.lookupAttachment(ctx, tid, resourceType, rid, pid)
	if err != nil {
		return nil, err
	}
	if attachment == nil && isDefault {
		attachment = &enterprise_ent.RBACResourceAccessPolicy{
			TenantID:       tid,
			ResourceType:   rbacresourceaccesspolicy.ResourceType(resourceType),
			ResourceID:     rid,
			AccessPolicyID: pid,
			IsDefault:      true,
		}
	}
	if attachment == nil {
		return []*biz.AccessPolicyRoleBinding{}, nil
	}
	rows, err := r.data.EnterpriseClient().RBACAccessPolicyRoleBinding.Query().
		Where(rbacaccesspolicyrolebinding.ResourceAccessPolicyIDEQ(attachment.ID)).
		Order(enterprise_ent.Asc(rbacaccesspolicyrolebinding.FieldRoleID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.AccessPolicyRoleBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, rowToAccessPolicyRoleBinding(row, attachment))
	}
	return result, nil
}

func (r *accessPolicyRepo) ReplaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string, roleIDs []string) ([]*biz.AccessPolicyRoleBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachmentExists, err := r.resourceAttachmentExists(ctx, tx.Client(), tid, resourceType, rid, pid)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	lockDefaults := map[uuid.UUID]bool(nil)
	if !attachmentExists {
		lockDefaults, err = r.workspaceRoleLockDefaults(ctx, tx.Client(), tid, resourceType, pid)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	attachment, err := r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, pid, isDefault)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := r.replaceResourceRoleBindingsTx(ctx, tx, attachment.ID, roleIDs, lockDefaults); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
}

func (r *accessPolicyRepo) ReplaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string, roleIDs, accountIDs []string) (*biz.AccessPolicyBindings, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachmentExists, err := r.resourceAttachmentExists(ctx, tx.Client(), tid, resourceType, rid, pid)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	roleLockDefaults := map[uuid.UUID]bool(nil)
	memberLockDefaults := map[uuid.UUID]bool(nil)
	if !attachmentExists {
		roleLockDefaults, err = r.workspaceRoleLockDefaults(ctx, tx.Client(), tid, resourceType, pid)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
		memberLockDefaults, err = r.workspaceMemberLockDefaults(ctx, tx.Client(), tid, resourceType, pid)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	attachment, err := r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, pid, isDefault)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := r.replaceResourceRoleBindingsTx(ctx, tx, attachment.ID, roleIDs, roleLockDefaults); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := r.replaceResourceMemberBindingsTx(ctx, tx, attachment.ID, accountIDs, memberLockDefaults); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	roleBindings, err := r.ListAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	memberBindings, err := r.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	policy, err := r.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	return &biz.AccessPolicyBindings{
		Policy:         policy,
		RoleBindings:   roleBindings,
		MemberBindings: memberBindings,
	}, nil
}

func (r *accessPolicyRepo) GetAccessPolicyBindingByID(ctx context.Context, bindingID string) (*biz.AccessPolicyBindingLookup, error) {
	bindingID = strings.TrimSpace(bindingID)
	if bindingID == "" {
		return nil, errors2.ErrorInvalidID
	}
	bid, err := uuid.Parse(bindingID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if lookup, err := r.lookupResourceRoleBindingByID(ctx, bid); err != nil {
		return nil, err
	} else if lookup != nil {
		return lookup, nil
	}
	if lookup, err := r.lookupResourceMemberBindingByID(ctx, bid); err != nil {
		return nil, err
	} else if lookup != nil {
		return lookup, nil
	}
	if lookup, err := r.lookupWorkspaceRoleBindingByID(ctx, bid); err != nil {
		return nil, err
	} else if lookup != nil {
		return lookup, nil
	}
	if lookup, err := r.lookupWorkspaceMemberBindingByID(ctx, bid); err != nil {
		return nil, err
	} else if lookup != nil {
		return lookup, nil
	}
	return nil, errors2.ErrorRBACAccessPolicyBindingNotFound
}

func (r *accessPolicyRepo) SetAccessPolicyBindingLockState(ctx context.Context, bindingID string, locked bool) (*biz.AccessPolicyBindingLookup, error) {
	bindingID = strings.TrimSpace(bindingID)
	if bindingID == "" {
		return nil, errors2.ErrorInvalidID
	}
	bid, err := uuid.Parse(bindingID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if updated, err := r.setResourceRoleBindingLockState(ctx, bid, locked); err != nil {
		return nil, err
	} else if updated != nil {
		return updated, nil
	}
	if updated, err := r.setResourceMemberBindingLockState(ctx, bid, locked); err != nil {
		return nil, err
	} else if updated != nil {
		return updated, nil
	}
	if updated, err := r.setWorkspaceRoleBindingLockState(ctx, bid, locked); err != nil {
		return nil, err
	} else if updated != nil {
		return updated, nil
	}
	if updated, err := r.setWorkspaceMemberBindingLockState(ctx, bid, locked); err != nil {
		return nil, err
	} else if updated != nil {
		return updated, nil
	}
	return nil, errors2.ErrorRBACAccessPolicyBindingNotFound
}

func (r *accessPolicyRepo) lookupResourceRoleBindingByID(ctx context.Context, bindingID uuid.UUID) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACAccessPolicyRoleBinding.Query().
		Where(rbacaccesspolicyrolebinding.IDEQ(bindingID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	attachment, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(rbacresourceaccesspolicy.IDEQ(row.ResourceAccessPolicyID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &biz.AccessPolicyBindingLookup{
		ID:             row.ID.String(),
		TenantID:       attachment.TenantID.String(),
		AccessPolicyID: attachment.AccessPolicyID.String(),
		ResourceType:   biz.RBACResourceType(attachment.ResourceType),
		ResourceID:     attachment.ResourceID.String(),
		IsLocked:       row.IsLocked,
	}, nil
}

func (r *accessPolicyRepo) lookupResourceMemberBindingByID(ctx context.Context, bindingID uuid.UUID) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACAccessPolicyMemberBinding.Query().
		Where(rbacaccesspolicymemberbinding.IDEQ(bindingID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	attachment, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(rbacresourceaccesspolicy.IDEQ(row.ResourceAccessPolicyID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &biz.AccessPolicyBindingLookup{
		ID:             row.ID.String(),
		TenantID:       attachment.TenantID.String(),
		AccessPolicyID: attachment.AccessPolicyID.String(),
		ResourceType:   biz.RBACResourceType(attachment.ResourceType),
		ResourceID:     attachment.ResourceID.String(),
		IsLocked:       row.IsLocked,
	}, nil
}

func (r *accessPolicyRepo) lookupWorkspaceRoleBindingByID(ctx context.Context, bindingID uuid.UUID) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyRoleBinding.Query().
		Where(rbacworkspaceaccesspolicyrolebinding.IDEQ(bindingID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	attachment, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(rbacworkspaceaccesspolicy.IDEQ(row.WorkspaceAccessPolicyID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &biz.AccessPolicyBindingLookup{
		ID:             row.ID.String(),
		TenantID:       attachment.TenantID.String(),
		AccessPolicyID: attachment.AccessPolicyID.String(),
		ResourceType:   biz.RBACResourceType(attachment.ResourceType),
		IsLocked:       row.IsLocked,
	}, nil
}

func (r *accessPolicyRepo) lookupWorkspaceMemberBindingByID(ctx context.Context, bindingID uuid.UUID) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyMemberBinding.Query().
		Where(rbacworkspaceaccesspolicymemberbinding.IDEQ(bindingID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	attachment, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(rbacworkspaceaccesspolicy.IDEQ(row.WorkspaceAccessPolicyID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &biz.AccessPolicyBindingLookup{
		ID:             row.ID.String(),
		TenantID:       attachment.TenantID.String(),
		AccessPolicyID: attachment.AccessPolicyID.String(),
		ResourceType:   biz.RBACResourceType(attachment.ResourceType),
		IsLocked:       row.IsLocked,
	}, nil
}

func (r *accessPolicyRepo) setResourceRoleBindingLockState(ctx context.Context, bindingID uuid.UUID, locked bool) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACAccessPolicyRoleBinding.UpdateOneID(bindingID).SetIsLocked(locked).Save(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return r.lookupResourceRoleBindingByID(ctx, row.ID)
}

func (r *accessPolicyRepo) setResourceMemberBindingLockState(ctx context.Context, bindingID uuid.UUID, locked bool) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACAccessPolicyMemberBinding.UpdateOneID(bindingID).SetIsLocked(locked).Save(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return r.lookupResourceMemberBindingByID(ctx, row.ID)
}

func (r *accessPolicyRepo) setWorkspaceRoleBindingLockState(ctx context.Context, bindingID uuid.UUID, locked bool) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyRoleBinding.UpdateOneID(bindingID).SetIsLocked(locked).Save(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return r.lookupWorkspaceRoleBindingByID(ctx, row.ID)
}

func (r *accessPolicyRepo) setWorkspaceMemberBindingLockState(ctx context.Context, bindingID uuid.UUID, locked bool) (*biz.AccessPolicyBindingLookup, error) {
	row, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyMemberBinding.UpdateOneID(bindingID).SetIsLocked(locked).Save(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return r.lookupWorkspaceMemberBindingByID(ctx, row.ID)
}

// ListAccessPoliciesForRolesOnResource returns every (policy, role_id) pair
// for the given roles and (resource_type, resource_id). Used by the
// permission-check path in RBACUsecase.TestPermission.
func (r *accessPolicyRepo) ListAccessPoliciesForRolesOnResource(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, roleIDs []string) ([]*biz.AccessPolicyWithBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if len(roleIDs) == 0 {
		return nil, nil
	}
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return nil, nil
	}
	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	attachmentByID := make(map[uuid.UUID]*enterprise_ent.RBACResourceAccessPolicy, len(attachments))
	for _, a := range attachments {
		attachmentIDs = append(attachmentIDs, a.ID)
		attachmentByID[a.ID] = a
	}
	bindings, err := r.data.EnterpriseClient().RBACAccessPolicyRoleBinding.Query().
		Where(
			rbacaccesspolicyrolebinding.ResourceAccessPolicyIDIn(attachmentIDs...),
			rbacaccesspolicyrolebinding.RoleIDIn(stringSliceToUUIDs(roleIDs)...),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return nil, nil
	}
	policyIDSet := make(map[uuid.UUID]struct{}, len(attachments))
	for _, a := range attachments {
		policyIDSet[a.AccessPolicyID] = struct{}{}
	}
	policyIDs := make([]uuid.UUID, 0, len(policyIDSet))
	for id := range policyIDSet {
		policyIDs = append(policyIDs, id)
	}
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDIn(policyIDs...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	policyByID := make(map[uuid.UUID]*enterprise_ent.RBACAccessPolicy, len(policyRows))
	for _, row := range policyRows {
		policyByID[row.ID] = row
	}
	result := make([]*biz.AccessPolicyWithBinding, 0, len(bindings))
	for _, b := range bindings {
		attachment, ok := attachmentByID[b.ResourceAccessPolicyID]
		if !ok {
			continue
		}
		policyRow, ok := policyByID[attachment.AccessPolicyID]
		if !ok {
			continue
		}
		result = append(result, &biz.AccessPolicyWithBinding{
			Policy:     rowToAccessPolicy(policyRow),
			ResourceID: attachment.ResourceID.String(),
			RoleID:     b.RoleID.String(),
		})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Policy.PolicyKey != result[j].Policy.PolicyKey {
			return result[i].Policy.PolicyKey < result[j].Policy.PolicyKey
		}
		return result[i].RoleID < result[j].RoleID
	})
	return result, nil
}

func (r *accessPolicyRepo) ListAccessPoliciesForRolesOnResources(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceIDs []string, roleIDs []string) ([]*biz.AccessPolicyWithBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rids, err := parseUUIDList(resourceIDs)
	if err != nil {
		return nil, err
	}
	roleUUIDs, err := parseUUIDList(roleIDs)
	if err != nil {
		return nil, err
	}
	if len(rids) == 0 || len(roleUUIDs) == 0 {
		return nil, nil
	}
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDIn(rids...),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return nil, nil
	}
	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	attachmentByID := make(map[uuid.UUID]*enterprise_ent.RBACResourceAccessPolicy, len(attachments))
	policyIDSet := make(map[uuid.UUID]struct{}, len(attachments))
	for _, a := range attachments {
		attachmentIDs = append(attachmentIDs, a.ID)
		attachmentByID[a.ID] = a
		if !a.IsDefault {
			policyIDSet[a.AccessPolicyID] = struct{}{}
		}
	}
	bindings, err := r.data.EnterpriseClient().RBACAccessPolicyRoleBinding.Query().
		Where(
			rbacaccesspolicyrolebinding.ResourceAccessPolicyIDIn(attachmentIDs...),
			rbacaccesspolicyrolebinding.RoleIDIn(roleUUIDs...),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return nil, nil
	}
	policyByID, err := r.accessPoliciesByID(ctx, policyIDSet)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.AccessPolicyWithBinding, 0, len(bindings))
	for _, b := range bindings {
		attachment, ok := attachmentByID[b.ResourceAccessPolicyID]
		if !ok {
			continue
		}
		policy := policyByID[attachment.AccessPolicyID]
		if attachment.IsDefault {
			policy = defaultAccessPolicy(tid.String(), resourceType)
		}
		if policy == nil {
			continue
		}
		result = append(result, &biz.AccessPolicyWithBinding{
			Policy:     policy,
			ResourceID: attachment.ResourceID.String(),
			RoleID:     b.RoleID.String(),
		})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ResourceID != result[j].ResourceID {
			return result[i].ResourceID < result[j].ResourceID
		}
		if result[i].Policy.PolicyKey != result[j].Policy.PolicyKey {
			return result[i].Policy.PolicyKey < result[j].Policy.PolicyKey
		}
		return result[i].RoleID < result[j].RoleID
	})
	return result, nil
}

// --- Member bindings ---

func (r *accessPolicyRepo) ListAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string) ([]*biz.AccessPolicyMemberBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachment, err := r.lookupAttachment(ctx, tid, resourceType, rid, pid)
	if err != nil {
		return nil, err
	}
	if attachment == nil && isDefault {
		attachment = &enterprise_ent.RBACResourceAccessPolicy{
			TenantID:       tid,
			ResourceType:   rbacresourceaccesspolicy.ResourceType(resourceType),
			ResourceID:     rid,
			AccessPolicyID: pid,
			IsDefault:      true,
		}
	}
	if attachment == nil {
		return []*biz.AccessPolicyMemberBinding{}, nil
	}
	rows, err := r.data.EnterpriseClient().RBACAccessPolicyMemberBinding.Query().
		Where(rbacaccesspolicymemberbinding.ResourceAccessPolicyIDEQ(attachment.ID)).
		Order(enterprise_ent.Asc(rbacaccesspolicymemberbinding.FieldAccountID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.AccessPolicyMemberBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, rowToAccessPolicyMemberBinding(row, attachment))
	}
	return result, nil
}

func (r *accessPolicyRepo) CreateAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*biz.AccessPolicyMemberBinding, error) {
	if len(accountIDs) == 0 {
		return r.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
	}
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachmentExists, err := r.resourceAttachmentExists(ctx, tx.Client(), tid, resourceType, rid, pid)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	lockDefaults := map[uuid.UUID]bool(nil)
	if !attachmentExists {
		lockDefaults, err = r.workspaceMemberLockDefaults(ctx, tx.Client(), tid, resourceType, pid)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	attachment, err := r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, pid, isDefault)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	desired, err := parseUUIDSet(accountIDs)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	builders := make([]*enterprise_ent.RBACAccessPolicyMemberBindingCreate, 0, len(desired))
	for accountID := range desired {
		builder := tx.RBACAccessPolicyMemberBinding.Create().
			SetResourceAccessPolicyID(attachment.ID).
			SetAccountID(accountID)
		if locked, ok := lockDefaults[accountID]; ok {
			builder.SetIsLocked(locked)
		}
		builders = append(builders, builder)
	}
	if len(builders) > 0 {
		if err := tx.RBACAccessPolicyMemberBinding.CreateBulk(builders...).
			OnConflictColumns(rbacaccesspolicymemberbinding.FieldResourceAccessPolicyID, rbacaccesspolicymemberbinding.FieldAccountID).
			Ignore().Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
}

func (r *accessPolicyRepo) ReplaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*biz.AccessPolicyMemberBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachmentExists, err := r.resourceAttachmentExists(ctx, tx.Client(), tid, resourceType, rid, pid)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	lockDefaults := map[uuid.UUID]bool(nil)
	if !attachmentExists {
		lockDefaults, err = r.workspaceMemberLockDefaults(ctx, tx.Client(), tid, resourceType, pid)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	attachment, err := r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, pid, isDefault)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := r.replaceResourceMemberBindingsTx(ctx, tx, attachment.ID, accountIDs, lockDefaults); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
}

func (r *accessPolicyRepo) DeleteAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) error {
	if len(accountIDs) == 0 {
		return nil
	}
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	pid, _, err := parseAccessPolicyIDOrDefault(accessPolicyID)
	if err != nil {
		return errors2.ErrorInvalidID
	}
	desired, err := parseUUIDSet(accountIDs)
	if err != nil {
		return err
	}
	attachment, err := r.lookupAttachment(ctx, tid, resourceType, rid, pid)
	if err != nil {
		return err
	}
	if attachment == nil {
		return nil
	}
	accountUUIDs := make([]uuid.UUID, 0, len(desired))
	for accountID := range desired {
		accountUUIDs = append(accountUUIDs, accountID)
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	// Removing the whitelist row below takes the accounts off the resource,
	// so their bindings on every policy of this resource go with it.
	// Otherwise a binding left on another policy resurfaces as an explicit
	// override when the account is re-added (for example by automatic
	// workspace-member inclusion with the default policy).
	attachments, err := tx.Client().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		IDs(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	// Locked bindings (e.g. the resource creator's) are immutable on every
	// replace path; deleting them must be rejected the same way.
	lockedCount, err := tx.Client().RBACAccessPolicyMemberBinding.Query().
		Where(
			rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachments...),
			rbacaccesspolicymemberbinding.AccountIDIn(accountUUIDs...),
			rbacaccesspolicymemberbinding.IsLockedEQ(true),
		).
		Count(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if lockedCount > 0 {
		return rollbackEnterpriseTx(tx, errors2.ErrorRBACAccessPolicyBindingLocked)
	}
	_, err = tx.Client().RBACAccessPolicyMemberBinding.Delete().
		Where(
			rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachments...),
			rbacaccesspolicymemberbinding.AccountIDIn(accountUUIDs...),
		).
		Exec(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if _, err := tx.Client().RBACResourceWhitelistMember.Delete().
		Where(
			rbacresourcewhitelistmember.TenantIDEQ(tid),
			rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistmember.ResourceIDEQ(rid),
			rbacresourcewhitelistmember.AccountIDIn(accountUUIDs...),
		).
		Exec(ctx); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

// ListAccessPoliciesForAccountOnResource returns every access policy the
// given account is directly member-bound to on the specified resource.
func (r *accessPolicyRepo) ListAccessPoliciesForAccountOnResource(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accountID string) ([]*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return nil, nil
	}
	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	attachmentByID := make(map[uuid.UUID]*enterprise_ent.RBACResourceAccessPolicy, len(attachments))
	for _, a := range attachments {
		attachmentIDs = append(attachmentIDs, a.ID)
		attachmentByID[a.ID] = a
	}
	memberRows, err := r.data.EnterpriseClient().RBACAccessPolicyMemberBinding.Query().
		Where(
			rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...),
			rbacaccesspolicymemberbinding.AccountIDEQ(aid),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(memberRows) == 0 {
		return nil, nil
	}
	policyIDSet := make(map[uuid.UUID]struct{}, len(memberRows))
	defaultBound := false
	for _, m := range memberRows {
		if attachment, ok := attachmentByID[m.ResourceAccessPolicyID]; ok {
			if attachment.IsDefault {
				defaultBound = true
				continue
			}
			policyIDSet[attachment.AccessPolicyID] = struct{}{}
		}
	}
	result := make([]*biz.AccessPolicy, 0, len(policyIDSet)+1)
	if defaultBound {
		result = append(result, &biz.AccessPolicy{
			ID:             virtualDefaultAccessPolicyID,
			TenantID:       tid.String(),
			ResourceType:   biz.RBACResourceType(resourceType),
			PolicyKey:      virtualDefaultAccessPolicyID,
			Name:           virtualDefaultAccessPolicyID,
			PermissionKeys: []string{},
			IsBuiltin:      false,
			IsDefault:      true,
			Category:       biz.RBACRoleCategoryGlobalCustom,
		})
	}
	if len(policyIDSet) == 0 {
		return result, nil
	}
	policyIDs := make([]uuid.UUID, 0, len(policyIDSet))
	for id := range policyIDSet {
		policyIDs = append(policyIDs, id)
	}
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDIn(policyIDs...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range policyRows {
		result = append(result, rowToAccessPolicy(row))
	}
	return result, nil
}

func (r *accessPolicyRepo) ListResourceAccessPolicyAccountIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, opt pagination.PageOption) ([]string, *pagination.Pagination, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, nil, errors2.ErrorInvalidID
	}
	opt = pagination.NormalizePageOption(opt, 20)
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		All(ctx)
	if err != nil {
		return nil, nil, err
	}
	admins, err := r.resourceAdminAccountIDs(ctx, tid)
	if err != nil {
		return nil, nil, err
	}
	accountIDs := make([]string, 0, len(admins))
	for _, id := range admins {
		accountIDs = append(accountIDs, id.String())
	}
	if len(attachments) > 0 {
		attachmentIDs := make([]uuid.UUID, 0, len(attachments))
		for _, attachment := range attachments {
			attachmentIDs = append(attachmentIDs, attachment.ID)
		}
		var ids []uuid.UUID
		err = r.data.EnterpriseClient().RBACAccessPolicyMemberBinding.Query().
			Where(rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...)).
			Unique(true).Select(rbacaccesspolicymemberbinding.FieldAccountID).Scan(ctx, &ids)
		if err != nil {
			return nil, nil, err
		}
		for _, id := range ids {
			accountIDs = append(accountIDs, id.String())
		}
	}
	sort.Strings(accountIDs)
	accountIDs = slices.Compact(accountIDs)
	if opt.Reverse {
		slices.Reverse(accountIDs)
	}
	page := pagination.BuildPagination(int32(len(accountIDs)), opt.ResultPerPage, opt.PageNumber)
	start, end := pagination.SliceWindow(opt.PageNumber, opt.ResultPerPage, int64(len(accountIDs)))
	return accountIDs[start:end], page, nil
}

func (r *accessPolicyRepo) ListAccessPoliciesForAccountOnResources(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceIDs []string, accountID string) ([]*biz.AccessPolicyWithBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rids, err := parseUUIDList(resourceIDs)
	if err != nil {
		return nil, err
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if len(rids) == 0 {
		return nil, nil
	}
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDIn(rids...),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return nil, nil
	}
	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	attachmentByID := make(map[uuid.UUID]*enterprise_ent.RBACResourceAccessPolicy, len(attachments))
	policyIDSet := make(map[uuid.UUID]struct{}, len(attachments))
	for _, a := range attachments {
		attachmentIDs = append(attachmentIDs, a.ID)
		attachmentByID[a.ID] = a
		if !a.IsDefault {
			policyIDSet[a.AccessPolicyID] = struct{}{}
		}
	}
	memberRows, err := r.data.EnterpriseClient().RBACAccessPolicyMemberBinding.Query().
		Where(
			rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...),
			rbacaccesspolicymemberbinding.AccountIDEQ(aid),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(memberRows) == 0 {
		return nil, nil
	}
	policyByID, err := r.accessPoliciesByID(ctx, policyIDSet)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.AccessPolicyWithBinding, 0, len(memberRows))
	for _, row := range memberRows {
		attachment, ok := attachmentByID[row.ResourceAccessPolicyID]
		if !ok {
			continue
		}
		policy := policyByID[attachment.AccessPolicyID]
		if attachment.IsDefault {
			policy = defaultAccessPolicy(tid.String(), resourceType)
		}
		if policy == nil {
			continue
		}
		result = append(result, &biz.AccessPolicyWithBinding{
			Policy:     policy,
			ResourceID: attachment.ResourceID.String(),
		})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ResourceID != result[j].ResourceID {
			return result[i].ResourceID < result[j].ResourceID
		}
		return result[i].Policy.PolicyKey < result[j].Policy.PolicyKey
	})
	return result, nil
}

func (r *accessPolicyRepo) ReplaceAccessPolicyIDsForAccountOnResource(
	ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accountID string, accessPolicyIDs []string) ([]*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	accounts, err := r.filterResourceAdminAccounts(ctx, tid, []uuid.UUID{aid})
	if err != nil {
		return nil, err
	}
	if len(accounts) == 0 {
		return r.ListAccessPoliciesForAccountOnResource(ctx, tenantID, resourceType, resourceID, accountID)
	}
	desiredPolicyIDs := make(map[uuid.UUID]struct{})
	desiredDefault := false
	for _, accessPolicyID := range accessPolicyIDs {
		policyID, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
		if err != nil {
			return nil, err
		}
		if isDefault {
			desiredDefault = true
			continue
		}
		desiredPolicyIDs[policyID] = struct{}{}
	}
	if len(desiredPolicyIDs) > 0 {
		policyIDs := make([]uuid.UUID, 0, len(desiredPolicyIDs))
		for policyID := range desiredPolicyIDs {
			policyIDs = append(policyIDs, policyID)
		}
		count, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
			Where(
				rbacaccesspolicy.IDIn(policyIDs...),
				rbacaccesspolicy.TenantIDEQ(tid),
				rbacaccesspolicy.ResourceTypeEQ(rbacaccesspolicy.ResourceType(resourceType)),
			).
			Count(ctx)
		if err != nil {
			return nil, err
		}
		if count != len(desiredPolicyIDs) {
			return nil, errors2.ErrorRBACAccessPolicyNotFound
		}
	}

	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachments, err := tx.Client().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		All(ctx)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	attachmentByPolicyID := make(map[uuid.UUID]*enterprise_ent.RBACResourceAccessPolicy, len(attachments))
	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	for _, attachment := range attachments {
		attachmentByPolicyID[attachment.AccessPolicyID] = attachment
		attachmentIDs = append(attachmentIDs, attachment.ID)
	}

	existingByPolicyID := make(map[uuid.UUID]*enterprise_ent.RBACAccessPolicyMemberBinding)
	var existingDefault *enterprise_ent.RBACAccessPolicyMemberBinding
	if len(attachmentIDs) > 0 {
		rows, err := tx.Client().RBACAccessPolicyMemberBinding.Query().
			Where(
				rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...),
				rbacaccesspolicymemberbinding.AccountIDEQ(aid),
			).
			All(ctx)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
		policyIDByAttachmentID := make(map[uuid.UUID]uuid.UUID, len(attachments))
		for _, attachment := range attachments {
			policyIDByAttachmentID[attachment.ID] = attachment.AccessPolicyID
		}
		for _, row := range rows {
			policyID := policyIDByAttachmentID[row.ResourceAccessPolicyID]
			if row.IsLocked {
				if _, keep := desiredPolicyIDs[policyID]; !keep && !(desiredDefault && policyID == uuid.Nil) {
					return nil, rollbackEnterpriseTx(tx, errors2.ErrorRBACAccessPolicyBindingLocked)
				}
			}
			if policyID == uuid.Nil {
				existingDefault = row
				continue
			}
			existingByPolicyID[policyID] = row
		}
	}

	deleteIDs := make([]uuid.UUID, 0)
	for policyID, row := range existingByPolicyID {
		if _, keep := desiredPolicyIDs[policyID]; !keep {
			deleteIDs = append(deleteIDs, row.ID)
		}
	}
	if len(deleteIDs) > 0 {
		if _, err := tx.Client().RBACAccessPolicyMemberBinding.Delete().
			Where(rbacaccesspolicymemberbinding.IDIn(deleteIDs...)).
			Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	if !desiredDefault && existingDefault != nil {
		if _, err := tx.Client().RBACAccessPolicyMemberBinding.Delete().
			Where(rbacaccesspolicymemberbinding.IDEQ(existingDefault.ID)).
			Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}

	builders := make([]*enterprise_ent.RBACAccessPolicyMemberBindingCreate, 0, len(desiredPolicyIDs))
	for policyID := range desiredPolicyIDs {
		if _, exists := existingByPolicyID[policyID]; exists {
			continue
		}
		attachment := attachmentByPolicyID[policyID]
		if attachment == nil {
			attachment, err = r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, policyID, false)
			if err != nil {
				return nil, rollbackEnterpriseTx(tx, err)
			}
		}
		builders = append(builders, tx.Client().RBACAccessPolicyMemberBinding.Create().
			SetResourceAccessPolicyID(attachment.ID).
			SetAccountID(aid))
	}
	if desiredDefault && existingDefault == nil {
		attachment := attachmentByPolicyID[uuid.Nil]
		if attachment == nil {
			attachment, err = r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, uuid.Nil, true)
			if err != nil {
				return nil, rollbackEnterpriseTx(tx, err)
			}
		}
		builders = append(builders, tx.Client().RBACAccessPolicyMemberBinding.Create().
			SetResourceAccessPolicyID(attachment.ID).
			SetAccountID(aid))
	}
	if len(builders) > 0 {
		if err := tx.Client().RBACAccessPolicyMemberBinding.CreateBulk(builders...).Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	if len(desiredPolicyIDs) > 0 || desiredDefault {
		exists, err := tx.Client().RBACResourceWhitelistMember.Query().
			Where(
				rbacresourcewhitelistmember.TenantIDEQ(tid),
				rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
				rbacresourcewhitelistmember.ResourceIDEQ(rid),
				rbacresourcewhitelistmember.AccountIDEQ(aid),
			).
			Exist(ctx)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
		if !exists {
			if _, err := tx.Client().RBACResourceWhitelistMember.Create().
				SetTenantID(tid).
				SetResourceType(string(resourceType)).
				SetResourceID(rid).
				SetAccountID(aid).
				Save(ctx); err != nil {
				return nil, rollbackEnterpriseTx(tx, err)
			}
		}
	} else {
		if _, err := tx.Client().RBACResourceWhitelistMember.Delete().
			Where(
				rbacresourcewhitelistmember.TenantIDEQ(tid),
				rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
				rbacresourcewhitelistmember.ResourceIDEQ(rid),
				rbacresourcewhitelistmember.AccountIDEQ(aid),
			).
			Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListAccessPoliciesForAccountOnResource(ctx, tenantID, resourceType, resourceID, accountID)
}

func (r *accessPolicyRepo) ReplaceAccessPolicyIDsForAccountsOnResource(
	ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, accountIDs, accessPolicyIDs []string) ([]*biz.ResourceUserAccessPolicies, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	accountUUIDs := make([]uuid.UUID, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		aid, err := uuid.Parse(strings.TrimSpace(accountID))
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		accountUUIDs = append(accountUUIDs, aid)
	}
	if len(accountUUIDs) == 0 {
		return nil, errors2.ErrorInvalidID
	}

	accountUUIDs, err = r.filterResourceAdminAccounts(ctx, tid, accountUUIDs)
	if err != nil {
		return nil, err
	}
	if len(accountUUIDs) == 0 {
		return []*biz.ResourceUserAccessPolicies{}, nil
	}
	desiredPolicyIDs := make(map[uuid.UUID]struct{})
	desiredPolicyOrder := make([]uuid.UUID, 0, len(accessPolicyIDs))
	desiredDefault := false
	for _, accessPolicyID := range accessPolicyIDs {
		policyID, isDefault, err := parseAccessPolicyIDOrDefault(accessPolicyID)
		if err != nil {
			return nil, err
		}
		if isDefault {
			desiredDefault = true
			continue
		}
		if _, exists := desiredPolicyIDs[policyID]; exists {
			continue
		}
		desiredPolicyIDs[policyID] = struct{}{}
		desiredPolicyOrder = append(desiredPolicyOrder, policyID)
	}
	policiesByID := make(map[uuid.UUID]*biz.AccessPolicy, len(desiredPolicyIDs))
	if len(desiredPolicyIDs) > 0 {
		policyIDs := make([]uuid.UUID, 0, len(desiredPolicyIDs))
		for policyID := range desiredPolicyIDs {
			policyIDs = append(policyIDs, policyID)
		}
		policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
			Where(
				rbacaccesspolicy.IDIn(policyIDs...),
				rbacaccesspolicy.TenantIDEQ(tid),
				rbacaccesspolicy.ResourceTypeEQ(rbacaccesspolicy.ResourceType(resourceType)),
			).
			All(ctx)
		if err != nil {
			return nil, err
		}
		if len(policyRows) != len(desiredPolicyIDs) {
			return nil, errors2.ErrorRBACAccessPolicyNotFound
		}
		for _, row := range policyRows {
			policiesByID[row.ID] = rowToAccessPolicy(row)
		}
	}

	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachments, err := tx.Client().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		All(ctx)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	isFreshResource := len(attachments) == 0
	attachmentByPolicyID := make(map[uuid.UUID]*enterprise_ent.RBACResourceAccessPolicy, len(attachments)+len(desiredPolicyIDs)+1)
	for _, attachment := range attachments {
		attachmentByPolicyID[attachment.AccessPolicyID] = attachment
	}
	for _, policyID := range desiredPolicyOrder {
		if attachmentByPolicyID[policyID] != nil {
			continue
		}
		attachment, err := r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, policyID, false)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
		attachmentByPolicyID[policyID] = attachment
		attachments = append(attachments, attachment)
	}
	if desiredDefault && attachmentByPolicyID[uuid.Nil] == nil {
		attachment, err := r.upsertAttachment(ctx, tx.Client(), tid, resourceType, rid, uuid.Nil, true)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
		attachmentByPolicyID[uuid.Nil] = attachment
		attachments = append(attachments, attachment)
	}

	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	policyIDByAttachmentID := make(map[uuid.UUID]uuid.UUID, len(attachments))
	for _, attachment := range attachments {
		attachmentIDs = append(attachmentIDs, attachment.ID)
		policyIDByAttachmentID[attachment.ID] = attachment.AccessPolicyID
	}
	desiredAttachmentIDs := make([]uuid.UUID, 0, len(desiredPolicyIDs)+1)
	desiredAttachmentIDSet := make(map[uuid.UUID]struct{}, len(desiredPolicyIDs)+1)
	for _, policyID := range desiredPolicyOrder {
		attachment := attachmentByPolicyID[policyID]
		desiredAttachmentIDs = append(desiredAttachmentIDs, attachment.ID)
		desiredAttachmentIDSet[attachment.ID] = struct{}{}
	}
	if desiredDefault {
		attachment := attachmentByPolicyID[uuid.Nil]
		desiredAttachmentIDs = append(desiredAttachmentIDs, attachment.ID)
		desiredAttachmentIDSet[attachment.ID] = struct{}{}
	}

	existingDesired := make(map[uuid.UUID]map[uuid.UUID]struct{}, len(accountUUIDs))
	if !isFreshResource && len(attachmentIDs) > 0 {
		rows, err := tx.Client().RBACAccessPolicyMemberBinding.Query().
			Where(
				rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...),
				rbacaccesspolicymemberbinding.AccountIDIn(accountUUIDs...),
			).
			All(ctx)
		if err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
		deleteIDs := make([]uuid.UUID, 0, len(rows))
		for _, row := range rows {
			_, keep := desiredAttachmentIDSet[row.ResourceAccessPolicyID]
			if row.IsLocked && !keep {
				return nil, rollbackEnterpriseTx(tx, errors2.ErrorRBACAccessPolicyBindingLocked)
			}
			if keep {
				if existingDesired[row.AccountID] == nil {
					existingDesired[row.AccountID] = make(map[uuid.UUID]struct{})
				}
				existingDesired[row.AccountID][row.ResourceAccessPolicyID] = struct{}{}
				continue
			}
			if _, ok := policyIDByAttachmentID[row.ResourceAccessPolicyID]; ok {
				deleteIDs = append(deleteIDs, row.ID)
			}
		}
		if len(deleteIDs) > 0 {
			if _, err := tx.Client().RBACAccessPolicyMemberBinding.Delete().
				Where(rbacaccesspolicymemberbinding.IDIn(deleteIDs...)).
				Exec(ctx); err != nil {
				return nil, rollbackEnterpriseTx(tx, err)
			}
		}
	}

	builders := make([]*enterprise_ent.RBACAccessPolicyMemberBindingCreate, 0, len(accountUUIDs)*len(desiredAttachmentIDs))
	for _, accountID := range accountUUIDs {
		for _, attachmentID := range desiredAttachmentIDs {
			if existingDesired[accountID] != nil {
				if _, exists := existingDesired[accountID][attachmentID]; exists {
					continue
				}
			}
			builders = append(builders, tx.Client().RBACAccessPolicyMemberBinding.Create().
				SetResourceAccessPolicyID(attachmentID).
				SetAccountID(accountID))
		}
	}
	if len(builders) > 0 {
		if err := tx.Client().RBACAccessPolicyMemberBinding.CreateBulk(builders...).
			OnConflictColumns(rbacaccesspolicymemberbinding.FieldResourceAccessPolicyID, rbacaccesspolicymemberbinding.FieldAccountID).
			Ignore().
			Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}

	if len(desiredAttachmentIDs) > 0 {
		whitelistBuilders := make([]*enterprise_ent.RBACResourceWhitelistMemberCreate, 0, len(accountUUIDs))
		for _, accountID := range accountUUIDs {
			whitelistBuilders = append(whitelistBuilders, tx.Client().RBACResourceWhitelistMember.Create().
				SetTenantID(tid).
				SetResourceType(string(resourceType)).
				SetResourceID(rid).
				SetAccountID(accountID))
		}
		if err := tx.Client().RBACResourceWhitelistMember.CreateBulk(whitelistBuilders...).
			OnConflictColumns(
				rbacresourcewhitelistmember.FieldTenantID,
				rbacresourcewhitelistmember.FieldResourceType,
				rbacresourcewhitelistmember.FieldResourceID,
				rbacresourcewhitelistmember.FieldAccountID,
			).
			Ignore().
			Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	} else {
		if _, err := tx.Client().RBACResourceWhitelistMember.Delete().
			Where(
				rbacresourcewhitelistmember.TenantIDEQ(tid),
				rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
				rbacresourcewhitelistmember.ResourceIDEQ(rid),
				rbacresourcewhitelistmember.AccountIDIn(accountUUIDs...),
			).
			Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	policies := make([]*biz.AccessPolicy, 0, len(desiredPolicyIDs)+1)
	if desiredDefault {
		policies = append(policies, &biz.AccessPolicy{
			ID:             virtualDefaultAccessPolicyID,
			TenantID:       tid.String(),
			ResourceType:   biz.RBACResourceType(resourceType),
			PolicyKey:      virtualDefaultAccessPolicyID,
			Name:           virtualDefaultAccessPolicyID,
			PermissionKeys: []string{},
			IsBuiltin:      false,
			IsDefault:      true,
			Category:       biz.RBACRoleCategoryGlobalCustom,
		})
	}
	for _, policyID := range desiredPolicyOrder {
		if policy := policiesByID[policyID]; policy != nil {
			policies = append(policies, policy)
		}
	}
	result := make([]*biz.ResourceUserAccessPolicies, 0, len(accountUUIDs))
	for _, accountID := range accountUUIDs {
		result = append(result, &biz.ResourceUserAccessPolicies{
			Account:        &biz.RBACAccount{ID: accountID.String()},
			AccessPolicies: append([]*biz.AccessPolicy(nil), policies...),
		})
	}
	return result, nil
}

func (r *accessPolicyRepo) ListResourceWhitelistAccountIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) ([]string, error) {
	tid, rid, err := parseResourceWhitelistIDs(tenantID, resourceID)
	if err != nil {
		return nil, err
	}
	rows, err := r.data.EnterpriseClient().RBACResourceWhitelistMember.Query().
		Where(
			rbacresourcewhitelistmember.TenantIDEQ(tid),
			rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistmember.ResourceIDEQ(rid),
		).
		Order(enterprise_ent.Asc(rbacresourcewhitelistmember.FieldAccountID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	accountIDs := make([]string, 0, len(rows))
	for _, row := range rows {
		accountIDs = append(accountIDs, row.AccountID.String())
	}
	return accountIDs, nil
}

func (r *accessPolicyRepo) GetResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) (*biz.ResourceWhitelistConfig, error) {
	tid, rid, err := parseResourceWhitelistIDs(tenantID, resourceID)
	if err != nil {
		return nil, err
	}
	config, err := r.getResourceWhitelistScopeConfig(ctx, tid, resourceType, rid)
	if err != nil {
		return nil, err
	}
	accountIDs, err := r.ListResourceWhitelistAccountIDs(ctx, tenantID, resourceType, resourceID)
	if err != nil {
		return nil, err
	}
	admins, err := r.resourceAdminAccountIDs(ctx, tid)
	if err != nil {
		return nil, err
	}
	locked := make([]string, 0, len(admins))
	for _, id := range admins {
		locked = append(locked, id.String())
		accountIDs = append(accountIDs, id.String())
	}
	sort.Strings(accountIDs)
	accountIDs = slices.Compact(accountIDs)
	sort.Strings(locked)
	return &biz.ResourceWhitelistConfig{
		LockedAccountIDs:                 locked,
		Scope:                            config.Scope,
		AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
		AccountIDs:                       accountIDs,
	}, nil
}

func (r *accessPolicyRepo) ReplaceResourceWhitelistScope(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, scope string) error {
	tid, rid, err := parseResourceWhitelistIDs(tenantID, resourceID)
	if err != nil {
		return err
	}
	scope, err = normalizeResourceWhitelistScope(scope)
	if err != nil {
		return err
	}
	return r.replaceResourceWhitelistScopeAndClear(ctx, tid, resourceType, rid, resourceWhitelistScopeConfig{
		Scope:                            scope,
		AutomaticIncludeWorkspaceMembers: scope == "all",
	})
}

func (r *accessPolicyRepo) ReplaceResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, automaticIncludeWorkspaceMembers bool) error {
	tid, rid, err := parseResourceWhitelistIDs(tenantID, resourceID)
	if err != nil {
		return err
	}
	scope := "specific"
	if automaticIncludeWorkspaceMembers {
		scope = "all"
	}
	return r.replaceResourceWhitelistConfig(ctx, tid, resourceType, rid, resourceWhitelistScopeConfig{
		Scope:                            scope,
		AutomaticIncludeWorkspaceMembers: automaticIncludeWorkspaceMembers,
	})
}

func (r *accessPolicyRepo) ReplaceResourceWhitelistMembers(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, accountIDs []string) error {
	tid, rid, err := parseResourceWhitelistIDs(tenantID, resourceID)
	if err != nil {
		return err
	}
	desired, err := parseUUIDSet(accountIDs)
	if err != nil {
		return err
	}

	admins, err := r.resourceAdminAccountIDs(ctx, tid)
	if err != nil {
		return err
	}
	for _, id := range admins {
		delete(desired, id)
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	currentRows, err := tx.Client().RBACResourceWhitelistMember.Query().
		Where(
			rbacresourcewhitelistmember.TenantIDEQ(tid),
			rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistmember.ResourceIDEQ(rid),
		).
		All(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}

	current := make(map[uuid.UUID]struct{}, len(currentRows))
	removed := make([]uuid.UUID, 0)
	for _, row := range currentRows {
		current[row.AccountID] = struct{}{}
		// Preserve independently granted access, but never persist implicit members.
		if slices.Contains(admins, row.AccountID) {
			continue
		}
		if _, keep := desired[row.AccountID]; !keep {
			removed = append(removed, row.AccountID)
		}
	}

	if len(removed) > 0 {
		attachmentIDs, err := tx.Client().RBACResourceAccessPolicy.Query().
			Where(
				rbacresourceaccesspolicy.TenantIDEQ(tid),
				rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
				rbacresourceaccesspolicy.ResourceIDEQ(rid),
			).
			IDs(ctx)
		if err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
		if len(attachmentIDs) > 0 {
			if _, err := tx.Client().RBACAccessPolicyMemberBinding.Delete().
				Where(
					rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...),
					rbacaccesspolicymemberbinding.AccountIDIn(removed...),
				).
				Exec(ctx); err != nil {
				return rollbackEnterpriseTx(tx, err)
			}
		}
		if _, err := tx.Client().RBACResourceWhitelistMember.Delete().
			Where(
				rbacresourcewhitelistmember.TenantIDEQ(tid),
				rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
				rbacresourcewhitelistmember.ResourceIDEQ(rid),
				rbacresourcewhitelistmember.AccountIDIn(removed...),
			).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}

	builders := make([]*enterprise_ent.RBACResourceWhitelistMemberCreate, 0, len(desired))
	for accountID := range desired {
		if _, exists := current[accountID]; exists {
			continue
		}
		builders = append(builders, tx.Client().RBACResourceWhitelistMember.Create().
			SetTenantID(tid).
			SetResourceType(string(resourceType)).
			SetResourceID(rid).
			SetAccountID(accountID))
	}
	if len(builders) > 0 {
		if err := tx.Client().RBACResourceWhitelistMember.CreateBulk(builders...).
			OnConflictColumns(
				rbacresourcewhitelistmember.FieldTenantID,
				rbacresourcewhitelistmember.FieldResourceType,
				rbacresourcewhitelistmember.FieldResourceID,
				rbacresourcewhitelistmember.FieldAccountID,
			).
			Ignore().
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (r *accessPolicyRepo) replaceResourceWhitelistConfig(ctx context.Context, tenantID uuid.UUID, resourceType biz.RBACResourceType, resourceID uuid.UUID, config resourceWhitelistScopeConfig) error {
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	if err := r.replaceResourceWhitelistScopeTx(ctx, tx.Client(), tenantID, resourceType, resourceID, config); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (r *accessPolicyRepo) replaceResourceWhitelistScopeAndClear(ctx context.Context, tenantID uuid.UUID, resourceType biz.RBACResourceType, resourceID uuid.UUID, config resourceWhitelistScopeConfig) error {
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	if err := r.replaceResourceWhitelistScopeTx(ctx, tx.Client(), tenantID, resourceType, resourceID, config); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	attachmentIDs, err := tx.Client().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tenantID),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(resourceID),
		).
		IDs(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if len(attachmentIDs) > 0 {
		if _, err := tx.Client().RBACAccessPolicyMemberBinding.Delete().
			Where(rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(attachmentIDs...)).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	_, err = tx.Client().RBACResourceWhitelistMember.Delete().
		Where(
			rbacresourcewhitelistmember.TenantIDEQ(tenantID),
			rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistmember.ResourceIDEQ(resourceID),
		).
		Exec(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (r *accessPolicyRepo) IsAccountInResourceWhitelist(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accountID string) (bool, error) {
	tid, rid, err := parseResourceWhitelistIDs(tenantID, resourceID)
	if err != nil {
		return false, err
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return false, errors2.ErrorInvalidID
	}
	admins, err := r.resourceAdminAccountIDs(ctx, tid)
	if err != nil {
		return false, err
	}
	if slices.Contains(admins, aid) {
		return true, nil
	}
	return r.data.EnterpriseClient().RBACResourceWhitelistMember.Query().
		Where(
			rbacresourcewhitelistmember.TenantIDEQ(tid),
			rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistmember.ResourceIDEQ(rid),
			rbacresourcewhitelistmember.AccountIDEQ(aid),
		).
		Exist(ctx)
}

func (r *accessPolicyRepo) ListResourceWhitelistResourceIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accountID string) ([]string, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rows, err := r.data.EnterpriseClient().RBACResourceWhitelistMember.Query().
		Where(
			rbacresourcewhitelistmember.TenantIDEQ(tid),
			rbacresourcewhitelistmember.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistmember.AccountIDEQ(aid),
		).
		Order(enterprise_ent.Asc(rbacresourcewhitelistmember.FieldResourceID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	resourceIDs := make([]string, 0, len(rows))
	for _, row := range rows {
		resourceIDs = append(resourceIDs, row.ResourceID.String())
	}
	return dedupeAndSortStrings(resourceIDs), nil
}

func dedupeAndSortStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func parseResourceWhitelistIDs(tenantID, resourceID string) (uuid.UUID, uuid.UUID, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return uuid.Nil, uuid.Nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return uuid.Nil, uuid.Nil, errors2.ErrorInvalidID
	}
	return tid, rid, nil
}

func parseAccessPolicyIDOrDefault(id string) (uuid.UUID, bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return uuid.Nil, false, errors2.ErrorInvalidID
	}
	if strings.EqualFold(id, virtualDefaultAccessPolicyID) {
		return uuid.Nil, true, nil
	}
	policyID, err := uuid.Parse(id)
	if err != nil {
		return uuid.Nil, false, errors2.ErrorInvalidID
	}
	return policyID, false, nil
}

func accessPolicyIDString(attachment *enterprise_ent.RBACResourceAccessPolicy) string {
	if attachment != nil && attachment.IsDefault {
		return virtualDefaultAccessPolicyID
	}
	if attachment == nil {
		return ""
	}
	return attachment.AccessPolicyID.String()
}

func normalizeResourceWhitelistScope(scope string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "", "specific":
		return "specific", nil
	case "all":
		return "all", nil
	case "only_me":
		return "only_me", nil
	default:
		return "", errors2.ErrorInvalidArgument
	}
}

func (r *accessPolicyRepo) ListConfiguredResourceWhitelistIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceIDs []string) ([]string, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rids := make([]uuid.UUID, 0, len(resourceIDs))
	for _, resourceID := range resourceIDs {
		rid, err := uuid.Parse(strings.TrimSpace(resourceID))
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		rids = append(rids, rid)
	}
	if len(rids) == 0 {
		return []string{}, nil
	}
	rows, err := r.data.EnterpriseClient().RBACResourceWhitelistScope.Query().
		Where(
			rbacresourcewhitelistscope.TenantIDEQ(tid),
			rbacresourcewhitelistscope.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistscope.ResourceIDIn(rids...),
		).
		Order(enterprise_ent.Asc(rbacresourcewhitelistscope.FieldResourceID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	configured := make([]string, 0, len(rows))
	for _, row := range rows {
		configured = append(configured, row.ResourceID.String())
	}
	return configured, nil
}

type resourceWhitelistScopeConfig struct {
	Scope                            string
	AutomaticIncludeWorkspaceMembers bool
}

func (r *accessPolicyRepo) getResourceWhitelistScopeConfig(ctx context.Context, tenantID uuid.UUID, resourceType biz.RBACResourceType, resourceID uuid.UUID) (resourceWhitelistScopeConfig, error) {
	row, err := r.data.EnterpriseClient().RBACResourceWhitelistScope.Query().
		Where(
			rbacresourcewhitelistscope.TenantIDEQ(tenantID),
			rbacresourcewhitelistscope.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistscope.ResourceIDEQ(resourceID),
		).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			if resourceType == biz.RBACResourceTypeAgent {
				return resourceWhitelistScopeConfig{Scope: "all", AutomaticIncludeWorkspaceMembers: true}, nil
			}
			return resourceWhitelistScopeConfig{Scope: "specific"}, nil
		}
		return resourceWhitelistScopeConfig{}, err
	}
	return resourceWhitelistScopeConfig{
		Scope:                            string(row.Scope),
		AutomaticIncludeWorkspaceMembers: row.AutomaticIncludeWorkspaceMembers,
	}, nil
}

func (r *accessPolicyRepo) replaceResourceWhitelistScopeTx(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID, resourceType biz.RBACResourceType, resourceID uuid.UUID, config resourceWhitelistScopeConfig) error {
	row, err := client.RBACResourceWhitelistScope.Query().
		Where(
			rbacresourcewhitelistscope.TenantIDEQ(tenantID),
			rbacresourcewhitelistscope.ResourceTypeEQ(string(resourceType)),
			rbacresourcewhitelistscope.ResourceIDEQ(resourceID),
		).
		Only(ctx)
	if err != nil {
		if !enterprise_ent.IsNotFound(err) {
			return err
		}
		_, err = client.RBACResourceWhitelistScope.Create().
			SetTenantID(tenantID).
			SetResourceType(string(resourceType)).
			SetResourceID(resourceID).
			SetScope(rbacresourcewhitelistscope.Scope(config.Scope)).
			SetAutomaticIncludeWorkspaceMembers(config.AutomaticIncludeWorkspaceMembers).
			Save(ctx)
		return err
	}
	_, err = row.Update().
		SetScope(rbacresourcewhitelistscope.Scope(config.Scope)).
		SetAutomaticIncludeWorkspaceMembers(config.AutomaticIncludeWorkspaceMembers).
		Save(ctx)
	return err
}

// DeleteRoleBindingsByRoleID is invoked by RBACRepo.DeleteRole so that
// removing a workspace role also prunes any role bindings it appears in.
// Scoping to the tenant is enforced by joining through the attachment
// table (role bindings themselves don't carry tenant_id).
func (r *accessPolicyRepo) DeleteRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	roleID = strings.TrimSpace(roleID)
	if roleID == "" {
		return errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(roleID)
	if err != nil {
		return errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(rbacresourceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return err
	}
	if len(attachments) == 0 {
		return nil
	}
	_, err = r.data.EnterpriseClient().RBACAccessPolicyRoleBinding.Delete().
		Where(
			rbacaccesspolicyrolebinding.ResourceAccessPolicyIDIn(attachments...),
			rbacaccesspolicyrolebinding.RoleIDEQ(rid),
		).
		Exec(ctx)
	return err
}

func rowToAccessPolicy(row *enterprise_ent.RBACAccessPolicy) *biz.AccessPolicy {
	return &biz.AccessPolicy{
		ID:             row.ID.String(),
		TenantID:       row.TenantID.String(),
		ResourceType:   biz.RBACResourceType(row.ResourceType),
		PolicyKey:      row.PolicyKey,
		Name:           row.Name,
		Description:    row.Description,
		PermissionKeys: append([]string(nil), row.PermissionKeys...),
		IsBuiltin:      row.IsBuiltin,
		Category:       biz.RBACRoleCategory(row.Category),
		CreatedAt:      row.CreatedAt,
		UpdatedAt:      row.UpdatedAt,
	}
}

func defaultAccessPolicy(tenantID string, resourceType biz.RBACResourceType) *biz.AccessPolicy {
	return &biz.AccessPolicy{
		ID:             virtualDefaultAccessPolicyID,
		TenantID:       tenantID,
		ResourceType:   resourceType,
		PolicyKey:      virtualDefaultAccessPolicyID,
		Name:           virtualDefaultAccessPolicyID,
		PermissionKeys: []string{},
		IsBuiltin:      false,
		IsDefault:      true,
		Category:       biz.RBACRoleCategoryGlobalCustom,
	}
}

func (r *accessPolicyRepo) accessPoliciesByID(ctx context.Context, policyIDSet map[uuid.UUID]struct{}) (map[uuid.UUID]*biz.AccessPolicy, error) {
	policyIDs := make([]uuid.UUID, 0, len(policyIDSet))
	for id := range policyIDSet {
		policyIDs = append(policyIDs, id)
	}
	if len(policyIDs) == 0 {
		return map[uuid.UUID]*biz.AccessPolicy{}, nil
	}
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDIn(policyIDs...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	policyByID := make(map[uuid.UUID]*biz.AccessPolicy, len(policyRows))
	for _, row := range policyRows {
		policyByID[row.ID] = rowToAccessPolicy(row)
	}
	return policyByID, nil
}

func rowToAccessPolicyRoleBinding(row *enterprise_ent.RBACAccessPolicyRoleBinding, attachment *enterprise_ent.RBACResourceAccessPolicy) *biz.AccessPolicyRoleBinding {
	binding := &biz.AccessPolicyRoleBinding{
		ID:        row.ID.String(),
		RoleID:    row.RoleID.String(),
		IsLocked:  row.IsLocked,
		CreatedAt: row.CreatedAt,
	}
	if attachment != nil {
		binding.TenantID = attachment.TenantID.String()
		binding.AccessPolicyID = accessPolicyIDString(attachment)
		binding.ResourceType = biz.RBACResourceType(attachment.ResourceType)
		binding.ResourceID = attachment.ResourceID.String()
	}
	return binding
}

func rowToAccessPolicyMemberBinding(row *enterprise_ent.RBACAccessPolicyMemberBinding, attachment *enterprise_ent.RBACResourceAccessPolicy) *biz.AccessPolicyMemberBinding {
	binding := &biz.AccessPolicyMemberBinding{
		ID:        row.ID.String(),
		AccountID: row.AccountID.String(),
		IsLocked:  row.IsLocked,
		CreatedAt: row.CreatedAt,
	}
	if attachment != nil {
		binding.TenantID = attachment.TenantID.String()
		binding.AccessPolicyID = accessPolicyIDString(attachment)
		binding.ResourceType = biz.RBACResourceType(attachment.ResourceType)
		binding.ResourceID = attachment.ResourceID.String()
	}
	return binding
}

// --- Workspace-level (tenant-wide default) Access Rules ---
//
// Attachments for workspace-level access rules live in
// rbac_workspace_access_policies. Unlike the per-resource attachment
// table, each row is scoped only by (tenant_id, resource_type,
// access_policy_id) — there is no per-resource binding. Role and member
// bindings reference the attachment id, exactly as the per-resource
// variants do.

func (r *accessPolicyRepo) lookupWorkspaceAttachment(ctx context.Context, tenantID uuid.UUID, resourceType biz.RBACResourceType, accessPolicyID uuid.UUID) (*enterprise_ent.RBACWorkspaceAccessPolicy, error) {
	row, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tenantID),
			rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(resourceType)),
			rbacworkspaceaccesspolicy.AccessPolicyIDEQ(accessPolicyID),
		).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return row, nil
}

func (r *accessPolicyRepo) upsertWorkspaceAttachment(ctx context.Context, client *enterprise_ent.Client, tenantID uuid.UUID, resourceType biz.RBACResourceType, accessPolicyID uuid.UUID) (*enterprise_ent.RBACWorkspaceAccessPolicy, error) {
	existing, err := client.RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tenantID),
			rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(resourceType)),
			rbacworkspaceaccesspolicy.AccessPolicyIDEQ(accessPolicyID),
		).
		Only(ctx)
	if err == nil {
		return existing, nil
	}
	if !enterprise_ent.IsNotFound(err) {
		return nil, err
	}
	return client.RBACWorkspaceAccessPolicy.Create().
		SetTenantID(tenantID).
		SetResourceType(rbacworkspaceaccesspolicy.ResourceType(resourceType)).
		SetAccessPolicyID(accessPolicyID).
		Save(ctx)
}

func (r *accessPolicyRepo) ListWorkspaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accessPolicyID string) ([]*biz.AccessPolicyRoleBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, err := uuid.Parse(strings.TrimSpace(accessPolicyID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachment, err := r.lookupWorkspaceAttachment(ctx, tid, resourceType, pid)
	if err != nil {
		return nil, err
	}
	if attachment == nil {
		return []*biz.AccessPolicyRoleBinding{}, nil
	}
	rows, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyRoleBinding.Query().
		Where(rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDEQ(attachment.ID)).
		Order(enterprise_ent.Asc(rbacworkspaceaccesspolicyrolebinding.FieldRoleID)).
		All(ctx)
	if err != nil {
		return nil, err
	}

	roleIDs := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		roleIDs = append(roleIDs, row.RoleID)
	}

	ownerTemplateID := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner)
	roleTagMap := make(map[string]biz.RBACRoleTag)
	if len(roleIDs) > 0 {
		roles, err := r.data.EnterpriseClient().RBACRole.Query().
			Where(rbacrole.IDIn(roleIDs...)).
			All(ctx)
		if err != nil {
			return nil, err
		}
		for _, role := range roles {
			if role.RoleTemplateID != nil && *role.RoleTemplateID == ownerTemplateID {
				roleTagMap[role.ID.String()] = biz.RBACRoleTagWorkspaceOwner
			}
		}
	}

	result := make([]*biz.AccessPolicyRoleBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, rowToWorkspaceAccessPolicyRoleBinding(row, attachment, roleTagMap))
	}
	return result, nil
}

func (r *accessPolicyRepo) ReplaceWorkspaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accessPolicyID string, roleIDs []string) ([]*biz.AccessPolicyRoleBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, err := uuid.Parse(strings.TrimSpace(accessPolicyID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachment, err := r.upsertWorkspaceAttachment(ctx, tx.Client(), tid, resourceType, pid)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if _, err := tx.RBACWorkspaceAccessPolicyRoleBinding.Delete().
		Where(rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDEQ(attachment.ID)).
		Exec(ctx); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if len(roleIDs) > 0 {
		builders := make([]*enterprise_ent.RBACWorkspaceAccessPolicyRoleBindingCreate, 0, len(roleIDs))
		for _, roleID := range roleIDs {
			rid, err := uuid.Parse(strings.TrimSpace(roleID))
			if err != nil {
				return nil, rollbackEnterpriseTx(tx, err)
			}
			builders = append(builders,
				tx.RBACWorkspaceAccessPolicyRoleBinding.Create().
					SetWorkspaceAccessPolicyID(attachment.ID).
					SetRoleID(rid),
			)
		}
		if err := tx.RBACWorkspaceAccessPolicyRoleBinding.CreateBulk(builders...).Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, accessPolicyID)
}

// ListAccessPoliciesOnResource returns every access policy attached to the
// given resource, regardless of whether any role/member bindings are present.
func (r *accessPolicyRepo) ListAccessPoliciesOnResource(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) ([]*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return []*biz.AccessPolicy{}, nil
	}
	policyIDSet := make(map[uuid.UUID]struct{}, len(attachments))
	defaultAttached := false
	for _, a := range attachments {
		if a.IsDefault {
			defaultAttached = true
			continue
		}
		policyIDSet[a.AccessPolicyID] = struct{}{}
	}
	policies := make([]*biz.AccessPolicy, 0, len(policyIDSet)+1)
	if defaultAttached {
		policies = append(policies, &biz.AccessPolicy{
			ID:             virtualDefaultAccessPolicyID,
			TenantID:       tid.String(),
			ResourceType:   resourceType,
			PolicyKey:      virtualDefaultAccessPolicyID,
			Name:           virtualDefaultAccessPolicyID,
			PermissionKeys: []string{},
			IsBuiltin:      false,
			IsDefault:      true,
			Category:       biz.RBACRoleCategoryGlobalCustom,
		})
	}
	policyIDs := make([]uuid.UUID, 0, len(policyIDSet))
	for id := range policyIDSet {
		policyIDs = append(policyIDs, id)
	}
	if len(policyIDs) == 0 {
		sort.Slice(policies, func(i, j int) bool {
			if policies[i].PolicyKey != policies[j].PolicyKey {
				return policies[i].PolicyKey < policies[j].PolicyKey
			}
			return policies[i].ID < policies[j].ID
		})
		return policies, nil
	}
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDIn(policyIDs...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range policyRows {
		policies = append(policies, rowToAccessPolicy(row))
	}
	sort.Slice(policies, func(i, j int) bool {
		if policies[i].PolicyKey != policies[j].PolicyKey {
			return policies[i].PolicyKey < policies[j].PolicyKey
		}
		return policies[i].ID < policies[j].ID
	})
	return policies, nil
}

// ListWorkspaceAccessPolicies returns every access policy attached at the
// workspace level for the given resource type, regardless of whether any
// role/member bindings are present.
func (r *accessPolicyRepo) ListWorkspaceAccessPolicies(ctx context.Context, tenantID string, resourceType biz.RBACResourceType) ([]*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tid),
			rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(resourceType)),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return []*biz.AccessPolicy{}, nil
	}
	policyIDSet := make(map[uuid.UUID]struct{}, len(attachments))
	for _, a := range attachments {
		policyIDSet[a.AccessPolicyID] = struct{}{}
	}
	policyIDs := make([]uuid.UUID, 0, len(policyIDSet))
	for id := range policyIDSet {
		policyIDs = append(policyIDs, id)
	}
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDIn(policyIDs...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	policies := make([]*biz.AccessPolicy, 0, len(policyRows))
	for _, row := range policyRows {
		policies = append(policies, rowToAccessPolicy(row))
	}
	sort.Slice(policies, func(i, j int) bool {
		if policies[i].PolicyKey != policies[j].PolicyKey {
			return policies[i].PolicyKey < policies[j].PolicyKey
		}
		return policies[i].ID < policies[j].ID
	})
	return policies, nil
}

// ListWorkspaceAccessPoliciesForRoles returns every (policy, role_id)
// pair bound at the workspace level for the given roles + resource_type.
// Used by the TestPermission fallback path.
func (r *accessPolicyRepo) ListWorkspaceAccessPoliciesForRoles(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, roleIDs []string) ([]*biz.AccessPolicyWithBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if len(roleIDs) == 0 {
		return nil, nil
	}
	attachments, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tid),
			rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(resourceType)),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return nil, nil
	}
	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	attachmentByID := make(map[uuid.UUID]*enterprise_ent.RBACWorkspaceAccessPolicy, len(attachments))
	for _, a := range attachments {
		attachmentIDs = append(attachmentIDs, a.ID)
		attachmentByID[a.ID] = a
	}
	bindings, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyRoleBinding.Query().
		Where(
			rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDIn(attachmentIDs...),
			rbacworkspaceaccesspolicyrolebinding.RoleIDIn(stringSliceToUUIDs(roleIDs)...),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return nil, nil
	}
	policyIDSet := make(map[uuid.UUID]struct{}, len(attachments))
	for _, a := range attachments {
		policyIDSet[a.AccessPolicyID] = struct{}{}
	}
	policyIDs := make([]uuid.UUID, 0, len(policyIDSet))
	for id := range policyIDSet {
		policyIDs = append(policyIDs, id)
	}
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDIn(policyIDs...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	policyByID := make(map[uuid.UUID]*enterprise_ent.RBACAccessPolicy, len(policyRows))
	for _, row := range policyRows {
		policyByID[row.ID] = row
	}
	result := make([]*biz.AccessPolicyWithBinding, 0, len(bindings))
	for _, b := range bindings {
		attachment, ok := attachmentByID[b.WorkspaceAccessPolicyID]
		if !ok {
			continue
		}
		policyRow, ok := policyByID[attachment.AccessPolicyID]
		if !ok {
			continue
		}
		result = append(result, &biz.AccessPolicyWithBinding{
			Policy: rowToAccessPolicy(policyRow),
			RoleID: b.RoleID.String(),
		})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Policy.PolicyKey != result[j].Policy.PolicyKey {
			return result[i].Policy.PolicyKey < result[j].Policy.PolicyKey
		}
		return result[i].RoleID < result[j].RoleID
	})
	return result, nil
}

func (r *accessPolicyRepo) ListWorkspaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accessPolicyID string) ([]*biz.AccessPolicyMemberBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, err := uuid.Parse(strings.TrimSpace(accessPolicyID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachment, err := r.lookupWorkspaceAttachment(ctx, tid, resourceType, pid)
	if err != nil {
		return nil, err
	}
	if attachment == nil {
		return []*biz.AccessPolicyMemberBinding{}, nil
	}
	rows, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyMemberBinding.Query().
		Where(rbacworkspaceaccesspolicymemberbinding.WorkspaceAccessPolicyIDEQ(attachment.ID)).
		Order(enterprise_ent.Asc(rbacworkspaceaccesspolicymemberbinding.FieldAccountID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.AccessPolicyMemberBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, rowToWorkspaceAccessPolicyMemberBinding(row, attachment))
	}
	return result, nil
}

func (r *accessPolicyRepo) ReplaceWorkspaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accessPolicyID string, accountIDs []string) ([]*biz.AccessPolicyMemberBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, err := uuid.Parse(strings.TrimSpace(accessPolicyID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachment, err := r.upsertWorkspaceAttachment(ctx, tx.Client(), tid, resourceType, pid)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := r.replaceWorkspaceMemberBindingsTx(ctx, tx, attachment.ID, accountIDs); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListWorkspaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, accessPolicyID)
}

func (r *accessPolicyRepo) ReplaceWorkspaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accessPolicyID string, roleIDs, accountIDs []string) (*biz.AccessPolicyBindings, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	pid, err := uuid.Parse(strings.TrimSpace(accessPolicyID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	attachment, err := r.upsertWorkspaceAttachment(ctx, tx.Client(), tid, resourceType, pid)
	if err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := r.replaceWorkspaceRoleBindingsTx(ctx, tx, attachment.ID, roleIDs); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := r.replaceWorkspaceMemberBindingsTx(ctx, tx, attachment.ID, accountIDs); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	roleBindings, err := r.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, accessPolicyID)
	if err != nil {
		return nil, err
	}
	memberBindings, err := r.ListWorkspaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, accessPolicyID)
	if err != nil {
		return nil, err
	}
	policy, err := r.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	return &biz.AccessPolicyBindings{
		Policy:         policy,
		RoleBindings:   roleBindings,
		MemberBindings: memberBindings,
	}, nil
}

// ListWorkspaceAccessPoliciesForAccount returns every access policy the
// account is directly member-bound to at the workspace level.
func (r *accessPolicyRepo) ListWorkspaceAccessPoliciesForAccount(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accountID string) ([]*biz.AccessPolicy, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tid),
			rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(resourceType)),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(attachments) == 0 {
		return nil, nil
	}
	attachmentIDs := make([]uuid.UUID, 0, len(attachments))
	attachmentByID := make(map[uuid.UUID]*enterprise_ent.RBACWorkspaceAccessPolicy, len(attachments))
	for _, a := range attachments {
		attachmentIDs = append(attachmentIDs, a.ID)
		attachmentByID[a.ID] = a
	}
	memberRows, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicyMemberBinding.Query().
		Where(
			rbacworkspaceaccesspolicymemberbinding.WorkspaceAccessPolicyIDIn(attachmentIDs...),
			rbacworkspaceaccesspolicymemberbinding.AccountIDEQ(aid),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(memberRows) == 0 {
		return nil, nil
	}
	policyIDSet := make(map[uuid.UUID]struct{}, len(memberRows))
	for _, m := range memberRows {
		if attachment, ok := attachmentByID[m.WorkspaceAccessPolicyID]; ok {
			policyIDSet[attachment.AccessPolicyID] = struct{}{}
		}
	}
	if len(policyIDSet) == 0 {
		return nil, nil
	}
	policyIDs := make([]uuid.UUID, 0, len(policyIDSet))
	for id := range policyIDSet {
		policyIDs = append(policyIDs, id)
	}
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.IDIn(policyIDs...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.AccessPolicy, 0, len(policyRows))
	for _, row := range policyRows {
		result = append(result, rowToAccessPolicy(row))
	}
	return result, nil
}

// HasResourceAttachments returns true if the given resource has at
// least one per-resource attachment configured.
func (r *accessPolicyRepo) HasResourceAttachments(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) (bool, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return false, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(resourceID))
	if err != nil {
		return false, errors2.ErrorInvalidID
	}
	n, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
			rbacresourceaccesspolicy.ResourceIDEQ(rid),
		).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (r *accessPolicyRepo) ListResourceIDsWithAttachments(ctx context.Context, tenantID string, resourceType biz.RBACResourceType) ([]string, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rows, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.ResourceTypeEQ(rbacresourceaccesspolicy.ResourceType(resourceType)),
		).
		All(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(rows))
	result := make([]string, 0, len(rows))
	for _, row := range rows {
		resourceID := row.ResourceID.String()
		if _, ok := seen[resourceID]; ok {
			continue
		}
		seen[resourceID] = struct{}{}
		result = append(result, resourceID)
	}
	sort.Strings(result)
	return result, nil
}

// DeleteWorkspaceRoleBindingsByRoleID removes every workspace-level role
// binding with the given role_id in the tenant.
func (r *accessPolicyRepo) DeleteWorkspaceRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	roleID = strings.TrimSpace(roleID)
	if roleID == "" {
		return errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(roleID)
	if err != nil {
		return errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(rbacworkspaceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return err
	}
	if len(attachments) == 0 {
		return nil
	}
	_, err = r.data.EnterpriseClient().RBACWorkspaceAccessPolicyRoleBinding.Delete().
		Where(
			rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDIn(attachments...),
			rbacworkspaceaccesspolicyrolebinding.RoleIDEQ(rid),
		).
		Exec(ctx)
	return err
}

// DeleteMemberAccessPolicyBindings removes every access-policy member binding
// (per-resource and workspace-level) and resource-whitelist row owned by
// accountID inside the tenant. Called when a member is removed from a
// workspace so their direct access-policy grants and whitelist membership do
// not outlive their membership — and never bleed into another workspace.
//
// rbac_resource_whitelist_members carries tenant_id directly, so it is deleted
// by (tenant_id, account_id) in a single statement. The two member-binding
// tables have no tenant_id column — they only reference an attachment row — so
// tenant scoping is enforced by resolving the tenant's attachment ids first
// and deleting bindings whose attachment is in that set AND whose account
// matches. This mirrors DeleteRoleBindingsByRoleID and is the ent-native way
// to keep the delete tenant-scoped without schema edges. All deletes run in
// one transaction so a partial cleanup can be rolled back.
func (r *accessPolicyRepo) DeleteMemberAccessPolicyBindings(ctx context.Context, tenantID, accountID string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(accountID)
	if err != nil {
		return errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	// --- per-resource member bindings (tenant-scoped via the attachment table) ---
	resourceAttachments, err := tx.RBACResourceAccessPolicy.Query().
		Where(rbacresourceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if len(resourceAttachments) > 0 {
		if _, err := tx.RBACAccessPolicyMemberBinding.Delete().
			Where(
				rbacaccesspolicymemberbinding.ResourceAccessPolicyIDIn(resourceAttachments...),
				rbacaccesspolicymemberbinding.AccountIDEQ(aid),
			).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	// --- workspace-level member bindings (tenant-scoped via the workspace attachment table) ---
	workspaceAttachments, err := tx.RBACWorkspaceAccessPolicy.Query().
		Where(rbacworkspaceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if len(workspaceAttachments) > 0 {
		if _, err := tx.RBACWorkspaceAccessPolicyMemberBinding.Delete().
			Where(
				rbacworkspaceaccesspolicymemberbinding.WorkspaceAccessPolicyIDIn(workspaceAttachments...),
				rbacworkspaceaccesspolicymemberbinding.AccountIDEQ(aid),
			).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	// --- resource whitelist (carries tenant_id + account_id directly) ---
	if _, err := tx.RBACResourceWhitelistMember.Delete().
		Where(
			rbacresourcewhitelistmember.TenantIDEQ(tid),
			rbacresourcewhitelistmember.AccountIDEQ(aid),
		).
		Exec(ctx); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	return tx.Commit()
}

func (r *accessPolicyRepo) SeedWorkspaceAccessPoliciesFromTemplates(ctx context.Context, tenantID string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	if r.templateRepo == nil {
		return nil
	}
	marked, err := r.hasWorkspaceAccessPolicyBootstrapMarker(ctx, tid)
	if err != nil {
		return err
	}
	attached, err := r.workspaceAccessPolicyIDsWithAttachment(ctx, tid)
	if err != nil {
		return err
	}
	if err := r.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		return err
	}
	templates, _, err := r.templateRepo.ListAccessPolicyTemplates(ctx, biz.AccessPolicyTemplateListOption{
		PageOption: pagination.PageOption{PageNumber: 1, ResultPerPage: 1000},
	})
	if err != nil {
		return err
	}
	if len(templates) == 0 {
		return r.markWorkspaceAccessPolicyBootstrapOnce(ctx, r.data.EnterpriseClient(), tid, marked)
	}
	templateIDs := make([]string, 0, len(templates))
	for _, tpl := range templates {
		templateIDs = append(templateIDs, tpl.ID)
	}
	bindingsByTemplate, err := r.templateRepo.ListAccessPolicyTemplateRoleBindingsBulk(ctx, templateIDs)
	if err != nil {
		return err
	}
	if len(bindingsByTemplate) == 0 {
		return r.markWorkspaceAccessPolicyBootstrapOnce(ctx, r.data.EnterpriseClient(), tid, marked)
	}
	roleRows, err := r.data.EnterpriseClient().RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tid)).
		All(ctx)
	if err != nil {
		return err
	}
	roleIDByTemplateID := workspaceRoleIDByTemplateID(roleRows)
	policyRows, err := r.data.EnterpriseClient().RBACAccessPolicy.Query().
		Where(rbacaccesspolicy.TenantIDEQ(tid)).
		All(ctx)
	if err != nil {
		return err
	}
	policyByKey := make(map[string]*enterprise_ent.RBACAccessPolicy, len(policyRows))
	for _, p := range policyRows {
		policyByKey[p.PolicyKey] = p
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	for _, tpl := range templates {
		templateBindings := bindingsByTemplate[tpl.ID]
		if len(templateBindings) == 0 {
			continue
		}
		policy, ok := policyByKey[tpl.PolicyKey]
		if !ok {
			continue
		}
		if attached[policy.ID] {
			continue
		}
		err = tx.RBACWorkspaceAccessPolicy.Create().
			SetTenantID(tid).
			SetResourceType(rbacworkspaceaccesspolicy.ResourceType(tpl.ResourceType)).
			SetAccessPolicyID(policy.ID).
			OnConflictColumns(
				rbacworkspaceaccesspolicy.FieldTenantID,
				rbacworkspaceaccesspolicy.FieldResourceType,
				rbacworkspaceaccesspolicy.FieldAccessPolicyID,
			).
			Ignore().
			Exec(ctx)
		if err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
		attachment, err := tx.RBACWorkspaceAccessPolicy.Query().
			Where(
				rbacworkspaceaccesspolicy.TenantIDEQ(tid),
				rbacworkspaceaccesspolicy.ResourceTypeEQ(rbacworkspaceaccesspolicy.ResourceType(tpl.ResourceType)),
				rbacworkspaceaccesspolicy.AccessPolicyIDEQ(policy.ID),
			).
			Only(ctx)
		if err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
		builders := make([]*enterprise_ent.RBACWorkspaceAccessPolicyRoleBindingCreate, 0, len(templateBindings))
		for _, b := range templateBindings {
			roleID, ok := roleIDByTemplateID[strings.TrimSpace(b.RoleTemplateID)]
			if !ok {
				continue
			}
			builders = append(builders,
				tx.RBACWorkspaceAccessPolicyRoleBinding.Create().
					SetWorkspaceAccessPolicyID(attachment.ID).
					SetRoleID(roleID),
			)
		}
		if len(builders) == 0 {
			continue
		}
		if err := tx.RBACWorkspaceAccessPolicyRoleBinding.CreateBulk(builders...).
			OnConflictColumns(
				rbacworkspaceaccesspolicyrolebinding.FieldWorkspaceAccessPolicyID,
				rbacworkspaceaccesspolicyrolebinding.FieldRoleID,
			).
			Ignore().
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	if err := r.markWorkspaceAccessPolicyBootstrapOnce(ctx, tx.Client(), tid, marked); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	return tx.Commit()
}

// Copying a role keeps the source's template id by design: the owner bypass in
// IsCanonicalWorkspaceOwnerRole and the localized display name both read it.
// Several roles can therefore share one template, so pick the one the template
// belongs to rather than failing the whole tenant.
func workspaceRoleIDByTemplateID(rows []*enterprise_ent.RBACRole) map[string]uuid.UUID {
	owners := make(map[string]*enterprise_ent.RBACRole, len(rows))
	for _, row := range rows {
		if row == nil || row.RoleTemplateID == nil {
			continue
		}
		if *row.RoleTemplateID == uuid.Nil {
			continue
		}
		templateID := strings.TrimSpace(row.RoleTemplateID.String())
		if templateID == "" {
			continue
		}
		if current, ok := owners[templateID]; ok && !ownsRoleTemplate(row, current) {
			continue
		}
		owners[templateID] = row
	}
	result := make(map[string]uuid.UUID, len(owners))
	for templateID, row := range owners {
		result[templateID] = row.ID
	}
	return result
}

// The workspace's own builtin role owns its template. Between two custom roles
// the original does, so the copy never displaces what it was copied from.
func ownsRoleTemplate(candidate, current *enterprise_ent.RBACRole) bool {
	if candidate.IsBuiltin != current.IsBuiltin {
		return candidate.IsBuiltin
	}
	return candidate.CreatedAt.Before(current.CreatedAt)
}

func rowToWorkspaceAccessPolicyRoleBinding(row *enterprise_ent.RBACWorkspaceAccessPolicyRoleBinding, attachment *enterprise_ent.RBACWorkspaceAccessPolicy, roleTagMap map[string]biz.RBACRoleTag) *biz.AccessPolicyRoleBinding {
	binding := &biz.AccessPolicyRoleBinding{
		ID:        row.ID.String(),
		RoleID:    row.RoleID.String(),
		IsLocked:  row.IsLocked,
		CreatedAt: row.CreatedAt,
		RoleTag:   roleTagMap[row.RoleID.String()],
	}
	if attachment != nil {
		binding.TenantID = attachment.TenantID.String()
		binding.AccessPolicyID = accessPolicyIDString(&enterprise_ent.RBACResourceAccessPolicy{
			AccessPolicyID: attachment.AccessPolicyID,
			IsDefault:      false,
		})
		binding.ResourceType = biz.RBACResourceType(attachment.ResourceType)
	}
	return binding
}

func rowToWorkspaceAccessPolicyMemberBinding(row *enterprise_ent.RBACWorkspaceAccessPolicyMemberBinding, attachment *enterprise_ent.RBACWorkspaceAccessPolicy) *biz.AccessPolicyMemberBinding {
	binding := &biz.AccessPolicyMemberBinding{
		ID:        row.ID.String(),
		AccountID: row.AccountID.String(),
		IsLocked:  row.IsLocked,
		CreatedAt: row.CreatedAt,
	}
	if attachment != nil {
		binding.TenantID = attachment.TenantID.String()
		binding.AccessPolicyID = accessPolicyIDString(&enterprise_ent.RBACResourceAccessPolicy{
			AccessPolicyID: attachment.AccessPolicyID,
			IsDefault:      false,
		})
		binding.ResourceType = biz.RBACResourceType(attachment.ResourceType)
	}
	return binding
}

// --- Reference counts (used by delete-guards in the biz layer) ---

// CountAttachmentsByAccessPolicyID sums per-resource AND workspace-level
// attachments that reference this access policy in the tenant.
func (r *accessPolicyRepo) CountAttachmentsByAccessPolicyID(ctx context.Context, tenantID, accessPolicyID string) (int, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	pid, err := uuid.Parse(strings.TrimSpace(accessPolicyID))
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	perResource, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(
			rbacresourceaccesspolicy.TenantIDEQ(tid),
			rbacresourceaccesspolicy.AccessPolicyIDEQ(pid),
		).
		Count(ctx)
	if err != nil {
		return 0, err
	}
	workspace, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(
			rbacworkspaceaccesspolicy.TenantIDEQ(tid),
			rbacworkspaceaccesspolicy.AccessPolicyIDEQ(pid),
		).
		Count(ctx)
	if err != nil {
		return 0, err
	}
	return perResource + workspace, nil
}

// CountRoleBindingsByRoleID counts per-resource role bindings in the
// tenant that reference the role_id.
func (r *accessPolicyRepo) CountRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) (int, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	roleID = strings.TrimSpace(roleID)
	if roleID == "" {
		return 0, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(roleID)
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACResourceAccessPolicy.Query().
		Where(rbacresourceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return 0, err
	}
	if len(attachments) == 0 {
		return 0, nil
	}
	return r.data.EnterpriseClient().RBACAccessPolicyRoleBinding.Query().
		Where(
			rbacaccesspolicyrolebinding.ResourceAccessPolicyIDIn(attachments...),
			rbacaccesspolicyrolebinding.RoleIDEQ(rid),
		).
		Count(ctx)
}

// CountWorkspaceRoleBindingsByRoleID is the workspace-level counterpart.
func (r *accessPolicyRepo) CountWorkspaceRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) (int, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	roleID = strings.TrimSpace(roleID)
	if roleID == "" {
		return 0, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(roleID)
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	attachments, err := r.data.EnterpriseClient().RBACWorkspaceAccessPolicy.Query().
		Where(rbacworkspaceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return 0, err
	}
	if len(attachments) == 0 {
		return 0, nil
	}
	return r.data.EnterpriseClient().RBACWorkspaceAccessPolicyRoleBinding.Query().
		Where(
			rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDIn(attachments...),
			rbacworkspaceaccesspolicyrolebinding.RoleIDEQ(rid),
		).
		Count(ctx)
}

var _ biz.AccessPolicyRepo = (*accessPolicyRepo)(nil)
