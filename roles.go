package clerkhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/clerk/clerk-sdk-go/v2"
	"github.com/clerk/clerk-sdk-go/v2/invitation"
	"github.com/clerk/clerk-sdk-go/v2/user"
)

var (
	ErrInvalidRole       = errors.New("invalid role or role metadata")
	ErrRoleScopeMismatch = errors.New("Clerk user or role scope mismatch")
	ErrRoleConflict      = errors.New("Clerk role changed or synchronization requires review")
)

// NormalizeRole produces canonical lowercase, dash-separated role names.
// Existing apps can retain exact legacy names when needed; auth behavior is unchanged.
func NormalizeRole(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(name))), "-")
}

func validRole(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && len(name) <= 255 && !strings.ContainsFunc(name, unicode.IsControl)
}

func IsProtectedRole(name string) bool {
	switch NormalizeRole(name) {
	case "admin", "administrator", "owner":
		return true
	default:
		return false
	}
}

func HasAnyPermission(granted []string, required ...string) bool {
	return slices.ContainsFunc(required, func(p string) bool { return p != "" && slices.Contains(granted, p) })
}

// PermissionsWithin reports whether every requested permission is within the actor's ceiling.
func PermissionsWithin(requested, granted []string) bool {
	return !slices.ContainsFunc(requested, func(p string) bool { return p == "" || !slices.Contains(granted, p) })
}

// CanDelegateRole checks only protected names and the permission ceiling. The app
// must also authorize the actor, target's existing role, scope, and account lifecycle.
func CanDelegateRole(role string, requested, granted []string) bool {
	return validRole(NormalizeRole(role)) && !IsProtectedRole(role) && PermissionsWithin(requested, granted)
}

// RoleSnapshot is an uncached, authenticated Clerk backend observation.
// Role is the exact metadata string (including legacy uppercase names).
// ScopeKey is the app's tenant/site metadata key; empty means explicitly unscoped.
type RoleSnapshot struct {
	UserID, ScopeKey, Scope, Role string
	UpdatedAt                     time.Time
}

// Clerk's SDK joins URL paths without escaping each ID; reject path/query
// characters at this boundary even if the caller supplied an invalid account ID.
func validClerkUserID(id string) bool {
	if !strings.HasPrefix(id, "user_") || len(id) <= len("user_") || len(id) > 255 {
		return false
	}
	return !strings.ContainsFunc(id, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-')
	})
}

func validScopeKey(key string) bool {
	return key == strings.TrimSpace(key) && key != "role" && key != "role_id" && key != "email_verified" && !strings.ContainsFunc(key, unicode.IsControl)
}

func validScope(key, scope string) bool {
	if !validScopeKey(key) {
		return false
	}
	if key == "" {
		return scope == ""
	}
	return scope != "" && scope == strings.TrimSpace(scope) && !strings.ContainsFunc(scope, unicode.IsControl)
}

func metadataString(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok || string(raw) == "null" {
		return "", nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", ErrInvalidRole
	}
	return value, nil
}

const maxRoleClockSkew = 5 * time.Minute

func roleSnapshot(u *clerk.User, userID, scopeKey string) (RoleSnapshot, error) {
	if u == nil || u.ID != userID {
		return RoleSnapshot{}, ErrRoleScopeMismatch
	}
	if u.UpdatedAt <= 0 || time.UnixMilli(u.UpdatedAt).After(time.Now().Add(maxRoleClockSkew)) {
		return RoleSnapshot{}, ErrInvalidRole
	}
	var m map[string]json.RawMessage
	if len(u.PublicMetadata) != 0 {
		if err := json.Unmarshal(u.PublicMetadata, &m); err != nil {
			return RoleSnapshot{}, ErrInvalidRole
		}
	}
	role, err := metadataString(m, "role")
	if err != nil || role != "" && !validRole(role) {
		return RoleSnapshot{}, ErrInvalidRole
	}
	var scope string
	if scopeKey != "" {
		scope, err = metadataString(m, scopeKey)
		if err != nil || !validScope(scopeKey, scope) {
			return RoleSnapshot{}, ErrRoleScopeMismatch
		}
	}
	return RoleSnapshot{UserID: userID, ScopeKey: scopeKey, Scope: scope, Role: role, UpdatedAt: time.UnixMilli(u.UpdatedAt).UTC()}, nil
}

// ReadClerkRole bypasses the auth cache, so synchronization does not rely on stale
// session metadata. Compare Scope to the trusted local account before using it.
func ReadClerkRole(ctx context.Context, userID, scopeKey string) (RoleSnapshot, error) {
	if !validClerkUserID(userID) || !validScopeKey(scopeKey) {
		return RoleSnapshot{}, ErrInvalidRole
	}
	u, err := user.Get(ctx, userID)
	if err != nil {
		return RoleSnapshot{}, err
	}
	return roleSnapshot(u, userID, scopeKey)
}

func roleMetadata(role string, extra map[string]any) (json.RawMessage, error) {
	if !validRole(role) {
		return nil, ErrInvalidRole
	}
	if _, exists := extra["role"]; exists {
		return nil, ErrInvalidRole
	}
	m := make(map[string]any, len(extra)+1)
	for key := range extra {
		if key == "" || key != strings.TrimSpace(key) || strings.ContainsFunc(key, unicode.IsControl) {
			return nil, ErrInvalidRole
		}
	}
	maps.Copy(m, extra)
	m["role"] = role
	return json.Marshal(m)
}

// Verify the exact keys requested; nil values can be removed by Clerk's merge PATCH.
func matchesMetadata(raw, requested json.RawMessage) bool {
	var got, want map[string]any
	read := func(data json.RawMessage, dest *map[string]any) error {
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		return d.Decode(dest)
	}
	if read(raw, &got) != nil || read(requested, &want) != nil {
		return false
	}
	for key, value := range want {
		if !reflect.DeepEqual(got[key], value) {
			return false
		}
	}
	return true
}

// UpdateClerkRole re-reads the expected revision and scope, then only patches role
// and explicitly supplied metadata keys (e.g. {"role_id": nil}). It verifies the
// returned identity, role, revision and patch; it never changes the bound scope.
// Caller must authorize the change, serialize local writes and persist the result.
// Clerk does not offer an atomic compare-and-swap here: a concurrent external
// update between the GET and PATCH remains possible and requires reconciliation.
func UpdateClerkRole(ctx context.Context, expected RoleSnapshot, role string, extra map[string]any) (RoleSnapshot, error) {
	if !validClerkUserID(expected.UserID) || expected.UpdatedAt.IsZero() || !validScope(expected.ScopeKey, expected.Scope) || (expected.Role != "" && !validRole(expected.Role)) {
		return RoleSnapshot{}, ErrInvalidRole
	}
	if _, exists := extra[expected.ScopeKey]; expected.ScopeKey != "" && exists {
		return RoleSnapshot{}, ErrRoleScopeMismatch
	}
	patch, err := roleMetadata(role, extra)
	if err != nil {
		return RoleSnapshot{}, err
	}
	// Invalidate even if a PATCH is applied but the response is lost/unconfirmed.
	defer InvalidateCache(expected.UserID)
	current, err := ReadClerkRole(ctx, expected.UserID, expected.ScopeKey)
	if err != nil {
		return RoleSnapshot{}, err
	}
	if current.Scope != expected.Scope {
		return RoleSnapshot{}, ErrRoleScopeMismatch
	}
	if current.Role != expected.Role || !current.UpdatedAt.Equal(expected.UpdatedAt) {
		return RoleSnapshot{}, ErrRoleConflict
	}
	if current.Role == role && len(extra) == 0 {
		return current, nil
	}
	u, err := user.UpdateMetadata(ctx, current.UserID, &user.UpdateMetadataParams{PublicMetadata: &patch})
	if err != nil {
		return RoleSnapshot{}, err
	}
	updated, err := roleSnapshot(u, current.UserID, current.ScopeKey)
	if err != nil {
		return RoleSnapshot{}, err
	}
	if updated.Scope != current.Scope {
		return RoleSnapshot{}, ErrRoleScopeMismatch
	}
	if updated.Role != role || updated.UpdatedAt.Before(current.UpdatedAt) || !matchesMetadata(u.PublicMetadata, patch) {
		return RoleSnapshot{}, ErrRoleConflict
	}
	return updated, nil
}

// RoleSyncState contains the app's existing locally committed role and sync fence.
// PendingRole, ChangedAt and ProviderUpdatedAt may come from any storage model.
// For durable recovery, the caller persists them together with local assignment.
type RoleSyncState struct {
	UserID, ScopeKey, Scope, Role, PendingRole string
	ChangedAt, ProviderUpdatedAt               time.Time
}

type RoleSyncAction string

const (
	RoleSyncKeep        RoleSyncAction = "keep"
	RoleSyncApplyRemote RoleSyncAction = "apply_remote"
	RoleSyncPushLocal   RoleSyncAction = "push_local"
	RoleSyncAcknowledge RoleSyncAction = "acknowledge"
)

// DecideRoleSync uses a fresh ReadClerkRole observation, not a mutable webhook
// payload. It returns a decision only. The app owns persistence, known-role checks,
// account/tenant/seat protections and last-admin rules. An error requires review.
func DecideRoleSync(local RoleSyncState, remote RoleSnapshot, now time.Time) (RoleSyncAction, error) {
	if !validClerkUserID(local.UserID) || !validRole(local.Role) || !validScope(local.ScopeKey, local.Scope) || now.IsZero() || remote.UpdatedAt.IsZero() || (remote.Role != "" && !validRole(remote.Role)) {
		return RoleSyncKeep, ErrInvalidRole
	}
	latest := now.Add(maxRoleClockSkew)
	if remote.UpdatedAt.After(latest) || local.ChangedAt.After(latest) || local.ProviderUpdatedAt.After(latest) {
		return RoleSyncKeep, ErrInvalidRole
	}
	if local.UserID != remote.UserID || local.ScopeKey != remote.ScopeKey || local.Scope != remote.Scope {
		return RoleSyncKeep, ErrRoleScopeMismatch
	}
	if local.PendingRole != "" && (local.PendingRole != local.Role || local.ChangedAt.IsZero()) {
		return RoleSyncKeep, ErrRoleConflict
	}
	if remote.UpdatedAt.Before(local.ProviderUpdatedAt) {
		return RoleSyncKeep, nil
	}
	if remote.Role == local.Role {
		return RoleSyncAcknowledge, nil
	}
	if local.PendingRole != "" {
		if remote.UpdatedAt.Before(local.ChangedAt) && !IsProtectedRole(remote.Role) {
			return RoleSyncPushLocal, nil
		}
		return RoleSyncKeep, ErrRoleConflict
	}
	if !validRole(remote.Role) {
		return RoleSyncKeep, ErrInvalidRole
	}
	if !remote.UpdatedAt.After(local.ChangedAt) || !remote.UpdatedAt.After(local.ProviderUpdatedAt) {
		return RoleSyncKeep, ErrRoleConflict
	}
	return RoleSyncApplyRemote, nil
}

// InviteWithRole creates an invitation using the SDK's existing options and
// the supplied app-owned public metadata (tenant/site, role_id, etc.). It does
// not approve seats, grant access or persist invitation status. App must verify
// invite permissions, scope and duplicate/seat policies before calling.
func InviteWithRole(ctx context.Context, params invitation.CreateParams, role string, extra map[string]any) (*clerk.Invitation, error) {
	addr, err := mail.ParseAddress(params.EmailAddress)
	if err != nil || addr.Address != params.EmailAddress || params.PublicMetadata != nil {
		return nil, ErrInvalidRole
	}
	metadata, err := roleMetadata(role, extra)
	if err != nil {
		return nil, err
	}
	params.PublicMetadata = &metadata
	invite, err := invitation.Create(ctx, &params)
	if err != nil {
		return invite, err
	}
	if invite == nil || invite.ID == "" || invite.Revoked || (invite.Status != "" && invite.Status != "pending") || !strings.EqualFold(invite.EmailAddress, params.EmailAddress) || !matchesMetadata(invite.PublicMetadata, metadata) {
		return invite, fmt.Errorf("%w: Clerk did not confirm invitation metadata", ErrRoleConflict)
	}
	return invite, nil
}
