package clerkhelper

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clerk/clerk-sdk-go/v2"
	"github.com/clerk/clerk-sdk-go/v2/invitation"
	"github.com/stretchr/testify/require"
)

func TestRolePermissions(t *testing.T) {
	require.Equal(t, "sales-manager", NormalizeRole(" Sales  Manager "))
	require.True(t, IsProtectedRole("ADMIN"))
	require.True(t, IsProtectedRole(" administrator "))
	require.True(t, HasAnyPermission([]string{"users"}, "roles", "users"))
	require.False(t, HasAnyPermission([]string{"users"}))
	require.False(t, HasAnyPermission([]string{""}, ""))
	require.True(t, PermissionsWithin([]string{"inbox"}, []string{"users", "inbox"}))
	require.False(t, CanDelegateRole("owner", nil, []string{"users"}))
	require.False(t, CanDelegateRole("editor", []string{"roles"}, []string{"users"}))
	require.True(t, CanDelegateRole("editor", []string{"inbox"}, []string{"users", "inbox"}))
}

func TestDecideRoleSync(t *testing.T) {
	now := time.Unix(1700000000, 0)
	local := RoleSyncState{UserID: "user_fixture", ScopeKey: "t_id", Scope: "team-a", Role: "editor", ChangedAt: now.Add(-time.Minute), ProviderUpdatedAt: now.Add(-2 * time.Minute)}
	remote := RoleSnapshot{UserID: "user_fixture", ScopeKey: "t_id", Scope: "team-a", Role: "agent", UpdatedAt: now}
	decide := func(l RoleSyncState, r RoleSnapshot, want RoleSyncAction, target error) {
		t.Helper()
		action, err := DecideRoleSync(l, r, now)
		require.Equal(t, want, action)
		if target == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, target)
		}
	}
	decide(local, remote, RoleSyncApplyRemote, nil)
	stale := remote
	stale.UpdatedAt = now.Add(-3 * time.Minute)
	decide(local, stale, RoleSyncKeep, nil)
	equal := remote
	equal.UpdatedAt = local.ProviderUpdatedAt
	decide(local, equal, RoleSyncKeep, ErrRoleConflict)
	equal.UpdatedAt = local.ChangedAt
	decide(local, equal, RoleSyncKeep, ErrRoleConflict)
	future := local
	future.ChangedAt = now.Add(time.Hour)
	decide(future, remote, RoleSyncKeep, ErrInvalidRole)
	bad := remote
	bad.Scope = "team-b"
	decide(local, bad, RoleSyncKeep, ErrRoleScopeMismatch)
	bad = remote
	bad.UserID = "user_other"
	decide(local, bad, RoleSyncKeep, ErrRoleScopeMismatch)
	bad = remote
	bad.UpdatedAt = now.Add(time.Hour)
	decide(local, bad, RoleSyncKeep, ErrInvalidRole)
	bad = remote
	bad.Role = ""
	decide(local, bad, RoleSyncKeep, ErrInvalidRole)
	local.PendingRole = "editor"
	old := remote
	old.UpdatedAt = now.Add(-90 * time.Second)
	decide(local, old, RoleSyncPushLocal, nil)
	old.Role = "agent\x00"
	decide(local, old, RoleSyncKeep, ErrInvalidRole)
	old.Role = "admin"
	decide(local, old, RoleSyncKeep, ErrRoleConflict)
	decide(local, remote, RoleSyncKeep, ErrRoleConflict)
	remote.Role = "editor"
	decide(local, remote, RoleSyncAcknowledge, nil)
	local.PendingRole = "wrong"
	decide(local, remote, RoleSyncKeep, ErrRoleConflict)
}

func TestClerkRoleOperations(t *testing.T) {
	ctx := t.Context()
	// All SDK calls use a loopback HTTP fixture, including real PATCH merge semantics.
	metadata := map[string]any{"t_id": "team-a", "role": "AGENT", "role_id": "old-id", "unrelated": "preserve"}
	stamp := time.Now().Add(-time.Minute).UnixMilli()
	patches, invites, requests := 0, 0, 0
	var unconfirmed, wrongInvitation, wrongPatchResponse bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/invitations") && r.Method == http.MethodPost {
			invites++
			var body struct {
				Email          string          `json:"email_address"`
				Metadata       json.RawMessage `json:"public_metadata"`
				IgnoreExisting bool            `json:"ignore_existing"`
				Redirect       string          `json:"redirect_url"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			if !body.IgnoreExisting || body.Redirect != "https://fixture.invalid/signup" {
				t.Error("invitation options not preserved")
			}
			status := "pending"
			if wrongInvitation {
				status = "revoked"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "inv_fixture", "email_address": body.Email, "public_metadata": body.Metadata, "status": status})
			return
		}
		if !strings.Contains(r.URL.Path, "/users/user_fixture") {
			w.WriteHeader(404)
			return
		}
		if r.Method == http.MethodPatch {
			patches++
			var body struct {
				PublicMetadata map[string]any `json:"public_metadata"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			if _, ok := body.PublicMetadata["t_id"]; ok {
				t.Error("scope was patched")
			}
			if _, ok := body.PublicMetadata["unrelated"]; ok {
				t.Error("unrelated metadata was patched")
			}
			for k, v := range body.PublicMetadata {
				if v == nil {
					delete(metadata, k)
				} else {
					metadata[k] = v
				}
			}
			stamp++
			if wrongPatchResponse {
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "user_wrong", "updated_at": stamp, "public_metadata": metadata})
				return
			}
			if unconfirmed {
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"errors":[{"message":"fixture response lost"}]}`))
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "user_fixture", "updated_at": stamp, "public_metadata": metadata})
	}))
	defer server.Close()
	previous := clerk.GetBackend()
	clerk.SetBackend(clerk.NewBackend(&clerk.BackendConfig{URL: &server.URL, HTTPClient: server.Client()}))
	defer clerk.SetBackend(previous)
	Init(Config{MetadataKeys: []string{"t_id"}, StrictMetadata: true})
	t.Cleanup(StartCacheCleanup())
	cached, err := GetUserData(ctx, "user_fixture")
	require.NoError(t, err)
	require.Equal(t, "AGENT", cached.Role)
	before := requests
	for _, badID := range []string{"", "user_", "../users/user_fixture", "user_fixture/metadata", "user_fixture?x=1", "user_fixture%2fmetadata"} {
		_, err := ReadClerkRole(ctx, badID, "t_id")
		require.ErrorIs(t, err, ErrInvalidRole)
	}
	require.Equal(t, before, requests)
	snapshot, err := ReadClerkRole(ctx, "user_fixture", "t_id")
	require.NoError(t, err)
	require.Equal(t, "AGENT", snapshot.Role)
	foreign := snapshot
	foreign.Scope = "team-b"
	_, err = UpdateClerkRole(ctx, foreign, "editor", nil)
	require.ErrorIs(t, err, ErrRoleScopeMismatch)
	_, err = UpdateClerkRole(ctx, snapshot, "editor", map[string]any{"t_id": "team-b"})
	require.ErrorIs(t, err, ErrRoleScopeMismatch)
	updated, err := UpdateClerkRole(ctx, snapshot, "editor", map[string]any{"role_id": nil})
	require.NoError(t, err)
	require.Equal(t, "editor", updated.Role)
	require.Equal(t, "preserve", metadata["unrelated"])
	require.NotContains(t, metadata, "role_id")
	require.Equal(t, 1, patches)
	cached, err = GetUserData(ctx, "user_fixture")
	require.NoError(t, err)
	require.Equal(t, "editor", cached.Role)
	_, err = UpdateClerkRole(ctx, snapshot, "admin", nil)
	require.ErrorIs(t, err, ErrRoleConflict)
	require.Equal(t, 1, patches)
	_, err = UpdateClerkRole(ctx, updated, "editor", nil)
	require.NoError(t, err)
	require.Equal(t, 1, patches)
	// An ambiguous PATCH can have succeeded upstream; the old auth cache must not survive.
	unconfirmed = true
	_, err = UpdateClerkRole(ctx, updated, "VIEWER", nil)
	require.Error(t, err)
	cached, err = GetUserData(ctx, "user_fixture")
	require.NoError(t, err)
	require.Equal(t, "VIEWER", cached.Role)
	require.Equal(t, 2, patches)
	unconfirmed = false
	latest, err := ReadClerkRole(ctx, "user_fixture", "t_id")
	require.NoError(t, err)
	wrongPatchResponse = true
	_, err = UpdateClerkRole(ctx, latest, "agent", nil)
	require.ErrorIs(t, err, ErrRoleScopeMismatch)
	cached, err = GetUserData(ctx, "user_fixture")
	require.NoError(t, err)
	require.Equal(t, "agent", cached.Role)
	metadata["t_id"] = 42
	_, err = ReadClerkRole(ctx, "user_fixture", "t_id")
	require.ErrorIs(t, err, ErrRoleScopeMismatch)
	metadata["t_id"] = "team-a"
	metadata["role"] = 42
	_, err = ReadClerkRole(ctx, "user_fixture", "t_id")
	require.ErrorIs(t, err, ErrInvalidRole)
	ignore, redirect := true, "https://fixture.invalid/signup"
	params := invitation.CreateParams{EmailAddress: "staff@example.test", IgnoreExisting: &ignore, RedirectURL: &redirect}
	inv, err := InviteWithRole(ctx, params, "sales-manager", map[string]any{"t_id": "team-a", "role_id": "fixture"})
	require.NoError(t, err)
	require.Equal(t, "inv_fixture", inv.ID)
	require.Nil(t, params.PublicMetadata)
	_, err = InviteWithRole(ctx, params, "sales-manager", map[string]any{"role": "owner"})
	require.ErrorIs(t, err, ErrInvalidRole)
	require.Equal(t, 1, invites)
	wrongInvitation = true
	inv, err = InviteWithRole(ctx, params, "sales-manager", map[string]any{"t_id": "team-a"})
	require.ErrorIs(t, err, ErrRoleConflict)
	require.Equal(t, "inv_fixture", inv.ID)
	require.Equal(t, 2, invites)
}
