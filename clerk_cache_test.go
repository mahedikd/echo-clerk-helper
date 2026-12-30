package clerkhelper

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	clerkSDK "github.com/clerk/clerk-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestCache(t *testing.T, ttl time.Duration) *UserCache {
	t.Helper()
	uc := &UserCache{}
	uc.configure(Config{CacheTTL: ttl, CacheLimit: 100, MetadataKeys: []string{"t_id", "org_id"}})
	t.Cleanup(func() {
		uc.mu.Lock()
		defer uc.mu.Unlock()
		uc.closeLocked()
	})
	return uc
}

func TestUserCache_GetUserData(t *testing.T) {
	origUserGet := userGet
	t.Cleanup(func() { userGet = origUserGet })

	t.Run("Cache hit returns cached data without API call", func(t *testing.T) {
		uc := newTestCache(t, 5*time.Minute)
		expected := &ClerkUserData{UserID: "user_cached", Role: "ADMIN"}

		uc.cache.Set("user_cached", expected, 1)
		uc.cache.Wait()

		apiCalled := false
		userGet = func(ctx context.Context, userID string) (*clerkSDK.User, error) {
			apiCalled = true
			return nil, errors.New("should not be called")
		}

		result, err := uc.GetUserData(context.Background(), "user_cached")
		require.NoError(t, err)
		assert.Equal(t, expected, result)
		assert.False(t, apiCalled)
	})

	t.Run("Cache miss fetches from API with extra metadata", func(t *testing.T) {
		uc := newTestCache(t, 5*time.Minute)

		metadata := map[string]any{
			"role":   "OWNER",
			"t_id":   "tenant_1",
			"org_id": "org_1",
			"other":  "ignored",
		}
		metaBytes, _ := json.Marshal(metadata)

		userGet = func(ctx context.Context, userID string) (*clerkSDK.User, error) {
			return &clerkSDK.User{
				ID:             "user_new",
				PublicMetadata: json.RawMessage(metaBytes),
			}, nil
		}

		result, err := uc.GetUserData(context.Background(), "user_new")
		require.NoError(t, err)
		assert.Equal(t, "user_new", result.UserID)
		assert.Equal(t, "OWNER", result.Role)
		assert.Equal(t, "tenant_1", result.Extra["t_id"])
		assert.Equal(t, "org_1", result.Extra["org_id"])
		_, ok := result.Extra["other"]
		assert.False(t, ok)
	})
}

func TestUserCache_ConcurrentAccess(t *testing.T) {
	origUserGet := userGet
	t.Cleanup(func() { userGet = origUserGet })

	uc := newTestCache(t, 5*time.Minute)

	metadata := map[string]any{"role": "ADMIN"}
	metaBytes, _ := json.Marshal(metadata)

	var callCount int
	var mu sync.Mutex

	userGet = func(ctx context.Context, userID string) (*clerkSDK.User, error) {
		mu.Lock()
		callCount++
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		return &clerkSDK.User{
			ID:             userID,
			PublicMetadata: json.RawMessage(metaBytes),
		}, nil
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			_, err := uc.GetUserData(t.Context(), "user_concurrent")
			assert.NoError(t, err)
		})
	}
	wg.Wait()

	assert.Equal(t, 1, callCount)
}

func TestCacheConfiguration(t *testing.T) {
	uc := newTestCache(t, time.Minute)
	keys := []string{"role", "t_id"}
	uc.configure(Config{CacheTTL: 10 * time.Minute, CacheLimit: 2000, MetadataKeys: keys})
	keys[0] = "changed"
	assert.Equal(t, 10*time.Minute, uc.config.CacheTTL)
	assert.EqualValues(t, 2000, uc.config.CacheLimit)
	assert.EqualValues(t, 2000, uc.cache.MaxCost())
	assert.Equal(t, "role", uc.config.MetadataKeys[0])

	uc.configure(Config{})
	assert.Equal(t, 5*time.Minute, uc.config.CacheTTL)
	assert.EqualValues(t, 100_000, uc.config.CacheLimit)
}

func TestCacheInvalidationDuringFetch(t *testing.T) {
	uc := newTestCache(t, time.Minute)
	origUserGet := userGet
	t.Cleanup(func() { userGet = origUserGet })
	started, release := make(chan struct{}), make(chan struct{})
	releaseFetch := sync.OnceFunc(func() { close(release) })
	defer releaseFetch()
	var calls atomic.Int32
	userGet = func(ctx context.Context, id string) (*clerkSDK.User, error) {
		role := "MEMBER"
		if calls.Add(1) == 1 {
			close(started)
			<-release
			role = "ADMIN"
		}
		return &clerkSDK.User{ID: id, PublicMetadata: json.RawMessage(`{"role":"` + role + `"}`)}, nil
	}
	type lookupResult struct {
		data *ClerkUserData
		err  error
	}
	done := make(chan lookupResult, 1)
	go func() {
		data, err := uc.GetUserData(t.Context(), "user_role")
		done <- lookupResult{data, err}
	}()
	<-started
	uc.invalidate("user_role")
	fresh, err := uc.GetUserData(t.Context(), "user_role")
	require.NoError(t, err)
	require.Equal(t, "MEMBER", fresh.Role)
	releaseFetch()
	first := <-done
	require.NoError(t, first.err)
	assert.Equal(t, "MEMBER", first.data.Role)
	cached, err := uc.GetUserData(t.Context(), "user_role")
	require.NoError(t, err)
	assert.Equal(t, "MEMBER", cached.Role)
	assert.EqualValues(t, 2, calls.Load())
}

func TestCacheReturnsIndependentData(t *testing.T) {
	uc := newTestCache(t, time.Minute)
	origUserGet := userGet
	t.Cleanup(func() { userGet = origUserGet })
	userGet = func(ctx context.Context, id string) (*clerkSDK.User, error) {
		return &clerkSDK.User{ID: id, PublicMetadata: json.RawMessage(`{"role":"MEMBER","t_id":"tenant_1"}`)}, nil
	}
	first, err := uc.GetUserData(t.Context(), "user_isolated")
	require.NoError(t, err)
	first.Role = "ADMIN"
	first.Extra["t_id"] = "tenant_2"
	second, err := uc.GetUserData(t.Context(), "user_isolated")
	require.NoError(t, err)
	assert.Equal(t, "MEMBER", second.Role)
	assert.Equal(t, "tenant_1", second.Extra["t_id"])
}

func TestStrictMetadata(t *testing.T) {
	origUserGet := userGet
	t.Cleanup(func() { userGet = origUserGet })
	for _, tc := range []struct {
		name, metadata    string
		strict, wantError bool
	}{
		{"malformed tenant strict", `{"role":"OWNER","t_id":123}`, true, true},
		{"malformed tenant permissive", `{"role":"OWNER","t_id":123}`, false, false},
		{"malformed role strict", `{"role":false}`, true, true},
		{"missing tenant strict", `{"role":"OWNER"}`, true, false},
		{"null tenant strict", `{"role":"OWNER","t_id":null}`, true, false},
		{"valid tenant strict", `{"role":"ADMIN","t_id":"tenant_1"}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uc := newTestCache(t, time.Minute)
			uc.configure(Config{MetadataKeys: []string{"t_id"}, StrictMetadata: tc.strict, CacheLimit: 100})
			userGet = func(ctx context.Context, id string) (*clerkSDK.User, error) {
				return &clerkSDK.User{ID: id, PublicMetadata: json.RawMessage(tc.metadata)}, nil
			}
			_, err := uc.GetUserData(t.Context(), "user_metadata")
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
