package clerkhelper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/clerk/clerk-sdk-go/v2/user"
	"github.com/dgraph-io/ristretto/v2"
	"golang.org/x/sync/singleflight"
)

var userGet = user.Get
var errCacheInvalidated = errors.New("Clerk user cache invalidated during lookup")

type UserCache struct {
	mu         sync.Mutex
	cache      *ristretto.Cache[string, *ClerkUserData]
	config     Config
	generation uint64
	group      singleflight.Group
}

var userCache = &UserCache{}

func (uc *UserCache) configure(cfg Config) {
	uc.mu.Lock()
	defer uc.mu.Unlock()

	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	if cfg.CacheLimit <= 0 {
		cfg.CacheLimit = 100_000
	}
	if uc.cache != nil && uc.config.CacheTTL == cfg.CacheTTL &&
		uc.config.CacheLimit == cfg.CacheLimit && uc.config.StrictMetadata == cfg.StrictMetadata && slices.Equal(uc.config.MetadataKeys, cfg.MetadataKeys) {
		return
	}

	cfg.MetadataKeys = slices.Clone(cfg.MetadataKeys)
	uc.closeLocked()
	uc.config = cfg
	uc.ensureCacheLocked()
}

func (uc *UserCache) ensureCacheLocked() {
	if uc.cache != nil {
		return
	}
	// Independently constructed UserCache values inherit Init's settings.
	if uc != userCache && uc.config.CacheLimit <= 0 {
		userCache.mu.Lock()
		uc.config = userCache.config
		userCache.mu.Unlock()
	}
	if uc.config.CacheTTL <= 0 {
		uc.config.CacheTTL = 5 * time.Minute
	}
	if uc.config.CacheLimit <= 0 {
		uc.config.CacheLimit = 100_000
	}

	c, err := ristretto.NewCache(&ristretto.Config[string, *ClerkUserData]{
		NumCounters: 10 * min(uc.config.CacheLimit, 1_000_000),
		MaxCost:     uc.config.CacheLimit,
		BufferItems: 64,
		// Cost is measured in users, not bytes.
		IgnoreInternalCost: true,
	})
	if err != nil {
		panic(fmt.Sprintf("clerkhelper: cache init failed: %v", err))
	}
	uc.cache = c
}

func cloneUserData(data *ClerkUserData) *ClerkUserData {
	copy := *data
	copy.Extra = maps.Clone(data.Extra)
	return &copy
}

func (uc *UserCache) GetUserData(ctx context.Context, userID string) (*ClerkUserData, error) {
	for {
		data, err := uc.lookup(ctx, userID)
		if !errors.Is(err, errCacheInvalidated) {
			return data, err
		}
	}
}

func (uc *UserCache) lookup(ctx context.Context, userID string) (*ClerkUserData, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if userID == "" {
		return nil, errors.New("missing user ID")
	}

	uc.mu.Lock()
	uc.ensureCacheLocked()
	if val, found := uc.cache.Get(userID); found {
		uc.mu.Unlock()
		return cloneUserData(val), nil
	}
	generation, cfg := uc.generation, uc.config
	uc.mu.Unlock()

	// A request after invalidation must not join an older metadata fetch.
	key := strconv.FormatUint(generation, 10) + ":" + userID
	result := uc.group.DoChan(key, func() (any, error) {
		uc.mu.Lock()
		if uc.generation == generation {
			if val, found := uc.cache.Get(userID); found {
				uc.mu.Unlock()
				return val, nil
			}
		}
		uc.mu.Unlock()

		u, err := userGet(ctx, userID)
		if err != nil {
			return nil, err
		}
		if u == nil || u.ID != userID {
			return nil, errors.New("unexpected Clerk user")
		}

		var meta map[string]any
		if err := json.Unmarshal(u.PublicMetadata, &meta); err != nil {
			return nil, err
		}

		data := &ClerkUserData{UserID: u.ID, Extra: make(map[string]string)}
		role, ok := meta["role"].(string)
		if cfg.StrictMetadata && !ok && meta["role"] != nil {
			return nil, errors.New("invalid Clerk role metadata")
		}
		data.Role = role
		for _, k := range cfg.MetadataKeys {
			if v, ok := meta[k].(string); ok {
				data.Extra[k] = v
			} else if cfg.StrictMetadata && meta[k] != nil {
				return nil, fmt.Errorf("invalid Clerk metadata: %s", k)
			}
		}

		uc.mu.Lock()
		defer uc.mu.Unlock()
		if uc.generation != generation {
			return nil, errCacheInvalidated
		}
		if uc.cache.SetWithTTL(userID, data, 1, cfg.CacheTTL) {
			uc.cache.Wait()
		}
		return data, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-result:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		uc.mu.Lock()
		invalidated := uc.generation != generation
		uc.mu.Unlock()
		if invalidated {
			return nil, errCacheInvalidated
		}
		if res.Err != nil {
			return nil, res.Err
		}
		return cloneUserData(res.Val.(*ClerkUserData)), nil
	}
}

func (uc *UserCache) invalidate(userID string) {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	// One bounded generation avoids retaining a separate version for every user.
	uc.generation++
	if uc.cache != nil {
		uc.cache.Del(userID)
	}
}

func (uc *UserCache) closeLocked() {
	uc.generation++
	if uc.cache != nil {
		uc.cache.Close()
		uc.cache = nil
	}
}

func InvalidateCache(userID string) {
	userCache.invalidate(userID)
}

func StartCacheCleanup() func() {
	uc := userCache
	return sync.OnceFunc(func() {
		uc.mu.Lock()
		defer uc.mu.Unlock()
		uc.closeLocked()
	})
}
