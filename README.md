# Clerk Helper Go

A lightweight, high-performance Go package for easy Clerk authentication and authorization management in Echo-based applications.

## Features

- **Unified Middleware:** Simple `RequireAuth` middleware that supports role-based access control (RBAC).
- **Configurable Metadata:** Fetch any custom fields from Clerk's `public_metadata`.
- **High-Performance Caching:** Utilizes [Ristretto](https://github.com/dgraph-io/ristretto) for thread-safe, high-hit-ratio in-memory caching.
- **Concurrent Request Handling:** Uses `singleflight` to prevent "thundering herd" issues.
- **Easy Context Integration:** Access user metadata directly from the Echo context.
- **Customizable Cache:** Configure TTL and MaxCost for your specific needs.

## Installation

```bash
go get github.com/mahedikd/echo-clerk-helper/v2
```

## Setup & Initialization

Before using the middleware, you must initialize the package with your desired configuration.

### 1. Configure and Init

Call `clerkhelper.Init` in your `main.go`. The `role` field is always extracted by default.

```go
import "github.com/mahedikd/echo-clerk-helper/v2"
import "time"

func main() {
    // Initialize with custom settings
    clerkhelper.Init(clerkhelper.Config{
        MetadataKeys: []string{"t_id", "org_id"},
        CacheTTL:     10 * time.Minute, // Optional, default is 5 mins
        CacheLimit:   100_000,          // Optional, default is 100,000 users
    })

    // ... rest of setup
}
```

### 2. Full Initialization Example

```go
import (
    "context"
    "time"
    clerkSDK "github.com/clerk/clerk-sdk-go/v2"
    "github.com/clerk/clerk-sdk-go/v2/jwks"
    "github.com/mahedikd/echo-clerk-helper/v2"
)

func main() {
    // 1. Init Helper Config
    clerkhelper.Init(clerkhelper.Config{
        MetadataKeys: []string{"t_id"},
    })

    // 2. Set Clerk Key
    clerkSDK.SetKey("your_secret_key")

    // 3. Optional: Preload JWKS for performance
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()
    _, _ = jwks.Get(ctx, &jwks.GetParams{})

    // 4. Recommended: Close cache on shutdown
    stop := clerkhelper.StartCacheCleanup()
    defer stop()
}
```

## Middleware Usage

### Applying to Routes

```go
import (
    "github.com/labstack/echo/v5"
    clerkhttp "github.com/clerk/clerk-sdk-go/v2/http"
    "github.com/mahedikd/echo-clerk-helper/v2"
)

func Register(e *echo.Echo) {
    api := e.Group("/api")

    // Mandatory: Verify Clerk session from Authorization header
    api.Use(echo.WrapMiddleware(clerkhttp.WithHeaderAuthorization()))

    // RBAC: Allow only specific roles (e.g. ADMIN)
    admin := api.Group("/admin", clerkhelper.RequireAuth([]string{"ADMIN"}))
    admin.GET("/stats", handleStats)

    // Auth only: Allow any valid session (no role check)
    api.GET("/profile", handleProfile, clerkhelper.RequireAuth(nil))
}
```

### Accessing User Data in Handlers

```go
func handleProfile(c *echo.Context) error {
    user, ok := clerkhelper.GetUserFromContext(c)
    if !ok {
        return c.JSON(401, "unauthorized")
    }

    // Role is extracted by default
    role := user.Role

    // Custom keys are accessed via the Extra map
    tenantID := user.Extra["t_id"]

    return c.JSON(200, user)
}
```

## Available Methods

| Method                 | Signature                               | Description                                            |
| :--------------------- | :-------------------------------------- | :----------------------------------------------------- |
| **Init**               | `Init(Config)`                          | Initializes the package with metadata keys to extract. |
| **RequireAuth**        | `RequireAuth([]string)`                 | Echo middleware for RBAC and session verification.     |
| **GetUserFromContext** | `GetUserFromContext(*echo.Context)`      | Retrieves `ClerkUserData` from the Echo context.       |
| **GetUserData**        | `GetUserData(context.Context, string)`  | Fetches cached user data directly using a User ID.     |
| **ValidateAndGetUserData** | `ValidateAndGetUserData(ctx, token, roles)` | Verifies a session token and returns the authorized user data or an error. |
| **ValidateClerkToken** | `ValidateClerkToken(ctx, token, roles)` | Manual token verification and role checking; returns a boolean.           |
| **InvalidateCache**    | `InvalidateCache(string)`               | Evicts a user from the in-memory cache (next fetch hits Clerk API). Useful after metadata updates. |
| **StartCacheCleanup**  | `StartCacheCleanup()`                   | Returns a function to gracefully close the cache.      |
| **VerifySvixSignature** | `VerifySvixSignature(payload []byte, svixID, svixTimestamp, svixSignature, secret string) error` | Verifies a Clerk/Svix webhook request (HMAC-SHA256 over `id.timestamp.payload`, base64 `v1,` signatures, `whsec_<key>` secrets). |
| **VerifySvixWebhook** | `VerifySvixWebhook(payload, id, timestamp, signature, secret, now) error` | Strict Clerk `whsec_` signature plus signed timestamp freshness within five minutes. |

## Role helpers (no database or migrations)

Add shared operations to an existing role system without adopting a new schema, route system, worker, or storage adapter. The consuming app still owns its role and membership tables, SQL/transactions, permissions, invitation records, subscription/seat constraints, expiry, page/site grants and last-admin protection. The existing authentication functions continue comparing the exact role string; there is no forced renaming or change to `RequireAuth`.

| Function | Purpose |
| --- | --- |
| `NormalizeRole(name)` | Canonical lowercase dash-separated names; intentionally optional for legacy fixed roles. |
| `IsProtectedRole(name)` | Identifies `admin`, `administrator`, and `owner`. |
| `HasAnyPermission(granted, required...)` | OR permission check. |
| `PermissionsWithin(requested, granted)` | Checks that requested permissions are a subset. |
| `CanDelegateRole(name, requested, granted)` | Reject protected targets and permissions beyond the actor's ceiling; check both old and new roles in the host. |
| `ReadClerkRole(ctx, userID, scopeKey)` | Fresh backend read of exact role, scope, user ID and revision. No auth-cache lookup. |
| `UpdateClerkRole(ctx, expected, role, extra)` | Re-check user, scope, role and observed revision; merge only requested keys, verify response, invalidate auth cache. |
| `DecideRoleSync(local, remote, now)` | Pure synchronization decision using the host's existing local assignment, pending role and revision fence. |
| `InviteWithRole(ctx, params, role, extra)` | Use existing Clerk SDK invitation options with role and app metadata; verify the result. |

### Update an existing account role

Use the trusted local account/tenant and authorize the role change **before** calling the provider helpers. Serialize the local transaction and role synchronization according to the app's current policy. Do not take scope, target role, or privileged metadata from unchecked browser input.

```go
current, err := clerkhelper.ReadClerkRole(ctx, clerkID, "t_id")
if err != nil { return err }
if current.Scope != tenantID.String() { return clerkhelper.ErrRoleScopeMismatch }

// Existing app authorization and durable local role write happen here.
// MSGUS / Storevo canonicalize names; ATND may retain exact legacy uppercase.
updated, err := clerkhelper.UpdateClerkRole(ctx, current,
    clerkhelper.NormalizeRole("Sales Manager"), nil)
if err != nil { return err }
// Store updated.UpdatedAt in the app's existing role synchronization state.
```

For MSGUS use `t_id`; for Storevo use `site_id`; for a deliberately unscoped account or a single-scope app only, use an empty scope key. A supplied scope key must be present as a non-empty string in Clerk. The helper cannot move a user to another scope. Use `extra` for explicitly intended public metadata such as `map[string]any{"role_id": nil}` (remove the obsolete role ID); the role and scope keys cannot be overridden via extras. It never copies the whole public metadata object back to Clerk. If an update errors after the PATCH may have applied, reconcile instead of blindly overwriting or claiming failure means no change. Only use exact Clerk user IDs (`user_…`); path or query characters are rejected before contacting Clerk. The backend read/compare/PATCH is not an atomic provider compare-and-swap; verify current state again on subsequent reconciliation and never discard external changes solely based on this helper. App-owned authorization and concurrency guards remain necessary.

### Use the same role sync decision in both directions

```go
remote, err := clerkhelper.ReadClerkRole(ctx, clerkID, "t_id")
if err != nil { return err }
action, err := clerkhelper.DecideRoleSync(clerkhelper.RoleSyncState{
    UserID: clerkID, ScopeKey: "t_id", Scope: tenantID.String(),
    Role: storedRole, PendingRole: pendingRole,
    ChangedAt: localChangedAt, ProviderUpdatedAt: lastClerkRevision,
}, remote, time.Now())
if err != nil { return err } // report or persist conflict; do not grant access
switch action {
case clerkhelper.RoleSyncKeep:
    // Ignore a stale observation.
case clerkhelper.RoleSyncAcknowledge:
    // Persist the observed revision and clear a confirmed pending change.
case clerkhelper.RoleSyncPushLocal:
    // Re-check app policies; call UpdateClerkRole with the observed snapshot.
case clerkhelper.RoleSyncApplyRemote:
    // Resolve the role within the current scope, enforce host guards,
    // save the local assignment and revision atomically, then InvalidateCache(clerkID).
}
```

Only pass current authenticated backend observations to `DecideRoleSync`, even when triggered by a verified webhook. Unknown or unapproved roles are never sufficient authorization. Persist the local role, pending role and timestamps using existing storage for durable retries; an app with no durable tracking can use the read/update and permission helpers without adding a role schema, but cannot claim crash-safe two-way replay recovery. The helper does not mutate app state, run migrations, or start background workers. A conflicting current protected role is not automatically overwritten by an old pending write.

### Create an invitation using existing app metadata

```go
// Existing app checks: who may invite, role/tenant scope, duplicates, seats.
inv, err := clerkhelper.InviteWithRole(ctx, invitation.CreateParams{
    EmailAddress: email,
    RedirectURL: &redirectURL, IgnoreExisting: &ignoreExisting,
}, clerkhelper.NormalizeRole(roleName), map[string]any{"t_id": tenantID.String()})
if err != nil { return err }
// Persist inv.ID in the application's existing invitation flow.
```

Import `github.com/clerk/clerk-sdk-go/v2/invitation` for the SDK params and preserve any required `site_id`, `t_id`, or legacy `role_id` explicitly. For legacy uppercase role names pass the exact name instead of normalizing. If the response cannot be confirmed, an invitation may still have been created; check the returned invitation ID (if present) and reconcile through Clerk rather than automatically sending a duplicate. No metadata updates, invitations, migrations, or background requests are performed simply by initializing the helper.

## Data Structures

### ClerkUserData

```go
type ClerkUserData struct {
    UserID string            // The Clerk User ID
    Role   string            // Extracted from "role" in public_metadata
    Extra  map[string]string // Custom fields defined during Init()
}
```

### Config

```go
type Config struct {
    MetadataKeys []string      // List of keys to pull from public_metadata
    CacheTTL     time.Duration // Time-to-live for cached users
    CacheLimit   int64         // Maximum number of users to cache
    StrictMetadata bool       // Reject non-string role or requested metadata values (optional)
}
```

## Cache and webhook behavior

The public v2 API supports Echo v5. CacheLimit counts users (not bytes). Configure the helper before serving requests; repeated configuration with different settings resets the previous cache. Returned user records are independent copies. Invalidation is process-local; overlapping metadata requests retry instead of returning or caching pre-invalidation roles. Enable StrictMetadata when missing metadata has authorization significance: configured metadata keys and role must be strings when present and non-null. Absent/null metadata retains the existing empty-value behavior. The cache is safe to close once during application shutdown.

`VerifySvixSignature` authenticates the exact raw body and signed headers. It does **not** enforce timestamp freshness or webhook delivery idempotency. For new Clerk webhook routes, use `VerifySvixWebhook` with `time.Now()` to enforce both signature and a five-minute past/future timestamp window. Its typed missing/invalid/stale timestamp errors can be mapped to HTTP responses. Request body limits and durable delivery deduplication stay with the consuming app; signature freshness alone is not replay prevention.

## License

MIT License - see the [LICENSE](LICENSE) file for details.

## Maintenance

Current dependencies use Clerk SDK v2, Echo v5, Ristretto v2 and the supported go-jose v4 through the Clerk SDK. Go 1.26.2 remains the minimum to avoid forcing downstream applications to upgrade their toolchains.

Use `make check` for tests, race checks, vet and module integrity. After committing on main, publish a new Go module version with `make version v=2.x.y` (replace the placeholder with the next version). The release target runs the checks and pushes the commit and tag together. Smoke-test the middleware in a consuming app before adopting the new version.
