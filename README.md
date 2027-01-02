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
