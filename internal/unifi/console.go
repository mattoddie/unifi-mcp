package unifi

import (
	"context"
	"fmt"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
)

// The UniFi OS endpoints the client may read. Everything else outside the
// Network application stays out of reach.
const (
	// ConsoleApplications lists the console's applications (Network, Protect...)
	// with their installed version and the update waiting for each.
	ConsoleApplications = "/api/controllers"
	// ConsoleInfo describes the console, including its UniFi OS version and update.
	ConsoleInfo = "/api/info"
)

// ConsoleGet reads one of the UniFi OS endpoints above, which live outside the
// Network application. Their answers hold far more than versions (such as
// camera names), so callers must pick the fields they need and never return
// them whole. Unlike Request it doesn't log in again when a session has
// expired: make a Request first.
func (c *Client) ConsoleGet(ctx context.Context, path string) (any, error) {
	if path != ConsoleApplications && path != ConsoleInfo {
		return nil, &Error{Message: fmt.Sprintf("Refusing to send GET %s: it is outside the Network application", path)}
	}
	if err := c.ensureReady(ctx); err != nil {
		return nil, err
	}
	if !c.IsUnifiOS() {
		return nil, &Error{Message: "This controller doesn't run UniFi OS"}
	}
	res, err := c.send(ctx, "GET", path, &Options{Body: ojson.Undefined}, "")
	if err != nil {
		return nil, err
	}
	return c.parse(res, "GET", path)
}

// IsUnifiOS reports whether the controller runs UniFi OS. It is known once a
// request has succeeded.
func (c *Client) IsUnifiOS() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unifiOS != nil && *c.unifiOS
}
