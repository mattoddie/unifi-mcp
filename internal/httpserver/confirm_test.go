package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattoddie/unifi-mcp/internal/config"
	"github.com/mattoddie/unifi-mcp/internal/tools"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
	"github.com/mattoddie/unifi-mcp/internal/unifi/unifitest"
)

// Over stateless HTTP the question and the answer are separate requests: a current client
// is asked, and an older one, which can't be, needs confirm: true.
func TestConfirmOverHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, version, action string
		confirm               bool
		asked                 int
		isError, deleted      bool
	}{
		{"current client accepts", "", "accept", false, 1, false, true},
		{"current client declines", "", "decline", false, 1, false, false},
		{"older client", "2025-11-25", "accept", false, 0, true, false},
		{"older client with confirm", "2025-11-25", "accept", true, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := unifitest.New(unifitest.Options{Mode: "unifi-os", APIKey: "key123"})
			t.Cleanup(mock.Close)
			mock.Seed("rest", "wlanconf", `[{"_id":"w1","name":"Home"}]`)
			cfg, err := config.Load(config.MapEnv(map[string]string{
				"UNIFI_URL": mock.URL, "UNIFI_API_KEY": "key123", "UNIFI_ALLOW_WRITES": "true", "UNIFI_ALLOW_DELETES": "true",
				"MCP_TRANSPORT": "http", "MCP_AUTH_TOKEN": strings.Repeat("t", 32),
			}))
			if err != nil {
				t.Fatal(err)
			}
			client, err := unifi.New(cfg.Unifi)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			srv := httptest.NewServer(Handler(cfg.HTTP, tools.NewServer(client, cfg.Tools, nil)))
			t.Cleanup(srv.Close)

			asked := 0
			c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, &mcp.ClientOptions{
				ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					asked++
					return &mcp.ElicitResult{Action: tc.action, Content: map[string]any{"confirm": tc.action == "accept"}}, nil
				}})
			ctx := context.Background()
			session, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport{cfg.HTTP.AuthToken}}, DisableStandaloneSSE: true},
				&mcp.ClientSessionOptions{ProtocolVersion: tc.version})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { session.Close() })
			args := map[string]any{"id": "w1"}
			if tc.confirm {
				args["confirm"] = true
			}
			res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "unifi_delete_wlan", Arguments: args})
			if err != nil {
				t.Fatal(err)
			}
			if tc.isError && !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "this client can't ask them") {
				t.Errorf("refused with %s", res.Content[0].(*mcp.TextContent).Text)
			}
			if deleted := len(mock.Store("rest/wlanconf")) == 0; asked != tc.asked || res.IsError != tc.isError || deleted != tc.deleted {
				t.Fatalf("asked %d, error %v, deleted %v; want %d, %v, %v", asked, res.IsError, deleted, tc.asked, tc.isError, tc.deleted)
			}
		})
	}
}
