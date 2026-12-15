package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/registry"
	"github.com/go-gost/x/service"
)

type nilStatusService struct{}

func (nilStatusService) Addr() net.Addr          { return nil }
func (nilStatusService) Serve() error            { return nil }
func (nilStatusService) Close() error            { return nil }
func (nilStatusService) Status() *service.Status { return nil }

func TestGetServiceStatsConcurrentUpdateAndNilStatus(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := config.Global()
	t.Cleanup(func() {
		config.Set(prev)
		registry.ServiceRegistry().Unregister("svc-nil-status")
	})

	_ = registry.ServiceRegistry().Register("svc-nil-status", nilStatusService{})
	config.Set(&config.Config{
		Services: []*config.ServiceConfig{
			{
				Name:     "svc-nil-status",
				Addr:     ":18080",
				Listener: &config.ListenerConfig{Type: "tcp"},
				Metadata: map[string]any{"enableStats": true},
			},
		},
	})

	r := gin.New()
	r.GET("/config/service-stats", getServiceStats)

	// Concurrently mutate Global().Services in-place (just like updateService)
	// while polling GET /config/service-stats to verify zero data races and nil-Status safety.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 64; i++ {
			_ = config.OnUpdate(func(c *config.Config) error {
				if len(c.Services) > 0 {
					c.Services[0] = &config.ServiceConfig{
						Name:     "svc-nil-status",
						Addr:     ":18080",
						Listener: &config.ListenerConfig{Type: "tcp"},
						Metadata: map[string]any{"enableStats": i%2 == 0},
					}
				}
				return nil
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 64; i++ {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/config/service-stats", nil)
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("unexpected status %d", w.Code)
				return
			}
			var snap serviceStatsSnapshot
			if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
				t.Errorf("invalid json: %v", err)
				return
			}
			if len(snap.Services) != 1 || snap.Services[0].Name != "svc-nil-status" {
				t.Errorf("unexpected snapshot: %+v", snap)
				return
			}
		}
	}()
	wg.Wait()
}
