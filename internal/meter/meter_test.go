package meter

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func TestReports(t *testing.T) {
	for _, delta := range []bool{false, true} {
		counts = map[key]int64{}
		code, got, auth := 200, int64(-1), ""
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			var d metrics.MetricsData
			if err := proto.Unmarshal(b, &d); err != nil {
				t.Error(err)
			}
			auth = r.Header.Get("Dd-Api-Key")
			for _, m := range d.ResourceMetrics[0].ScopeMetrics[0].Metrics {
				if m.Name == "x" {
					got = m.GetSum().DataPoints[0].GetAsInt()
				}
			}
			w.WriteHeader(code)
		}))
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", s.URL)
		t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "dd-api-key=abc%3D")
		e, err := FromEnv("h")
		if err != nil {
			t.Fatal(err)
		}
		e.Delta = delta
		step := func(add int, answer int, want int64) {
			for range add {
				Add("x", "a", "b")
			}
			code = answer
			if err := e.Send(context.Background()); (err == nil) != (answer == 200) {
				t.Error("answer", answer, "gave", err)
			}
			if got != want {
				t.Errorf("delta %v: reported %d, want %d", delta, got, want)
			}
		}
		step(3, 200, 3)
		if delta {
			step(2, 503, 2)
			step(1, 200, 3) // nothing was lost by the failure
			step(0, 200, 0)
		} else {
			step(2, 503, 5)
			step(1, 200, 6)
		}
		if auth != "abc=" {
			t.Error("header", auth)
		}
		s.Close()
	}
}

func TestSettings(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "https://otlp.datadoghq.com/v1/metrics")
	if e, err := FromEnv("h"); err != nil || !e.Delta {
		t.Error("Datadog would throw our numbers away", err)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://collector.example.com:4318/v1/metrics")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "k=v")
	if _, err := FromEnv("h"); err == nil {
		t.Error("a key would travel readable")
	}
}
