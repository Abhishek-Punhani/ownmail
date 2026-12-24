// Package meter counts what the server does and reports it with OpenTelemetry (OTLP over
// HTTP), which Datadog, SigNoz, Grafana and others understand. Only numbers leave: no
// addresses, no subjects, no names of people.
package meter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	common "go.opentelemetry.io/proto/otlp/common/v1"
	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

type key struct{ name, attr, value string }

var (
	mu     sync.Mutex
	counts = map[key]int64{}
)

// Add counts one event. Attributes must come from a short fixed list: each new value is a
// new line that the monitoring service keeps, and often charges for.
func Add(name, attr, value string) {
	mu.Lock()
	defer mu.Unlock()
	if k := (key{name, attr, value}); counts[k] > 0 || len(counts) < 500 {
		counts[k]++
	}
}

// Exporter sends the numbers. Its settings are the standard OTEL_ variables.
type Exporter struct {
	URL      string
	Headers  map[string]string
	Delta    bool // report the change since the last report, not the total
	Every    time.Duration
	Host     string
	Gauges   func() map[string]int64
	client   http.Client
	start    time.Time
	from     time.Time
	reported map[key]int64
}

// FromEnv returns nil if no address is set.
func FromEnv(host string) (*Exporter, error) {
	get := func(names ...string) string {
		for _, n := range names {
			if v := strings.TrimSpace(os.Getenv(n)); v != "" {
				return v
			}
		}
		return ""
	}
	e := &Exporter{Host: host, Headers: map[string]string{}, Every: time.Minute}
	if e.URL = get("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"); e.URL == "" {
		base := get("OTEL_EXPORTER_OTLP_ENDPOINT")
		if base == "" {
			return nil, nil
		}
		e.URL = strings.TrimRight(base, "/") + "/v1/metrics"
	}
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("the OTEL endpoint must be an address such as https://collector.example.com:4318")
	}
	if p := get("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "OTEL_EXPORTER_OTLP_PROTOCOL"); p != "" && p != "http/protobuf" {
		return nil, fmt.Errorf("OTEL protocol %s is not supported; use http/protobuf", p)
	}
	for _, name := range []string{"OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_METRICS_HEADERS"} {
		for h := range strings.SplitSeq(os.Getenv(name), ",") {
			if k, v, ok := strings.Cut(h, "="); ok {
				if v, err = url.PathUnescape(strings.TrimSpace(v)); err != nil {
					return nil, errors.New(name + " cannot be read")
				}
				e.Headers[strings.TrimSpace(k)] = v
			}
		}
	}
	if len(e.Headers) > 0 && u.Scheme != "https" && !local(u.Hostname()) {
		return nil, errors.New("the OTEL headers hold a key, so the endpoint must be https")
	}
	// Datadog says "success" to totals and then throws them away.
	e.Delta = strings.EqualFold(get("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE"), "delta") || strings.HasPrefix(u.Hostname(), "otlp.") && (strings.Contains(u.Hostname(), "datadoghq") || strings.Contains(u.Hostname(), "ddog"))
	return e, nil
}

func local(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

func text(k, v string) *common.KeyValue {
	return &common.KeyValue{Key: k, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: v}}}
}

func (e *Exporter) report(now time.Time) (*metrics.MetricsData, map[key]int64) {
	mu.Lock()
	all := map[key]int64{}
	for k, v := range counts {
		all[k] = v
	}
	mu.Unlock()
	how, from := metrics.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE, e.start
	if e.Delta {
		how, from = metrics.AggregationTemporality_AGGREGATION_TEMPORALITY_DELTA, e.from
	}
	sums := map[string]*metrics.Sum{}
	var out []*metrics.Metric
	for k, v := range all {
		if e.Delta {
			v -= e.reported[k]
		}
		s := sums[k.name]
		if s == nil {
			s = &metrics.Sum{IsMonotonic: true, AggregationTemporality: how}
			sums[k.name] = s
			out = append(out, &metrics.Metric{Name: k.name, Unit: "1", Data: &metrics.Metric_Sum{Sum: s}})
		}
		s.DataPoints = append(s.DataPoints, &metrics.NumberDataPoint{Attributes: []*common.KeyValue{text(k.attr, k.value)},
			StartTimeUnixNano: uint64(from.UnixNano()), TimeUnixNano: uint64(now.UnixNano()), Value: &metrics.NumberDataPoint_AsInt{AsInt: v}})
	}
	g := map[string]int64{}
	if e.Gauges != nil {
		g = e.Gauges()
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	g["ownmail.memory.used"], g["ownmail.uptime"] = int64(m.HeapInuse), int64(now.Sub(e.start).Seconds())
	for k, v := range g {
		out = append(out, &metrics.Metric{Name: k, Data: &metrics.Metric_Gauge{Gauge: &metrics.Gauge{DataPoints: []*metrics.NumberDataPoint{
			{TimeUnixNano: uint64(now.UnixNano()), Value: &metrics.NumberDataPoint_AsInt{AsInt: v}}}}}})
	}
	slices.SortFunc(out, func(a, b *metrics.Metric) int { return strings.Compare(a.Name, b.Name) })
	return &metrics.MetricsData{ResourceMetrics: []*metrics.ResourceMetrics{{
		Resource:     &resource.Resource{Attributes: []*common.KeyValue{text("service.name", "ownmail"), text("host.name", e.Host)}},
		ScopeMetrics: []*metrics.ScopeMetrics{{Scope: &common.InstrumentationScope{Name: "ownmail"}, Metrics: out}},
	}}}, all
}

// Send reports once. After a failure nothing is lost: the next report covers both times.
func (e *Exporter) Send(ctx context.Context) error {
	now := time.Now()
	if e.start.IsZero() {
		e.start, e.from, e.reported = now, now, map[key]int64{}
	}
	d, all := e.report(now)
	b, err := proto.Marshal(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "POST", e.URL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/x-protobuf")
	for k, v := range e.Headers {
		r.Header.Set(k, v)
	}
	e.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // the key stays with one server
	a, err := e.client.Do(r)
	if err != nil {
		return errors.New("the monitoring service cannot be reached")
	}
	defer a.Body.Close()
	io.Copy(io.Discard, io.LimitReader(a.Body, 64<<10))
	if a.StatusCode/100 != 2 {
		return fmt.Errorf("the monitoring service answered %d", a.StatusCode)
	}
	e.from, e.reported = now, all
	return nil
}

func (e *Exporter) Run(ctx context.Context) {
	bad := false
	send := func(ctx context.Context) {
		err := e.Send(ctx)
		if err != nil && !bad { // once, not every minute
			slog.Warn("cannot report numbers", "why", err)
		} else if err == nil && bad {
			slog.Info("reporting numbers again")
		}
		bad = err != nil
	}
	send(ctx)
	t := time.NewTicker(e.Every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			send(ctx)
		case <-ctx.Done():
			last, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			e.Send(last)
			return
		}
	}
}

// Log counts errors on their way into the log.
type Log struct{ slog.Handler }

func (l Log) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		Add("ownmail.log.problems", "level", strings.ToLower(r.Level.String()))
	}
	return l.Handler.Handle(ctx, r)
}
func (l Log) WithAttrs(a []slog.Attr) slog.Handler { return Log{l.Handler.WithAttrs(a)} }
func (l Log) WithGroup(n string) slog.Handler      { return Log{l.Handler.WithGroup(n)} }
