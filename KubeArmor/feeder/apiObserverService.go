// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

// Package feeder: apiObserverService.go implements the gRPC streaming
// service for API observability events.

package feeder

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/kubearmor/api-events-proto/golang"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	kg "github.com/kubearmor/KubeArmor/KubeArmor/log"
)

// ═══════════════════════════════════════════════════════════════════════════
// APIObserverService — gRPC service + internal event bus + bounded metrics
// ═══════════════════════════════════════════════════════════════════════════

const (
	dropLogInterval     = 10 * time.Second
	maxTrackedEndpoints = 1024
	latencySampleCap    = 256
	topEndpointsLimit   = 20
)

type endpointStats struct {
	method      string
	path        string
	count       uint64
	latencySum  uint64
	samples     [latencySampleCap]uint32
	sampleCount int
	sampleIdx   int
}

func (e *endpointStats) record(latencyMs uint32) {
	e.count++
	e.latencySum += uint64(latencyMs)
	e.samples[e.sampleIdx] = latencyMs
	e.sampleIdx = (e.sampleIdx + 1) % latencySampleCap
	if e.sampleCount < latencySampleCap {
		e.sampleCount++
	}
}

func (e *endpointStats) avgP95P99() (avg, p95, p99 float64) {
	if e.count == 0 {
		return 0, 0, 0
	}
	avg = float64(e.latencySum) / float64(e.count)
	if e.sampleCount == 0 {
		return avg, 0, 0
	}
	cp := make([]uint32, e.sampleCount)
	copy(cp, e.samples[:e.sampleCount])
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	p95Idx := int(float64(len(cp)-1) * 0.95)
	p99Idx := int(float64(len(cp)-1) * 0.99)
	return avg, float64(cp[p95Idx]), float64(cp[p99Idx])
}

type apiMetricsAggregator struct {
	mu               sync.Mutex
	totalEvents      uint64
	errorEvents      uint64
	eventsByProtocol map[string]uint64
	eventsByStatus   map[string]uint64
	endpoints        map[string]*endpointStats
}

func newAPIMetricsAggregator() *apiMetricsAggregator {
	return &apiMetricsAggregator{
		eventsByProtocol: make(map[string]uint64),
		eventsByStatus:   make(map[string]uint64),
		endpoints:        make(map[string]*endpointStats),
	}
}

func (m *apiMetricsAggregator) record(event *pb.APIEvent) {
	if event == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.totalEvents++
	if event.Protocol != "" {
		m.eventsByProtocol[event.Protocol]++
	}

	if res := event.GetResponse(); res != nil && res.StatusCode > 0 {
		statusKey := fmt.Sprintf("%dxx", res.StatusCode/100)
		m.eventsByStatus[statusKey]++
		if res.StatusCode >= 400 || res.GrpcStatusCode != 0 {
			m.errorEvents++
		}
	} else if dnsResp := event.GetDnsResponse(); dnsResp != nil {
		statusKey := dnsResp.RcodeName
		if statusKey == "" {
			statusKey = fmt.Sprintf("rcode_%d", dnsResp.Rcode)
		}
		m.eventsByStatus[statusKey]++
		if dnsResp.Rcode != 0 {
			m.errorEvents++
		}
	}

	var method, path string
	if req := event.GetRequest(); req != nil {
		method = req.Method
		path = req.Path
	} else if dnsReq := event.GetDnsRequest(); dnsReq != nil {
		method = dnsReq.QueryType
		path = dnsReq.QueryName
	}
	if method != "" || path != "" {
		key := method + " " + path
		es, ok := m.endpoints[key]
		if !ok && len(m.endpoints) < maxTrackedEndpoints {
			es = &endpointStats{method: method, path: path}
			m.endpoints[key] = es
		}
		if es != nil {
			es.record(event.LatencyMs)
		}
	}
}

func (m *apiMetricsAggregator) snapshot() *pb.APIObserverMetrics {
	m.mu.Lock()
	defer m.mu.Unlock()

	byProto := make(map[string]uint64, len(m.eventsByProtocol))
	for k, v := range m.eventsByProtocol {
		byProto[k] = v
	}
	byStatus := make(map[string]uint64, len(m.eventsByStatus))
	for k, v := range m.eventsByStatus {
		byStatus[k] = v
	}

	allEndpoints := make([]*pb.EndpointMetric, 0, len(m.endpoints))
	avgByEndpoint := make(map[string]float64, len(m.endpoints))
	for key, es := range m.endpoints {
		avg, p95, p99 := es.avgP95P99()
		avgByEndpoint[key] = avg
		allEndpoints = append(allEndpoints, &pb.EndpointMetric{
			Method:       es.method,
			Path:         es.path,
			RequestCount: es.count,
			AvgLatencyMs: avg,
			P95LatencyMs: p95,
			P99LatencyMs: p99,
		})
	}
	sort.Slice(allEndpoints, func(i, j int) bool {
		if allEndpoints[i].RequestCount != allEndpoints[j].RequestCount {
			return allEndpoints[i].RequestCount > allEndpoints[j].RequestCount
		}
		return allEndpoints[i].Path < allEndpoints[j].Path
	})
	if len(allEndpoints) > topEndpointsLimit {
		allEndpoints = allEndpoints[:topEndpointsLimit]
	}

	var errRate float64
	if m.totalEvents > 0 {
		errRate = float64(m.errorEvents) / float64(m.totalEvents)
	}

	return &pb.APIObserverMetrics{
		Timestamp:            time.Now().UTC().Format(time.RFC3339),
		TotalEvents:          m.totalEvents,
		EventsByProtocol:     byProto,
		EventsByStatus:       byStatus,
		TopEndpoints:         allEndpoints,
		AvgLatencyByEndpoint: avgByEndpoint,
		ErrorRate:            errRate,
	}
}

type APIObserverService struct {
	pb.UnimplementedAPIObserverServiceServer

	subscribers   map[string]*apiEventSubscriber
	subscribersMu sync.RWMutex

	metrics *apiMetricsAggregator

	// running is a pointer to the feeder's atomic Running flag so that
	// GetAPIEvents sees the live value set by DestroyFeeder.
	running *atomic.Bool

	// enabled tracks whether the API Observer subsystem is enabled.
	// When false, GetAPIEvents and GetAPIMetrics return Unavailable immediately
	// instead of hanging forever.
	enabled atomic.Bool
}

type apiEventSubscriber struct {
	id          string
	filter      *pb.APIEventFilter
	ch          chan *pb.APIEvent
	ctx         context.Context
	cancel      context.CancelFunc
	dropped     atomic.Uint64
	lastDropLog atomic.Int64 // unix nanos of last drop warning
}

func NewAPIObserverService(running *atomic.Bool) *APIObserverService {
	svc := &APIObserverService{
		subscribers: make(map[string]*apiEventSubscriber),
		metrics:     newAPIMetricsAggregator(),
		running:     running,
	}
	svc.enabled.Store(true)
	return svc
}

// SetEnabled sets whether the API Observer subsystem is active.
func (s *APIObserverService) SetEnabled(enabled bool) {
	s.enabled.Store(enabled)
}

func (s *APIObserverService) GetAPIMetrics(
	_ context.Context,
	_ *pb.MetricsRequest,
) (*pb.APIObserverMetrics, error) {
	if !s.running.Load() {
		return nil, status.Error(codes.Unavailable, "API Observer service is not running")
	}
	if !s.enabled.Load() {
		return nil, status.Error(codes.Unavailable, "API Observer is disabled")
	}
	return s.metrics.snapshot(), nil
}

func (s *APIObserverService) GetAPIEvents(
	filter *pb.APIEventFilter,
	stream grpc.ServerStreamingServer[pb.APIEvent],
) error {
	if !s.running.Load() {
		return status.Error(codes.Unavailable, "API Observer service is not running")
	}
	if !s.enabled.Load() {
		return status.Error(codes.Unavailable, "API Observer is disabled")
	}
	sub := s.createSubscriber(filter, stream.Context())
	defer s.removeSubscriber(sub)

	kg.Printf("API event subscriber connected: id=%s filter=%v", sub.id, filter)

	for {
		select {
		case event, ok := <-sub.ch:
			if !ok {
				return nil
			}
			if err := stream.Send(event); err != nil {
				kg.Warnf("Error sending to subscriber %s: %v", sub.id, err)
				return err
			}
		case <-sub.ctx.Done():
			return sub.ctx.Err()
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal API — called by feeder.PushAPIEvent
// ═══════════════════════════════════════════════════════════════════════════

func (s *APIObserverService) PublishEvent(event *pb.APIEvent) {
	if s.metrics != nil {
		s.metrics.record(event)
	}

	s.subscribersMu.RLock()
	defer s.subscribersMu.RUnlock()

	for _, sub := range s.subscribers {
		if !matchesFilter(event, sub.filter) {
			continue
		}
		select {
		case sub.ch <- event:
		default:
			totalDropped := sub.dropped.Add(1)
			now := time.Now().UnixNano()
			last := sub.lastDropLog.Load()
			if now-last >= int64(dropLogInterval) && sub.lastDropLog.CompareAndSwap(last, now) {
				kg.Warnf("Subscriber %s channel full, dropped %d API event(s) so far", sub.id, totalDropped)
			}
		}
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// Subscriber lifecycle
// ═══════════════════════════════════════════════════════════════════════════

func (s *APIObserverService) createSubscriber(
	filter *pb.APIEventFilter,
	parentCtx context.Context,
) *apiEventSubscriber {
	ctx, cancel := context.WithCancel(parentCtx)
	sub := &apiEventSubscriber{
		id:     uuid.New().String()[:16],
		filter: filter,
		ch:     make(chan *pb.APIEvent, 1024),
		ctx:    ctx,
		cancel: cancel,
	}
	s.subscribersMu.Lock()
	s.subscribers[sub.id] = sub
	s.subscribersMu.Unlock()
	return sub
}

func (s *APIObserverService) removeSubscriber(sub *apiEventSubscriber) {
	sub.cancel()
	s.subscribersMu.Lock()
	delete(s.subscribers, sub.id)
	s.subscribersMu.Unlock()
	close(sub.ch)
	kg.Printf("API event subscriber disconnected: %s", sub.id)
}

// ═══════════════════════════════════════════════════════════════════════════
// Filter matching
// ═══════════════════════════════════════════════════════════════════════════

func matchesFilter(event *pb.APIEvent, f *pb.APIEventFilter) bool {
	if f == nil {
		return true
	}
	if f.Namespace != "" {
		ns := ""
		if event.Source != nil {
			ns = event.Source.Namespace
		}
		if ns != f.Namespace {
			return false
		}
	}
	if f.PodName != "" {
		pod := ""
		if event.Source != nil {
			pod = event.Source.Name
		}
		if !wildcardMatch(pod, f.PodName) {
			return false
		}
	}
	if len(f.Protocols) > 0 && !protocolListMatches(f.Protocols, event.Protocol) {
		return false
	}
	if len(f.Methods) > 0 {
		method := ""
		if req := event.GetRequest(); req != nil {
			method = req.Method
		}
		if !sliceContains(f.Methods, method) {
			return false
		}
	}
	if len(f.StatusPatterns) > 0 {
		code := ""
		if res := event.GetResponse(); res != nil {
			code = fmt.Sprintf("%d", res.StatusCode)
		}
		matched := false
		for _, p := range f.StatusPatterns {
			if statusPatternMatch(code, p) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if f.MinDurationMs > 0 {
		if int64(event.LatencyMs) < f.MinDurationMs {
			return false
		}
	}
	return true
}

// ═══════════════════════════════════════════════════════════════════════════
// Pure utility functions
// ═══════════════════════════════════════════════════════════════════════════

// protocolMatches matches an event protocol (e.g. "HTTP/1.1", "HTTP/2", "gRPC",
// "DNS/UDP") against a filter string using case-insensitive exact match OR
// protocol family prefix match (e.g. "HTTP" matches "HTTP/1.0", "HTTP/1.1",
// "HTTP/2"; "DNS" matches "DNS/UDP", "DNS/TCP").
func protocolMatches(filterProto, eventProto string) bool {
	if strings.EqualFold(filterProto, eventProto) {
		return true
	}
	if filterProto == "" {
		return false
	}
	fp := strings.ToUpper(filterProto)
	ep := strings.ToUpper(eventProto)
	return strings.HasPrefix(ep, fp+"/")
}

func protocolListMatches(slice []string, eventProto string) bool {
	for _, v := range slice {
		if protocolMatches(v, eventProto) {
			return true
		}
	}
	return false
}

func wildcardMatch(value, pattern string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	return value == pattern
}

func statusPatternMatch(code, pattern string) bool {
	if len(pattern) == 3 && pattern[1] == 'x' && pattern[2] == 'x' {
		return len(code) > 0 && code[0] == pattern[0]
	}
	return code == pattern
}

func sliceContains(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
