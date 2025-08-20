// go 1.20+
// go mod init gw && go get github.com/prometheus/client_golang/prometheus ...
package main

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sony/gobreaker"
)

// ====== Config（可换成 YAML/etcd）======
type Route struct {
	Prefix   string
	Backends []string // 简化：轮询
	Timeout  time.Duration
}

var routes = []Route{
	{Prefix: "/api/user", Backends: []string{"http://127.0.0.1:9001"}, Timeout: 1500 * time.Millisecond},
	{Prefix: "/api/order", Backends: []string{"http://127.0.0.1:9002"}, Timeout: 1500 * time.Millisecond},
}

// ====== Metrics ======
var (
	reqTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "gw_requests_total", Help: "total requests"},
		[]string{"route", "code"},
	)
	latency = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{Name: "gw_latency_seconds", Buckets: []float64{.01, .02, .05, .1, .2, .5, 1, 2, 5}},
		[]string{"route"},
	)
	upLatency = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{Name: "gw_upstream_seconds", Buckets: []float64{.005, .01, .02, .05, .1, .2, .5, 1}},
		[]string{"route"},
	)
	inFlight = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{Name: "gw_inflight_requests"},
		[]string{"route"},
	)
	errTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "gw_errors_total"},
		[]string{"route", "stage"}, // stage: "limit"|"breaker"|"proxy"
	)
)

func init() {
	prometheus.MustRegister(reqTotal, latency, upLatency, inFlight, errTotal)
}

// ====== Limiter（令牌桶，按路由）======
type TokenBucket struct {
	capacity int
	tokens   chan struct{}
}

func NewTokenBucket(rps int) *TokenBucket {
	tb := &TokenBucket{capacity: rps, tokens: make(chan struct{}, rps)}
	// 定时补充
	ticker := time.NewTicker(time.Second)
	go func() {
		for range ticker.C {
			for len(tb.tokens) < tb.capacity {
				tb.tokens <- struct{}{}
			}
		}
	}()
	return tb
}
func (t *TokenBucket) Allow() bool {
	select {
	case <-t.tokens:
		return true
	default:
		return false
	}
}

// ====== Router + LB 简易实现 ======
type backendPool struct {
	urls []*url.URL
	i    int
}

func (p *backendPool) next() *url.URL {
	if len(p.urls) == 0 {
		return nil
	}
	u := p.urls[p.i%len(p.urls)]
	p.i++
	return u
}

type routeRuntime struct {
	route   Route
	pool    *backendPool
	limiter *TokenBucket
	breaker *gobreaker.CircuitBreaker
}

// ====== 自定义 Transport（高并发关键：连接池、超时、非默认 TLS）======
func makeTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   300 * time.Millisecond,
		KeepAlive: 120 * time.Second,
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          4096,
		MaxIdleConnsPerHost:   1024,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0,
		ExpectContinueTimeout: 0,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   300 * time.Millisecond,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// ====== 构建 ReverseProxy，注入超时与指标 ======
func makeProxy(rr *routeRuntime) *httputil.ReverseProxy {
	tr := makeTransport()
	director := func(req *http.Request) {
		up := rr.pool.next()
		req.URL.Scheme = up.Scheme
		req.URL.Host = up.Host
		// 可做 Header 注入/改写、X-Request-Id 等
	}
	rp := &httputil.ReverseProxy{
		Director:  director,
		Transport: roundTripperWithMetrics(tr, rr),
		ModifyResponse: func(res *http.Response) error {
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			errTotal.WithLabelValues(rr.route.Prefix, "proxy").Inc()
			http.Error(rw, "bad gateway", http.StatusBadGateway)
		},
		FlushInterval: -1, // 关闭自动 flush，减少上下文切换
	}
	return rp
}

func roundTripperWithMetrics(rt http.RoundTripper, rr *routeRuntime) http.RoundTripper {
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		ctx, cancel := context.WithTimeout(req.Context(), rr.route.Timeout)
		defer cancel()
		req = req.WithContext(ctx)

		t0 := time.Now()
		resp, err := rt.RoundTrip(req)
		upLatency.WithLabelValues(rr.route.Prefix).Observe(time.Since(t0).Seconds())
		return resp, err
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// ====== 主处理：限流 + 熔断 + 反代 + 指标 ======
func handler(rr *routeRuntime) http.HandlerFunc {
	proxy := makeProxy(rr)
	return func(w http.ResponseWriter, r *http.Request) {
		routeLabel := rr.route.Prefix
		if !rr.limiter.Allow() {
			errTotal.WithLabelValues(routeLabel, "limit").Inc()
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		inFlight.WithLabelValues(routeLabel).Inc()
		defer inFlight.WithLabelValues(routeLabel).Dec()

		t0 := time.Now()
		code := http.StatusOK
		_, err := rr.breaker.Execute(func() (any, error) {
			proxy.ServeHTTP(w, r)
			return nil, nil
		})
		if err != nil {
			errTotal.WithLabelValues(routeLabel, "breaker").Inc()
			code = http.StatusServiceUnavailable
			http.Error(w, "unavailable", code)
		}
		latency.WithLabelValues(routeLabel).Observe(time.Since(t0).Seconds())
		reqTotal.WithLabelValues(routeLabel, http.StatusText(code)).Inc()
	}
}

// ====== Boot ======
func main() {
	mux := http.NewServeMux()
	// 注册 metrics
	mux.Handle("/metrics", promhttp.Handler())

	// 路由注册
	for _, rt := range routes {
		pool := &backendPool{}
		for _, raw := range rt.Backends {
			u, _ := url.Parse(raw)
			pool.urls = append(pool.urls, u)
		}
		rr := &routeRuntime{
			route:   rt,
			pool:    pool,
			limiter: NewTokenBucket(5000), // 每路由基线 RPS；按需调
			breaker: gobreaker.NewCircuitBreaker(gobreaker.Settings{
				Name:     rt.Prefix,
				Interval: 30 * time.Second,
				Timeout:  3 * time.Second,
				ReadyToTrip: func(c gobreaker.Counts) bool { // 错误率触发
					total := c.Requests
					if total < 50 {
						return false
					}
					return float64(c.TotalFailures)/float64(total) > 0.2
				},
			}),
		}
		mux.Handle(rt.Prefix+"/", http.StripPrefix(rt.Prefix, handler(rr)))
	}

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 200 * time.Millisecond,
	}
	log.Println("gateway on :8080")
	log.Fatal(srv.ListenAndServe())
}
