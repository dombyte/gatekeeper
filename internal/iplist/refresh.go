package iplist

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gaissmai/bart"
)

// Retry backoff of a failing URL source: 1 minute, doubling up to its refresh interval.
const (
	retryBase      = time.Minute
	maxRetryDouble = 10
)

// urlState is a URL source and its refresher. The refresher goroutine owns src after
// the first fetch; table and status are published under mu.
type urlState struct {
	src     *URLSource
	refresh time.Duration
	kick    chan struct{}
	cancel  context.CancelFunc
	done    chan struct{}

	mu     sync.Mutex
	table  *bart.Lite
	status SourceStatus
}

// urlKey identifies a URL source by all its settings, so a changed setting starts a new
// source.
func urlKey(s SourceSpec) string {
	headers := make([]string, 0, len(s.Headers))
	for k, v := range s.Headers {
		headers = append(headers, k+"="+v)
	}
	sort.Strings(headers)
	return fmt.Sprintf("%s|%d|%s|%s|%s", s.URL, s.MaxSize, s.Refresh, s.Timeout,
		strings.Join(headers, "\x00"))
}

// startURL fetches a new URL source (its cached copy is the fallback) and starts its
// refresher.
func (r *Registry) startURL(ctx context.Context, key string, spec SourceSpec) (*urlState, error) {
	src, err := newURLSource(URLSettings{
		URL: spec.URL, MaxSize: spec.MaxSize, Timeout: spec.Timeout, Headers: spec.Headers,
	}, r.d.Client, r.cache)
	if err != nil {
		return nil, err
	}
	st := &urlState{
		src: src, refresh: spec.Refresh, kick: make(chan struct{}, 1),
		status: SourceStatus{Kind: KindURL, Location: Redact(spec.URL)},
	}
	if err := src.loadCache(); err != nil && !errors.Is(err, errNoCache) {
		r.d.Log.Warn().Str("source", st.status.Location).Err(err).Msg("cached copy unusable")
	}
	_, fetchErr := r.fetch(ctx, st)
	if src.table == nil {
		return nil, fmt.Errorf("%w: %w", errNoData, fetchErr)
	}
	if fetchErr != nil {
		r.d.Log.Warn().Str("source", st.status.Location).Err(fetchErr).
			Msg("fetch failed, using the cached copy")
		st.useCached()
	}
	r.urls[key] = st
	r.startRefresher(st)
	return st, nil
}

// startRefresher starts the goroutine that refetches st on its schedule.
func (r *Registry) startRefresher(st *urlState) {
	ctx, cancel := context.WithCancel(r.ctx)
	st.cancel, st.done = cancel, make(chan struct{})
	if r.s.NoRefresh {
		close(st.done)
		return
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer close(st.done)
		r.refreshLoop(ctx, st)
	}()
}

// refreshLoop fetches st every refresh interval (sooner after a failure, or when kicked)
// until ctx ends.
func (r *Registry) refreshLoop(ctx context.Context, st *urlState) {
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-st.kick:
		case <-r.d.Clock.After(retryDelay(st.refresh, failures)):
		}
		changed, err := r.fetch(ctx, st)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			failures++
			r.d.Log.Warn().Str("source", st.status.Location).Err(err).
				Msg("list source fetch failed, keeping the last good data")
		} else {
			failures = 0
		}
		r.notify(changed)
	}
}

// retryDelay returns the wait before the next fetch after failures failed ones.
func retryDelay(refresh time.Duration, failures int) time.Duration {
	if failures == 0 {
		return refresh
	}
	d := retryBase << min(failures-1, maxRetryDouble)
	return min(d, refresh)
}

// fetch fetches st and publishes the result. A failed cache write is logged, not
// failed: the new data is valid.
func (r *Registry) fetch(ctx context.Context, st *urlState) (bool, error) {
	changed, err := st.src.fetch(ctx)
	if errors.Is(err, errCacheWrite) {
		r.d.Log.Warn().Str("source", st.status.Location).Err(err).Msg("list cache not written")
		err = nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err != nil {
		st.status.Up, st.status.LastError = false, err.Error()
		st.status.Errors++
		return false, err
	}
	if changed || st.table == nil {
		st.src.table.Aggregate()
		st.table = st.src.table
	}
	st.status.Up, st.status.LastError = true, ""
	st.status.Entries = st.table.Size()
	st.status.LastSuccess = r.d.Clock.Now()
	return changed, nil
}

// useCached publishes the cached copy loaded before a failed first fetch.
func (st *urlState) useCached() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.src.table.Aggregate()
	st.table = st.src.table
	st.status.Entries = st.table.Size()
}

// current returns the published table and status.
func (st *urlState) current() (*bart.Lite, SourceStatus, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.table, st.status, nil
}

// stop ends the refresher and waits for it.
func (st *urlState) stop() {
	st.cancel()
	<-st.done
}
