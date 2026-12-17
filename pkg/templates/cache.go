package templates

import "sync"

// respCache is a size-bounded, single-flight cache: the first caller for a key
// performs the exchange, concurrent callers for the same key wait for it, and
// later callers get the stored result. Only one request per distinct key is ever sent.
type respCache struct {
	mu    sync.Mutex
	m     map[string]*cacheEntry
	order []string
	bytes int64
	max   int64
}

type cacheEntry struct {
	done chan struct{}
	val  any
	err  error
	size int64
}

func newRespCache(max int64) *respCache {
	if max <= 0 {
		max = 64 << 20
	}
	return &respCache{m: map[string]*cacheEntry{}, max: max}
}

// do returns the cached value for key or computes it with fn (which also reports a size estimate).
func (c *respCache) do(key string, fn func() (any, int64, error)) (val any, err error, hit bool) {
	c.mu.Lock()
	if e, ok := c.m[key]; ok {
		c.mu.Unlock()
		<-e.done
		return e.val, e.err, true
	}
	e := &cacheEntry{done: make(chan struct{})}
	c.m[key] = e
	c.order = append(c.order, key)
	c.mu.Unlock()

	e.val, e.size, e.err = nil, 0, nil
	v, size, ferr := fn()
	e.val, e.size, e.err = v, size, ferr
	close(e.done)

	c.mu.Lock()
	c.bytes += size
	for i := 0; c.bytes > c.max && i < len(c.order); {
		old := c.order[i]
		if old == key {
			i++
			continue
		}
		oe := c.m[old]
		select {
		case <-oe.done:
			c.bytes -= oe.size
			delete(c.m, old)
			c.order = append(c.order[:i], c.order[i+1:]...)
		default:
			i++ // still in flight; keep
		}
	}
	c.mu.Unlock()
	return v, ferr, false
}

func (c *respCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}
