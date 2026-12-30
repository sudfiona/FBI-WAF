package responsepage

import (
	"container/list"
	"html/template"
	"sync"
)

const maxPreparedConfigs = 32

type preparedConfig struct {
	// block, error, challenge; nil selects the once-parsed built-in template.
	templates [3]*template.Template
}

type cacheEntry struct {
	config   Config
	prepared *preparedConfig
}

// Config contains only comparable string fields, so the complete value is the
// cache key. Changing even an unused template or a contact URL forces validation.
// No request values (trace IDs, widget HTML, status) are retained in this cache.
type preparedCache struct {
	mu      sync.Mutex
	entries map[Config]*list.Element
	recent  list.List
}

var renderCache preparedCache

func (c *preparedCache) get(config Config) (*preparedConfig, error) {
	c.mu.Lock()
	if element := c.entries[config]; element != nil {
		c.recent.MoveToFront(element)
		prepared := element.Value.(cacheEntry).prepared
		c.mu.Unlock()
		return prepared, nil
	}
	c.mu.Unlock()

	// Parse misses outside the lock so cached high-frequency responses do not
	// wait for an unrelated theme to compile. Failed validation is never stored.
	prepared, err := prepareConfig(config)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Concurrent misses may have prepared the same configuration. Reuse the
	// winner, keeping exactly one immutable entry for a complete configuration.
	if element := c.entries[config]; element != nil {
		c.recent.MoveToFront(element)
		return element.Value.(cacheEntry).prepared, nil
	}
	if c.entries == nil {
		c.entries = make(map[Config]*list.Element)
	}
	if len(c.entries) == maxPreparedConfigs {
		oldest := c.recent.Back()
		delete(c.entries, oldest.Value.(cacheEntry).config)
		c.recent.Remove(oldest)
	}
	c.entries[config] = c.recent.PushFront(cacheEntry{config, prepared})
	return prepared, nil
}

var defaultOnce sync.Once
var defaultTemplate *template.Template
var defaultTemplateError error

func builtInTemplate() (*template.Template, error) {
	defaultOnce.Do(func() {
		defaultTemplate, defaultTemplateError = template.New("default").Parse(defaultHTML)
	})
	return defaultTemplate, defaultTemplateError
}
