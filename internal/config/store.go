// 文件职责：提供配置线程安全原子快照存储（Store）、基于 mtime/size 文件指纹的按需热加载与原子更新发布。
package config

import (
	"cmp"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type StoreOption func(*storeConfig)
type storeConfig struct {
	initial *Config
	hasInit bool
	loadFn  func(path string) (*Config, error)
	saveFn  func(path string, cfg *Config) error
}

func WithInitialConfig(cfg *Config) StoreOption {
	return func(sc *storeConfig) {
		if cfg != nil {
			sc.initial, sc.hasInit = cfg, true
		}
	}
}
func WithLoader(fn func(path string) (*Config, error)) StoreOption {
	return func(sc *storeConfig) { sc.loadFn = fn }
}
func WithSaver(fn func(path string, cfg *Config) error) StoreOption {
	return func(sc *storeConfig) { sc.saveFn = fn }
}

type Store struct {
	mu      sync.Mutex
	snap    atomic.Pointer[Config]
	rev     atomic.Uint64
	path    string
	modTime time.Time
	size    int64
	hasStat bool
	lastErr error
	loadFn  func(path string) (*Config, error)
	saveFn  func(path string, cfg *Config) error
}

func NewStore(path string, opts ...StoreOption) *Store {
	sc := storeConfig{loadFn: Load, saveFn: Save}
	for _, opt := range opts {
		if opt != nil {
			opt(&sc)
		}
	}
	if sc.loadFn == nil {
		sc.loadFn = Load
	}
	if sc.saveFn == nil {
		sc.saveFn = Save
	}
	s := &Store{path: path, loadFn: sc.loadFn, saveFn: sc.saveFn}
	s.snap.Store(&Config{})
	if sc.hasInit && sc.initial != nil {
		s.Set(sc.initial)
		return s
	}
	if strings.TrimSpace(path) != "" {
		if loaded, err := s.loadFn(path); err == nil && loaded != nil {
			s.commitLoadedLocked(loaded)
		} else if err != nil {
			s.lastErr = err
		}
	}
	return s
}
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}
func (s *Store) Revision() uint64 {
	if s == nil {
		return 0
	}
	return s.rev.Load()
}
func (s *Store) Get() *Config {
	if s != nil {
		if cfg := s.snap.Load(); cfg != nil {
			return cfg
		}
	}
	return &Config{}
}
func (s *Store) GetClone() *Config { return s.Get().Clone() }
func (s *Store) ReloadIfChanged(force bool) (bool, *Config) {
	if s == nil {
		return false, &Config{}
	}
	curRev := s.rev.Load()
	if fresh, err := s.loadLatestInternal(force); err == nil && fresh != nil {
		return s.rev.Load() != curRev, fresh
	}
	return false, s.Get()
}
func (s *Store) LoadLatest() (*Config, error) {
	if s == nil {
		return nil, fmt.Errorf("nil config store")
	}
	return s.loadLatestInternal(false)
}
func (s *Store) loadLatestInternal(force bool) (*Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(s.path) == "" {
		if s.rev.Load() > 0 {
			return s.Get(), nil
		}
		return nil, fmt.Errorf("empty config path")
	}
	fi, statErr := os.Stat(s.path)
	if statErr != nil {
		s.lastErr = fmt.Errorf("read config file: %w", statErr)
		return nil, s.lastErr
	}
	if !force && s.hasStat && s.rev.Load() > 0 && s.lastErr == nil && fi.ModTime().Equal(s.modTime) && fi.Size() == s.size {
		return s.Get(), nil
	}
	fresh, err := s.loadFn(s.path)
	if err != nil {
		s.lastErr = err
		return nil, err
	}
	if fresh == nil {
		s.lastErr = fmt.Errorf("loaded nil config")
		return nil, s.lastErr
	}
	cloned := fresh.Clone()
	cloned.sourcePath = cmp.Or(cloned.sourcePath, s.path)
	s.snap.Store(cloned)
	s.rev.Add(1)
	s.modTime, s.size, s.hasStat, s.lastErr = fi.ModTime(), fi.Size(), true, nil
	return cloned, nil
}
func (s *Store) commitLoadedLocked(cfg *Config) {
	cloned := cfg.Clone()
	cloned.sourcePath = cmp.Or(cloned.sourcePath, s.path)
	s.snap.Store(cloned)
	s.rev.Add(1)
	s.refreshStatLocked()
	s.lastErr = nil
}
func (s *Store) refreshStatLocked() {
	if strings.TrimSpace(s.path) != "" {
		if fi, err := os.Stat(s.path); err == nil {
			s.modTime, s.size, s.hasStat = fi.ModTime(), fi.Size(), true
			return
		}
	}
	s.modTime, s.size, s.hasStat = time.Time{}, 0, false
}
func (s *Store) Set(cfg *Config) {
	if s == nil || cfg == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitLoadedLocked(cfg)
}
func (s *Store) Invalidate() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modTime, s.size, s.hasStat, s.lastErr = time.Time{}, 0, false, nil
}
func (s *Store) Update(fn func(*Config) error) error {
	if s == nil {
		return fmt.Errorf("nil config store")
	}
	if fn == nil {
		return fmt.Errorf("nil update mutator")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(s.path) != "" {
		if fi, statErr := os.Stat(s.path); statErr == nil && (!s.hasStat || s.lastErr != nil || !fi.ModTime().Equal(s.modTime) || fi.Size() != s.size) {
			if fresh, err := s.loadFn(s.path); err == nil && fresh != nil {
				s.snap.Store(fresh.Clone())
				s.modTime, s.size, s.hasStat, s.lastErr = fi.ModTime(), fi.Size(), true, nil
			}
		}
	}
	next := s.Get().Clone()
	if err := fn(next); err != nil {
		return err
	}
	next.sourcePath = cmp.Or(next.sourcePath, s.path)
	if strings.TrimSpace(s.path) != "" {
		if err := s.saveFn(s.path, next); err != nil {
			return err
		}
	}
	s.snap.Store(next)
	s.rev.Add(1)
	s.refreshStatLocked()
	s.lastErr = nil
	return nil
}
