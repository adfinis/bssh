package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"charm.land/log/v2"
	"github.com/adfinis/bssh/config"
	"github.com/adrg/xdg"
)

func hostCachePath(cfg *config.Config) (string, error) {
	name := fmt.Sprintf("hosts-%s@%s.json", cfg.Username, cfg.Hostname)
	return xdg.CacheFile(filepath.Join("bssh", name))
}

func writeHostCache(cfg *config.Config, hosts []host) error {
	path, err := hostCachePath(cfg)
	if err != nil {
		return err
	}
	data, err := json.Marshal(hosts)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readHostCache reads the cached hosts, unless they are older than maxAge.
// A maxAge of 0 means the cache never expires.
func readHostCache(cfg *config.Config, maxAge time.Duration) ([]host, error) {
	path, err := hostCachePath(cfg)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if age := time.Since(info.ModTime()); maxAge > 0 && age > maxAge {
		return nil, fmt.Errorf("host cache expired %s ago", (age - maxAge).Round(time.Second))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var hosts []host
	if err := json.Unmarshal(data, &hosts); err != nil {
		return nil, err
	}
	return hosts, nil
}

// cachedHosts returns the hosts from the cache. If the cache is missing, unreadable
// or older than maxAge, the hosts are fetched and cached instead.
func cachedHosts(cfg *config.Config, maxAge time.Duration, fetch func(*config.Config) ([]host, error)) ([]host, error) {
	hosts, err := readHostCache(cfg, maxAge)
	if err == nil {
		return hosts, nil
	}
	log.Debug("Host cache not usable, fetching hosts from bastion", "reason", err)

	hosts, err = fetch(cfg)
	if err != nil {
		return nil, err
	}
	if err := writeHostCache(cfg, hosts); err != nil {
		log.Debug("Failed to write host cache", "error", err)
	}
	return hosts, nil
}

// expandHostAlias replaces the first argument that is a known alias with its target.
// Arguments after "--" are the remote command and are left alone.
func expandHostAlias(args []string, aliases map[string]string) ([]string, bool) {
	for i, a := range args {
		if a == "--" {
			break
		}
		target, ok := aliases[a]
		if !ok {
			continue
		}
		expanded := make([]string, 0, len(args)+4)
		expanded = append(expanded, args[:i]...)
		expanded = append(expanded, strings.Fields(target)...)
		return append(expanded, args[i+1:]...), true
	}
	return args, false
}

// resolveHostAlias expands a host comment to its target. The cache is used regardless
// of its age, so that connecting costs no extra bastion round-trip: completing
// refreshes it, and it is only fetched here if there is none yet.
func resolveHostAlias(cfg *config.Config, args []string, fetch func(*config.Config) ([]host, error)) []string {
	hosts, err := cachedHosts(cfg, 0, fetch)
	if err != nil {
		log.Warn("Failed to fetch hosts from bastion", "error", err)
		return args
	}
	_, aliases := buildCompletions(hosts)

	expanded, ok := expandHostAlias(args, aliases)
	if ok {
		log.Debug("Expanded host alias", "args", expanded)
	}
	return expanded
}
