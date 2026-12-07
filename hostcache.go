package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"charm.land/log/v2"
	"github.com/adfinis/bssh/config"
	"github.com/adrg/xdg"
)

func hostCachePath(cfg *config.Config) (string, error) {
	name := fmt.Sprintf("hosts-%s@%s.json", cfg.Username, cfg.Hostname)
	return xdg.CacheFile(filepath.Join("bssh", name))
}

func writeHostCache(cfg *config.Config, aliases map[string]string) error {
	path, err := hostCachePath(cfg)
	if err != nil {
		return err
	}
	data, err := json.Marshal(aliases)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readHostCache(cfg *config.Config) (map[string]string, error) {
	path, err := hostCachePath(cfg)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var aliases map[string]string
	if err := json.Unmarshal(data, &aliases); err != nil {
		return nil, err
	}
	return aliases, nil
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

// resolveHostAlias expands a host comment to its target using the cache written by
// shell completion. The hosts are only fetched if there is no cache yet, so that
// connecting to a host that is not an alias costs no extra bastion round-trip.
func resolveHostAlias(cfg *config.Config, args []string, fetch func(*config.Config) ([]host, error)) []string {
	aliases, err := readHostCache(cfg)
	if errors.Is(err, fs.ErrNotExist) {
		log.Debug("No host cache, fetching hosts from bastion")
		hosts, err := fetch(cfg)
		if err != nil {
			log.Warn("Failed to fetch hosts from bastion", "error", err)
			return args
		}
		_, aliases = buildCompletions(hosts)
		if err := writeHostCache(cfg, aliases); err != nil {
			log.Debug("Failed to write host cache", "error", err)
		}
	} else if err != nil {
		log.Debug("Failed to read host cache", "error", err)
	}

	expanded, ok := expandHostAlias(args, aliases)
	if ok {
		log.Debug("Expanded host alias", "args", expanded)
	}
	return expanded
}
