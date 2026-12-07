package main

import (
	"encoding/json"
	"fmt"
	"net"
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

func hostArg(args []string) int {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			return i
		}
	}
	return -1
}

func mayBeAlias(arg string) bool {
	return net.ParseIP(arg) == nil && !strings.ContainsAny(arg, " \t")
}

func expandHostAlias(args []string, aliases map[string]string) ([]string, bool) {
	i := hostArg(args)
	if i < 0 {
		return args, false
	}
	target, ok := aliases[args[i]]
	if !ok {
		return args, false
	}
	expanded := make([]string, 0, len(args)+4)
	expanded = append(expanded, args[:i]...)
	expanded = append(expanded, strings.Fields(target)...)
	return append(expanded, args[i+1:]...), true
}

// resolveHostAlias expands a host comment to its target, fetching the hosts if it is not cached.
func resolveHostAlias(cfg *config.Config, args []string) []string {
	aliases, err := readHostCache(cfg)
	if err != nil {
		log.Debug("No host cache", "error", err)
	}
	if expanded, ok := expandHostAlias(args, aliases); ok {
		log.Debug("Expanded host alias from cache", "args", expanded)
		return expanded
	}

	i := hostArg(args)
	if i < 0 || !mayBeAlias(args[i]) {
		return args
	}

	log.Debug("Host not cached, fetching hosts from bastion", "host", args[i])
	hosts, err := fetchHosts(cfg)
	if err != nil {
		log.Warn("Failed to fetch hosts from bastion", "error", err)
		return args
	}
	_, aliases = buildCompletions(hosts)
	if err := writeHostCache(cfg, aliases); err != nil {
		log.Debug("Failed to write host cache", "error", err)
	}
	expanded, ok := expandHostAlias(args, aliases)
	if ok {
		log.Debug("Expanded host alias from bastion", "args", expanded)
	}
	return expanded
}
