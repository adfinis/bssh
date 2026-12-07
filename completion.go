package main

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"charm.land/log/v2"
	"github.com/adfinis/bastion-go"
	"github.com/adfinis/bssh/config"
	"github.com/adfinis/bssh/openbao"
	"github.com/adfinis/bssh/otp"
	"github.com/samber/lo"
	"github.com/spf13/cobra"
)

type host struct {
	ip      string
	value   string
	comment string
}

// completeHosts provides shell completion for bastion host targets.
// It uses the bastion-go library to query available accesses via the Bastion API.
func completeHosts(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	cfg, err := config.Load(rootCmdFlags.configPath)
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}

	hosts, err := fetchHosts(cfg)
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}

	entries, aliases := buildCompletions(hosts)
	if !anyHasPrefix(entries, toComplete) {
		// complete by ip
		entries = buildIPCompletions(hosts)
	}

	if err := writeHostCache(cfg, aliases); err != nil {
		log.Debug("Failed to write host cache", "error", err)
	}

	return entries, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder
}

func fetchHosts(cfg *config.Config) ([]host, error) {
	var authMethods []bastion.SSHAuthMethod
	if cfg.OpenBao.Enabled {
		authMethods = append(authMethods, openbao.WithAuth(cfg))
	} else {
		authMethods = append(authMethods, bastion.WithSSHAgentAuth())
	}
	if cfg.OTPEnabled {
		authMethods = append(authMethods, otp.WithAuth(cfg))
	}

	client, err := bastion.New(
		&bastion.Config{
			Host:     cfg.Hostname,
			Port:     cfg.Port,
			Username: cfg.Username,
		},
		authMethods...,
	)
	if err != nil {
		return nil, err
	}

	accesses, err := client.SelfListAccesses()
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	var hosts []host
	for _, access := range accesses {
		for _, acl := range access.ACL {
			// skip protocl acls
			if acl.User != nil && strings.HasPrefix(*acl.User, "!") {
				continue
			}

			var portInt, proxyPortInt int
			if acl.Port != nil {
				portInt = acl.Port.ValueInt()
			}
			if acl.ProxyPort != nil {
				proxyPortInt = acl.ProxyPort.ValueInt()
			}
			aclkey := fmt.Sprintf("%s|%d|%s|%s|%d|%s",
				acl.IP,
				portInt,
				lo.FromPtr(acl.User),
				lo.FromPtr(acl.ProxyIP),
				proxyPortInt,
				lo.FromPtr(acl.ProxyUser),
			)

			if _, ok := seen[aclkey]; ok {
				continue
			}
			seen[aclkey] = struct{}{}

			value := acl.IP
			if acl.ProxyIP != nil && *acl.ProxyIP != "" {
				jump := *acl.ProxyIP
				if acl.ProxyUser != nil && *acl.ProxyUser != "" {
					jump = *acl.ProxyUser + "@" + jump
				}
				if acl.ProxyPort != nil && acl.ProxyPort.ValueInt() > 0 {
					jump = fmt.Sprintf("%s:%d", jump, acl.ProxyPort.ValueInt())
				}
				value = fmt.Sprintf("%s -J %s", acl.IP, jump)
			}

			if acl.User != nil &&
				!strings.Contains(*acl.User, "*") &&
				!strings.Contains(*acl.User, "?") &&
				!strings.Contains(*acl.User, "!") {
				value = fmt.Sprintf("%s -l %s", value, *acl.User)
			}

			if acl.Port != nil && acl.Port.ValueInt() > 0 && acl.Port.ValueInt() != 22 {
				value = fmt.Sprintf("%s -p %d", value, acl.Port.ValueInt())
			}

			hosts = append(hosts, host{
				ip:      acl.IP,
				value:   value,
				comment: lo.FromPtr(acl.UserComment),
			})
		}
	}

	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].comment != hosts[j].comment {
			return hosts[i].comment < hosts[j].comment
		}
		// IPv6 before IPv4
		iIsV4 := net.ParseIP(hosts[i].ip) != nil && net.ParseIP(hosts[i].ip).To4() != nil
		jIsV4 := net.ParseIP(hosts[j].ip) != nil && net.ParseIP(hosts[j].ip).To4() != nil
		if iIsV4 != jIsV4 {
			return !iIsV4
		}
		return hosts[i].ip < hosts[j].ip
	})

	return hosts, nil
}

// buildCompletions completes hosts by comment and returns the comment -> target mapping.
func buildCompletions(hosts []host) ([]string, map[string]string) {
	commentCount := make(map[string]int)
	commentIPCount := make(map[string]int)
	for _, h := range hosts {
		commentCount[h.comment]++
		commentIPCount[h.comment+"/"+h.ip]++
	}

	aliases := make(map[string]string)
	entries := make([]string, 0, len(hosts))
	seen := make(map[string]int)
	for _, h := range hosts {
		if h.comment == "" {
			entries = append(entries, h.value)
			continue
		}

		alias := h.comment
		if commentCount[h.comment] > 1 {
			alias = h.comment + "/" + h.ip
			if commentIPCount[alias] > 1 {
				seen[alias]++
				alias = fmt.Sprintf("%s#%d", alias, seen[alias])
			}
		}

		aliases[alias] = h.value
		entries = append(entries, fmt.Sprintf("%s\t%s", alias, h.value))
	}
	return entries, aliases
}

func buildIPCompletions(hosts []host) []string {
	entries := make([]string, len(hosts))
	for i, h := range hosts {
		if h.comment != "" {
			entries[i] = fmt.Sprintf("%s\t%s", h.value, h.comment)
		} else {
			entries[i] = h.value
		}
	}
	return entries
}

func anyHasPrefix(entries []string, prefix string) bool {
	for _, e := range entries {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}
