package main

import (
	_ "embed"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/adfinis/bastion-go"
	"github.com/adfinis/bssh/config"
	"github.com/adfinis/bssh/openbao"
	"github.com/adfinis/bssh/otp"
	"github.com/samber/lo"
	"github.com/spf13/cobra"
)

type host struct {
	IP      string `json:"ip"`
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

// hostCacheTTL is how long completion reuses the cached hosts, so that a sequence
// of tab presses costs a single bastion round-trip.
const hostCacheTTL = 5 * time.Minute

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

	hosts, err := cachedHosts(cfg, hostCacheTTL, fetchHosts)
	if err != nil {
		return nil, cobra.ShellCompDirectiveError
	}

	entries := hostCompletions(hosts, toComplete)
	if os.Getenv("BSSH_COMP_SUBSTRING") != "" {
		entries = substringCompletions(hosts, toComplete)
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
				IP:      acl.IP,
				Value:   value,
				Comment: lo.FromPtr(acl.UserComment),
			})
		}
	}

	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Comment != hosts[j].Comment {
			return hosts[i].Comment < hosts[j].Comment
		}
		// IPv6 before IPv4
		iIsV4 := net.ParseIP(hosts[i].IP) != nil && net.ParseIP(hosts[i].IP).To4() != nil
		jIsV4 := net.ParseIP(hosts[j].IP) != nil && net.ParseIP(hosts[j].IP).To4() != nil
		if iIsV4 != jIsV4 {
			return !iIsV4
		}
		return hosts[i].IP < hosts[j].IP
	})

	return hosts, nil
}

// buildCompletions completes hosts by comment and returns the comment -> target mapping.
func buildCompletions(hosts []host) ([]string, map[string]string) {
	commentCount := make(map[string]int)
	commentIPCount := make(map[string]int)
	for _, h := range hosts {
		commentCount[h.Comment]++
		commentIPCount[h.Comment+"/"+h.IP]++
	}

	aliases := make(map[string]string)
	entries := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h.Comment == "" {
			entries = append(entries, h.Value)
			continue
		}

		// Disambiguate with the target itself, so an alias always means the same target.
		alias := h.Comment
		if commentCount[h.Comment] > 1 {
			alias = h.Comment + "/" + h.IP
			if commentIPCount[alias] > 1 {
				for _, f := range strings.Fields(h.Value)[1:] {
					if !strings.HasPrefix(f, "-") {
						alias += "/" + f
					}
				}
			}
		}

		aliases[alias] = h.Value
		entries = append(entries, fmt.Sprintf("%s\t%s", alias, h.Value))
	}
	return entries, aliases
}

// hostCompletions completes hosts by comment and, once something is typed, by IP too.
// Shells that only match on the value (bash) can thus still complete by IP.
func hostCompletions(hosts []host, toComplete string) []string {
	entries, _ := buildCompletions(hosts)
	if toComplete != "" {
		for _, e := range buildIPCompletions(hosts) {
			if strings.Contains(e, "\t") && strings.HasPrefix(e, toComplete) {
				entries = append(entries, e)
			}
		}
	}
	if !anyHasPrefix(entries, toComplete) {
		// nothing to complete by value, let the shell match on the comments
		entries = buildIPCompletions(hosts)
	}
	return entries
}

func buildIPCompletions(hosts []host) []string {
	entries := make([]string, len(hosts))
	for i, h := range hosts {
		if h.Comment != "" {
			entries[i] = fmt.Sprintf("%s\t%s", h.Value, h.Comment)
		} else {
			entries[i] = h.Value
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

// substringCompletions matches what is typed anywhere in the alias or target, for
// shells that only complete by prefix (bash). Prefix matches win, so that the shell
// can still extend the typed word to the common prefix of the matches.
func substringCompletions(hosts []host, toComplete string) []string {
	entries, _ := buildCompletions(hosts)
	if toComplete == "" {
		return entries
	}
	for _, e := range buildIPCompletions(hosts) {
		if strings.Contains(e, "\t") {
			entries = append(entries, e)
		}
	}

	toComplete = strings.ToLower(toComplete)
	var prefixed, contained []string
	for _, e := range entries {
		value, _, _ := strings.Cut(strings.ToLower(e), "\t")
		if strings.HasPrefix(value, toComplete) {
			prefixed = append(prefixed, e)
		} else if strings.Contains(value, toComplete) {
			contained = append(contained, e)
		}
	}
	if len(prefixed) > 0 {
		return prefixed
	}
	return contained
}

//go:embed completion.bash
var bashSubstringCompletion string

// writeBashCompletion writes cobra's bash completion script, followed by an override
// that lets bssh match hosts by substring instead of bash matching them by prefix.
func writeBashCompletion(w io.Writer) error {
	if err := rootCmd.GenBashCompletionV2(w, true); err != nil {
		return err
	}
	_, err := io.WriteString(w, bashSubstringCompletion)
	return err
}

func init() {
	// Replaces cobra's default completion command, to ship our own bash script.
	completionCmd := &cobra.Command{
		Use:    "completion",
		Short:  "Generate the autocompletion script for the specified shell",
		Hidden: true,
		Args:   cobra.NoArgs,
	}
	for shell, gen := range map[string]func(io.Writer) error{
		"bash": writeBashCompletion,
		"zsh":  rootCmd.GenZshCompletion,
		"fish": func(w io.Writer) error { return rootCmd.GenFishCompletion(w, true) },
	} {
		completionCmd.AddCommand(&cobra.Command{
			Use:               shell,
			Short:             "Generate the autocompletion script for " + shell,
			Args:              cobra.NoArgs,
			ValidArgsFunction: cobra.NoFileCompletions,
			RunE:              func(*cobra.Command, []string) error { return gen(os.Stdout) },
		})
	}
	rootCmd.AddCommand(completionCmd)
}
