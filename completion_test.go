package main

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/adfinis/bssh/config"
	"github.com/adrg/xdg"
)

var testHosts = []host{
	{ip: "10.0.0.1", value: "10.0.0.1 -l root", comment: "fw-01.example.com"},
	{ip: "2001:db8::1", value: "2001:db8::1", comment: "vm-01.example.com"},
	{ip: "192.0.2.1", value: "192.0.2.1", comment: "vm-01.example.com"},
	{ip: "192.0.2.2", value: "192.0.2.2 -l admin", comment: "vm-02.example.com"},
	{ip: "192.0.2.2", value: "192.0.2.2 -l root", comment: "vm-02.example.com"},
	{ip: "192.0.2.9", value: "192.0.2.9 -l root"},
}

func TestBuildCompletions(t *testing.T) {
	entries, aliases := buildCompletions(testHosts)

	wantEntries := []string{
		"fw-01.example.com\t10.0.0.1 -l root",
		"vm-01.example.com/2001:db8::1\t2001:db8::1",
		"vm-01.example.com/192.0.2.1\t192.0.2.1",
		"vm-02.example.com/192.0.2.2/admin\t192.0.2.2 -l admin",
		"vm-02.example.com/192.0.2.2/root\t192.0.2.2 -l root",
		"192.0.2.9 -l root",
	}
	if !reflect.DeepEqual(entries, wantEntries) {
		t.Errorf("entries:\n got %q\nwant %q", entries, wantEntries)
	}

	wantAliases := map[string]string{
		"fw-01.example.com":                 "10.0.0.1 -l root",
		"vm-01.example.com/2001:db8::1":     "2001:db8::1",
		"vm-01.example.com/192.0.2.1":       "192.0.2.1",
		"vm-02.example.com/192.0.2.2/admin": "192.0.2.2 -l admin",
		"vm-02.example.com/192.0.2.2/root":  "192.0.2.2 -l root",
	}
	if !reflect.DeepEqual(aliases, wantAliases) {
		t.Errorf("aliases:\n got %v\nwant %v", aliases, wantAliases)
	}
}

func TestBuildIPCompletions(t *testing.T) {
	got := buildIPCompletions(testHosts[:1])
	want := []string{"10.0.0.1 -l root\tfw-01.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestExpandHostAlias(t *testing.T) {
	aliases := map[string]string{"fw-01.example.com": "10.0.0.1 -l root -p 2222"}

	tests := []struct {
		name   string
		args   []string
		want   []string
		wantOK bool
	}{
		{"alias", []string{"fw-01.example.com"}, []string{"10.0.0.1", "-l", "root", "-p", "2222"}, true},
		{"alias with extra args", []string{"-v", "fw-01.example.com", "--", "uptime"}, []string{"-v", "10.0.0.1", "-l", "root", "-p", "2222", "--", "uptime"}, true},
		{"alias after a flag value", []string{"-p", "2222", "fw-01.example.com"}, []string{"-p", "2222", "10.0.0.1", "-l", "root", "-p", "2222"}, true},
		{"remote command is not expanded", []string{"10.0.0.5", "--", "ping", "fw-01.example.com"}, []string{"10.0.0.5", "--", "ping", "fw-01.example.com"}, false},
		{"unknown host passes through", []string{"10.0.0.5 -l root"}, []string{"10.0.0.5 -l root"}, false},
		{"no host", []string{"-v"}, []string{"-v"}, false},
		{"no args", nil, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := expandHostAlias(tt.args, aliases)
			if !reflect.DeepEqual(got, tt.want) || ok != tt.wantOK {
				t.Errorf("got %q, %v, want %q, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestHostCompletionsByIPIncludesCommentedHosts(t *testing.T) {
	// 192.0.2.9 has no comment, so it is in the alias list as a bare IP;
	// the commented hosts must still be completable by IP.
	got, _ := hostCompletions(testHosts, "192.0.2.")
	for _, want := range []string{
		"192.0.2.9 -l root",
		"192.0.2.1\tvm-01.example.com",
		"192.0.2.2 -l admin\tvm-02.example.com",
	} {
		found := false
		for _, e := range got {
			found = found || e == want
		}
		if !found {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestHostCompletionsFallsBackToIPEntries(t *testing.T) {
	got, _ := hostCompletions(testHosts[:1], "example")
	want := []string{"10.0.0.1 -l root\tfw-01.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func testCfg(t *testing.T) *config.Config {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	xdg.Reload()
	return &config.Config{Username: "u", Hostname: "bastion.example.com"}
}

func TestResolveHostAliasDoesNotFetchWhenCacheExists(t *testing.T) {
	cfg := testCfg(t)
	if err := writeHostCache(cfg, map[string]string{"fw-01.example.com": "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	fetch := func(*config.Config) ([]host, error) {
		t.Error("fetched hosts although a cache exists")
		return nil, errors.New("unexpected")
	}
	args := []string{"realhost.example.com"}
	if got := resolveHostAlias(cfg, args, fetch); !reflect.DeepEqual(got, args) {
		t.Errorf("got %q, want %q", got, args)
	}
}

func TestResolveHostAliasFetchesOnceWithoutCache(t *testing.T) {
	cfg := testCfg(t)
	fetches := 0
	fetch := func(*config.Config) ([]host, error) {
		fetches++
		return testHosts, nil
	}
	want := []string{"10.0.0.1", "-l", "root"}
	for range 2 {
		if got := resolveHostAlias(cfg, []string{"fw-01.example.com"}, fetch); !reflect.DeepEqual(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if fetches != 1 {
		t.Errorf("fetched %d times, want 1", fetches)
	}
}

func TestSubstringCompletions(t *testing.T) {
	aliasEntries, _ := buildCompletions(testHosts)

	tests := []struct {
		name       string
		toComplete string
		want       []string
	}{
		{"nothing typed lists the aliases", "", aliasEntries},
		{"substring of the comment", "01.exam", []string{
			"fw-01.example.com\t10.0.0.1 -l root",
			"vm-01.example.com/2001:db8::1\t2001:db8::1",
			"vm-01.example.com/192.0.2.1\t192.0.2.1",
		}},
		{"case is ignored", "FW-01", []string{"fw-01.example.com\t10.0.0.1 -l root"}},
		{"prefix matches win over substring matches", "192.0.2.", []string{
			"192.0.2.9 -l root",
			"192.0.2.1\tvm-01.example.com",
			"192.0.2.2 -l admin\tvm-02.example.com",
			"192.0.2.2 -l root\tvm-02.example.com",
		}},
		{"no match", "nope", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := substringCompletions(testHosts, tt.toComplete); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestBashCompletionOverridesCobraPrefixFilter(t *testing.T) {
	var buf bytes.Buffer
	if err := writeBashCompletion(&buf); err != nil {
		t.Fatal(err)
	}
	script := buf.String()
	// The override relies on these names from cobra's generated script.
	for fn, want := range map[string]int{
		"__bssh_handle_standard_completion_case() {": 2, // cobra's and ours, ours last
		"__bssh_format_comp_descriptions()":          1,
		"__start_bssh()":                             1,
	} {
		if got := strings.Count(script, "\n"+fn); got != want {
			t.Errorf("%q defined %d times, want %d", fn, got, want)
		}
	}
}
