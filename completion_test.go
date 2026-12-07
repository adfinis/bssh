package main

import (
	"reflect"
	"testing"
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
		"vm-02.example.com/192.0.2.2#1\t192.0.2.2 -l admin",
		"vm-02.example.com/192.0.2.2#2\t192.0.2.2 -l root",
		"192.0.2.9 -l root",
	}
	if !reflect.DeepEqual(entries, wantEntries) {
		t.Errorf("entries:\n got %q\nwant %q", entries, wantEntries)
	}

	wantAliases := map[string]string{
		"fw-01.example.com":             "10.0.0.1 -l root",
		"vm-01.example.com/2001:db8::1": "2001:db8::1",
		"vm-01.example.com/192.0.2.1":   "192.0.2.1",
		"vm-02.example.com/192.0.2.2#1": "192.0.2.2 -l admin",
		"vm-02.example.com/192.0.2.2#2": "192.0.2.2 -l root",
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

func TestMayBeAlias(t *testing.T) {
	for arg, want := range map[string]bool{
		"fw-01.example.com":           true,
		"vm-01.example.com/192.0.2.1": true,
		"10.0.0.1":                    false,
		"2001:db8::1":                 false,
		"10.0.0.1 -l root":            false,
	} {
		if got := mayBeAlias(arg); got != want {
			t.Errorf("mayBeAlias(%q) = %v, want %v", arg, got, want)
		}
	}
}
