package main

import (
	"slices"
	"testing"

	"github.com/spf13/pflag"
)

func newTestFlags() *pflag.FlagSet {
	flags := pflag.NewFlagSet("bssh", pflag.ContinueOnError)
	flags.StringP("config", "c", "", "Path to config file")
	flags.String("log-level", "info", "Log level")
	return flags
}

func TestExtractUnknownArgsKeepsWhatFollowsTheSeparator(t *testing.T) {
	args := []string{"bastion", "--", "tar", "-cf", "-", "/var/log"}
	want := []string{"bastion", "--", "tar", "-cf", "-", "/var/log"}
	if got := extractUnknownArgs(newTestFlags(), args); !slices.Equal(got, want) {
		t.Fatalf("extractUnknownArgs(%q) = %q, want %q", args, got, want)
	}
}

func TestExtractUnknownArgsKeepsABsshFlagAfterTheSeparator(t *testing.T) {
	args := []string{"bastion", "--", "grep", "-c", "foo", "/var/log/syslog"}
	want := []string{"bastion", "--", "grep", "-c", "foo", "/var/log/syslog"}
	if got := extractUnknownArgs(newTestFlags(), args); !slices.Equal(got, want) {
		t.Fatalf("extractUnknownArgs(%q) = %q, want %q", args, got, want)
	}
}

func TestExtractUnknownArgsKeepsAnEmptyArgument(t *testing.T) {
	args := []string{"", "bastion"}
	want := []string{"", "bastion"}
	if got := extractUnknownArgs(newTestFlags(), args); !slices.Equal(got, want) {
		t.Fatalf("extractUnknownArgs(%q) = %q, want %q", args, got, want)
	}
}

func TestExtractUnknownArgsDropsKnownFlags(t *testing.T) {
	flags := newTestFlags()
	if err := flags.Set("log-level", "debug"); err != nil {
		t.Fatal(err)
	}
	args := []string{"--log-level", "debug", "bastion", "-v"}
	want := []string{"bastion", "-v"}
	if got := extractUnknownArgs(flags, args); !slices.Equal(got, want) {
		t.Fatalf("extractUnknownArgs(%q) = %q, want %q", args, got, want)
	}
}
