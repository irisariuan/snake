package main

import (
	"reflect"
	"testing"
)

func TestIsDaemonCmdline(t *testing.T) {
	for cmdline, want := range map[string]bool{
		"/jffs/addons/snake/snake\x00daemon\x00": true,
		"snake\x00daemon\x00":                    true,
		"openvpn\x00--config\x00/tmp/snake-openvpn/ovx1.conf\x00--daemon\x00snake-ovx1\x00": false,
		"/bin/sh\x00/jffs/addons/snake/install.sh\x00":                                      false,
		"": false,
	} {
		if got := isDaemonCmdline(cmdline); got != want {
			t.Errorf("isDaemonCmdline(%q) = %v, want %v", cmdline, got, want)
		}
	}
}

func TestHookInsert(t *testing.T) {
	line := "snake hook # snake"
	for _, c := range []struct{ in, want []string }{
		{[]string{"#!/bin/sh"}, []string{"#!/bin/sh", line}},
		{[]string{"#!/bin/sh", "foo", "exit 0"}, []string{"#!/bin/sh", "foo", line, "exit 0"}},
		{[]string{"#!/bin/sh", "foo", "exit", ""}, []string{"#!/bin/sh", "foo", line, "exit", ""}},
		{[]string{"#!/bin/sh", "[ -f x ] || exit 1", "foo"}, []string{"#!/bin/sh", "[ -f x ] || exit 1", "foo", line}},
		{nil, []string{line}},
	} {
		if got := hookInsert(c.in, line); !reflect.DeepEqual(got, c.want) {
			t.Errorf("hookInsert(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
