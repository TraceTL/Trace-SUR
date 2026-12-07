//go:build linux

package firewall

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"trace-panel/internal/model"
)

func TestKernelDropPacketsInNetworkNamespace(t *testing.T) {
	if os.Getenv("TRACE_TEST_NETNS") != "1" {
		t.Skip("requires a disposable Linux network namespace")
	}
	current, currentErr := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if currentErr != nil || hostErr != nil || current == host {
		t.Fatal("refusing to modify the host namespace")
	}
	for _, args := range [][]string{{"link", "set", "lo", "up"}, {"addr", "add", "192.0.2.1/32", "dev", "lo"}, {"addr", "add", "192.0.2.2/32", "dev", "lo"}, {"addr", "add", "192.0.2.3/32", "dev", "lo"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("namespace setup: %v: %s", err, out)
		}
	}
	for _, driver := range []string{"iptables", "nft"} {
		t.Run(driver, func(t *testing.T) {
			for _, web := range []bool{false, true} {
				target := model.BlockedIP{IP: "192.0.2.2", SiteID: "ssh_jail", KernelDriver: driver, KernelPorts: []int{2208}}
				if web {
					target.SiteID = "site_test"
					target.KernelPorts = []int{80, 443}
				}
				probeKernelBlock(t, target)
			}
		})
	}
}

func probeKernelBlock(t *testing.T, target model.BlockedIP) {
	t.Helper()
	mgr := &Manager{}
	var listeners []net.Listener
	for _, port := range target.KernelPorts {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()
			}
		}()
	}
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()
	probe := func(ip string, ln net.Listener, shouldConnect bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		conn, err := dialer.DialContext(ctx, "tcp4", ln.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
		if (err == nil) != shouldConnect {
			t.Fatalf("%s → %s shouldConnect=%v: %v", ip, ln.Addr(), shouldConnect, err)
		}
	}
	for _, ln := range listeners {
		probe(target.IP, ln, true)
	}
	rollback, err := mgr.installKernelBlock(target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollback() }()
	for _, ln := range listeners {
		probe(target.IP, ln, false)
		probe("192.0.2.3", ln, true)
	}
	if err := mgr.removeTrackedBlock(target); err != nil {
		t.Fatal(err)
	}
	for _, ln := range listeners {
		probe(target.IP, ln, true)
	}
}
