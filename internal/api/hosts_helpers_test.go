package api

import (
	"errors"
	"testing"
	"time"

	"github.com/dertown/network-control-centre/internal/inventory"
)

func TestIsRefused(t *testing.T) {
	if !isRefused(errors.New("dial tcp: Connection Refused")) || isRefused(errors.New("timeout")) || isRefused(nil) {
		t.Fatal("isRefused")
	}
}

func TestNetName(t *testing.T) {
	if netName(nil) != "" || netName(&inventory.Network{Name: "IoT"}) != "IoT" {
		t.Fatal("netName")
	}
}

func TestMetricsRequestLabels(t *testing.T) {
	m := &metricsReg{requests: map[[2]string]uint64{}}
	m.request("GET", 200, time.Second)
	m.request("GET", 200, time.Second)
	m.request("BREW", 418, time.Second)
	if m.requests[[2]string{"GET", "200"}] != 2 || m.requests[[2]string{"OTHER", "418"}] != 1 || m.reqCount != 3 || m.reqSum != 3 {
		t.Fatalf("%+v", m)
	}
	s := &Server{}
	if s.metrics() != s.metrics() {
		t.Fatal("metrics registry should be created once per server")
	}
}
