package main

import (
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"sync"
	"time"
)

const (
	ipsDistinctPaths = 5
	ipsWindow        = time.Minute
	ipsQuarantine    = 2 * time.Minute
	ipsMaxDevices    = 4096
)

type ipsResult uint8

const (
	ipsAllowed ipsResult = iota
	ipsBlocked
	ipsFull
)

type ipsPath struct {
	digest [sha256.Size]byte
	seen   time.Time
}

type ipsDevice struct {
	paths       [ipsDistinctPaths - 1]ipsPath
	count       int
	until       time.Time
	quarantined bool
}

type gatewayIPS struct {
	mu         sync.Mutex
	devices    map[[sha256.Size]byte]*ipsDevice
	nextExpiry time.Time
	now        func() time.Time
}

func newGatewayIPS() *gatewayIPS {
	return &gatewayIPS{devices: make(map[[sha256.Size]byte]*ipsDevice), now: time.Now}
}

func (ips *gatewayIPS) sweep(now time.Time) {
	ips.nextExpiry = time.Time{}
	for id, device := range ips.devices {
		if !now.Before(device.until) {
			delete(ips.devices, id)
			continue
		}
		ips.noteExpiry(device.until)
	}
}

func (ips *gatewayIPS) noteExpiry(until time.Time) {
	if ips.nextExpiry.IsZero() || until.Before(ips.nextExpiry) {
		ips.nextExpiry = until
	}
}

func (ips *gatewayIPS) check(cert []byte, path string, unknown bool) ipsResult {
	id := sha256.Sum256(cert)
	ips.mu.Lock()
	defer ips.mu.Unlock()
	now := ips.now()
	device := ips.devices[id]
	if device != nil && !now.Before(device.until) {
		delete(ips.devices, id)
		device = nil
	}
	if device != nil && device.quarantined {
		return ipsBlocked
	}
	if device == nil && len(ips.devices) >= ipsMaxDevices {
		if !now.Before(ips.nextExpiry) {
			ips.sweep(now)
		}
		if len(ips.devices) >= ipsMaxDevices {
			return ipsFull
		}
	}
	if !unknown {
		return ipsAllowed
	}
	if device == nil {
		device = &ipsDevice{}
		ips.devices[id] = device
	}

	digest := sha256.Sum256([]byte(path))
	count := 0
	for i := range device.count {
		if now.Before(device.paths[i].seen.Add(ipsWindow)) {
			if count != i {
				device.paths[count] = device.paths[i]
			}
			count++
		}
	}
	device.count = count
	for i := range device.count {
		if device.paths[i].digest == digest {
			device.paths[i].seen = now
			device.until = now.Add(ipsWindow)
			ips.noteExpiry(device.until)
			return ipsAllowed
		}
	}
	if device.count == len(device.paths) {
		device.paths = [ipsDistinctPaths - 1]ipsPath{}
		device.count = 0
		device.quarantined = true
		device.until = now.Add(ipsQuarantine)
	} else {
		device.paths[device.count] = ipsPath{digest: digest, seen: now}
		device.count++
		device.until = now.Add(ipsWindow)
	}
	ips.noteExpiry(device.until)
	return ipsAllowed
}

func (g *gatewayServer) ipsDecision(cert *x509.Certificate, path string, unknown bool) (gatewayDecision, bool) {
	switch g.ips.check(cert.Raw, path, unknown) {
	case ipsBlocked:
		return gatewayDeny("ips_quarantine", http.StatusTooManyRequests), true
	case ipsFull:
		// Unknown paths remain denied; otherwise fail closed when tracking is full.
		if !unknown {
			return gatewayError("ips_capacity", http.StatusServiceUnavailable), true
		}
	}
	return gatewayDecision{}, false
}
