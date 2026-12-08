/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// The wave-mesh desktop client never links wireguard-go: it runs it as a
// separate process and configures it over the UAPI. These tests drive the
// hybrid handshake through exactly that interface.

func setHybrid(tb testing.TB, pair *testPair, value string) {
	tb.Helper()
	for i := range pair {
		for k := range pair[i].dev.peers.keyMap {
			cfg := "public_key=" + hex.EncodeToString(k[:]) + "\nhybrid=" + value + "\n"
			if err := pair[i].dev.IpcSet(cfg); err != nil {
				tb.Fatalf("device %d: hybrid=%s: %v", i, value, err)
			}
		}
	}
}

func TestTwoDevicePingHybridOverUAPI(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true)
	setHybrid(t, &pair, "true")

	t.Run("ping 1.0.0.1", func(t *testing.T) {
		pair.Send(t, Ping, nil)
	})
	t.Run("ping 1.0.0.2", func(t *testing.T) {
		pair.Send(t, Pong, nil)
	})

	for i := range pair {
		got, err := pair[i].dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, "\nhybrid=true\n") {
			t.Fatalf("device %d does not report hybrid=true:\n%s", i, got)
		}
	}
}

func TestHybridFalseIsAcceptedAndNotReported(t *testing.T) {
	pair := genTestPair(t, false)
	setHybrid(t, &pair, "false")
	for i := range pair {
		got, err := pair[i].dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, "hybrid=") {
			t.Fatalf("device %d reports hybrid although it is off:\n%s", i, got)
		}
	}
	pair.Send(t, Ping, nil)
}

func TestHybridRejectsOtherValues(t *testing.T) {
	pair := genTestPair(t, false)
	for k := range pair[0].dev.peers.keyMap {
		err := pair[0].dev.IpcSet("public_key=" + hex.EncodeToString(k[:]) + "\nhybrid=yes\n")
		if err == nil {
			t.Fatal("hybrid=yes was accepted")
		}
	}
}

// A pair that is switched while a session is up must not keep using it: the
// session's keys came out of the other handshake.
func TestSwitchingHybridEndsTheSession(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true)
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)

	for i := range pair {
		for _, peer := range pair[i].dev.peers.keyMap {
			if peer.lastHandshakeNano.Load() == 0 {
				t.Fatalf("device %d: no handshake before the switch", i)
			}
		}
	}

	// A second initiation inside HandshakeInitationRate is dropped as a flood,
	// and the retry comes only after RekeyTimeout; no real switch is that fast.
	time.Sleep(2 * HandshakeInitationRate)
	setHybrid(t, &pair, "true")

	for i := range pair {
		for _, peer := range pair[i].dev.peers.keyMap {
			if peer.lastHandshakeNano.Load() != 0 {
				t.Fatalf("device %d still reports the classical handshake", i)
			}
			peer.keypairs.RLock()
			current := peer.keypairs.current
			peer.keypairs.RUnlock()
			if current != nil && current.sendNonce.Load() < RejectAfterMessages {
				t.Fatalf("device %d can still send under the classical session", i)
			}
		}
	}

	// Setting it again changes nothing and must not cost a handshake.
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
	var before [2]int64
	for i := range pair {
		for _, peer := range pair[i].dev.peers.keyMap {
			before[i] = peer.lastHandshakeNano.Load()
			if before[i] == 0 {
				t.Fatalf("device %d: no hybrid handshake after the switch", i)
			}
		}
	}
	setHybrid(t, &pair, "true")
	for i := range pair {
		for _, peer := range pair[i].dev.peers.keyMap {
			if peer.lastHandshakeNano.Load() != before[i] {
				t.Fatalf("device %d: an unchanged setting ended the session", i)
			}
		}
	}
}

// The probe wave-mesh sends: the device's own key. It names a placeholder peer
// that belongs to no device, and must neither fail nor crash.
func TestHybridOnOwnKeyIsHarmless(t *testing.T) {
	pair := genTestPair(t, false)
	own := pair[0].dev.staticIdentity.publicKey
	cfg := "public_key=" + hex.EncodeToString(own[:]) + "\nupdate_only=true\nhybrid=true\n"
	if err := pair[0].dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
}
