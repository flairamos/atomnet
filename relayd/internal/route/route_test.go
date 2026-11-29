package route

import (
	"testing"
	"time"

	"atomnet/internal/id"
)

func TestInstallCannotRepointLiveRoute(t *testing.T) {
	table := New(time.Minute, 0)

	a := DeviceSide([id.Size]byte{1})
	b := DeviceSide([id.Size]byte{2})
	c := DeviceSide([id.Size]byte{3})

	if !table.Install(7, a, b) {
		t.Fatal("first install failed")
	}
	if !table.Install(7, b, a) {
		t.Fatal("refreshing the same pair failed")
	}
	if table.Install(7, a, c) {
		t.Fatal("live route was re-pointed")
	}
	to, ok := table.Other(7, a)
	if !ok || to != b {
		t.Fatalf("route points to %+v, want %+v", to, b)
	}
}

func TestInstallHonoursLimit(t *testing.T) {
	table := New(time.Minute, 2)

	a := DeviceSide([id.Size]byte{1})
	b := DeviceSide([id.Size]byte{2})
	c := DeviceSide([id.Size]byte{3})

	if !table.Install(1, a, b) || !table.Install(2, a, c) {
		t.Fatal("initial installs failed")
	}
	if table.Install(3, b, c) {
		t.Fatal("install beyond the limit succeeded")
	}
	if table.Len() != 2 {
		t.Fatalf("len = %d, want 2", table.Len())
	}
}

func TestExpiredEntryCanBeReused(t *testing.T) {
	table := New(10*time.Millisecond, 0)

	a := DeviceSide([id.Size]byte{1})
	b := DeviceSide([id.Size]byte{2})
	c := DeviceSide([id.Size]byte{3})

	if !table.Install(9, a, b) {
		t.Fatal("install failed")
	}
	time.Sleep(30 * time.Millisecond)
	if !table.Install(9, a, c) {
		t.Fatal("expired route was not replaceable")
	}
	to, ok := table.Other(9, a)
	if !ok || to != c {
		t.Fatalf("route points to %+v, want %+v", to, c)
	}
}
