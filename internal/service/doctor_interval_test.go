package service

import (
	"testing"
	"time"
)

func TestNextDoctorIntervalFastRecovery(t *testing.T) {
	if got := nextDoctorInterval(DoctorReport{OK: true, Warnings: 0}); got != 60*time.Second {
		t.Fatalf("expected 60s steady-state interval when healthy, got %v", got)
	}
	if got := nextDoctorInterval(DoctorReport{OK: true, Warnings: 1}); got != 5*time.Second {
		t.Fatalf("expected 5s fast recovery interval on warning, got %v", got)
	}
	if got := nextDoctorInterval(DoctorReport{OK: false, Failed: 1}); got != 5*time.Second {
		t.Fatalf("expected 5s fast recovery interval on failure, got %v", got)
	}
}
