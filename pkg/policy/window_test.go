package policy

import (
	"testing"
	"time"
)

func TestWindows(t *testing.T) {
	msk := time.FixedZone("MSK", 3*3600)
	w, err := ParseWindows("Mon-Fri 20:00-07:00; Sat,Sun 00:00-24:00", msk)
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time { tt, _ := time.ParseInLocation("2006-01-02 15:04", s, msk); return tt }
	// 2026-12-04 is a Friday.
	for s, want := range map[string]bool{
		"2026-12-04 12:00": false, // Friday noon
		"2026-12-04 21:00": true,  // Friday evening
		"2026-12-05 03:00": true,  // Saturday (weekend and Friday's night)
		"2026-12-07 06:59": false, // Monday morning: Sunday ends at midnight
		"2026-12-08 06:59": true,  // Tuesday morning: Monday's night
		"2026-12-08 07:00": false, // Tuesday 07:00
	} {
		if got := w.Open(at(s)); got != want {
			t.Errorf("%s: open=%v, want %v", s, got, want)
		}
	}
	// The same instant in UTC is judged in the window's zone.
	if w.Open(at("2026-12-04 12:00").UTC()) {
		t.Error("zone ignored")
	}
	if ru, err := ParseWindows("пн-пт 13:00-14:00", msk); err != nil || !ru.Open(at("2026-12-04 13:30")) {
		t.Errorf("russian days: %v", err)
	}
	for _, bad := range []string{"Mon 10:00", "Xyz 10:00-11:00", "10:00-10:00", "25:00-26:00", ""} {
		if _, err := ParseWindows(bad, msk); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if (Windows{}).Open(at("2026-12-04 12:00")) != true {
		t.Error("no windows must mean always open")
	}
}
