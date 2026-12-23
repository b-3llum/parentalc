package main

import (
	"syscall"
	"time"
)

// Only for running the tests on a Mac.
func changed(s *syscall.Stat_t) time.Time { return time.Unix(s.Ctimespec.Unix()) }
