package server

import (
	"strconv"
	"time"
)

const (
	dateLayout     = "02.01.2006"
	dateTimeLayout = "02.01.2006 15:04"
)

func countLabel(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

func agoLabel(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	since := time.Since(t)
	switch {
	case since < time.Minute:
		return "just now"
	case since < time.Hour:
		return countLabel(int(since.Minutes()), "minute") + " ago"
	case since < 24*time.Hour:
		return countLabel(int(since.Hours()), "hour") + " ago"
	case since < 7*24*time.Hour:
		return countLabel(int(since.Hours()/24), "day") + " ago"
	default:
		return t.Format(dateLayout)
	}
}

func untilLabel(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	left := time.Until(t)
	switch {
	case left <= 0:
		return "expired"
	case left < time.Minute:
		return "in less than a minute"
	case left < time.Hour:
		return "in " + countLabel(int(left.Minutes()), "minute")
	case left < 24*time.Hour:
		return "in " + countLabel(int(left.Hours()), "hour")
	default:
		return "in " + countLabel(int(left.Hours()/24), "day")
	}
}

func dateTimeLabel(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(dateTimeLayout)
}
