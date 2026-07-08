package timeutil

import "time"

func DurationMillis(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}
