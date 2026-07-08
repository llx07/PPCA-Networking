package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	max_hops := flag.Int("m", 30, "max_hops")
	nqueries := flag.Int("n", 3, "nqueries")
	timeout := flag.Float64("w", 3.0, "timeout")
	useICMP := flag.Bool("I", false, "ICMP Echo mode")
	firstTTL := flag.Int("f", 1, "first TTL")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [options] hostname\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	if *max_hops < 0 {
		fmt.Fprintln(os.Stderr, "error: max_hops must be non negative")
		os.Exit(2)
	}
	if *nqueries < 0 {
		fmt.Fprintln(os.Stderr, "error: nqueries must be non negative")
		os.Exit(2)
	}
	if *timeout < 0.05 {
		fmt.Fprintln(os.Stderr, "error: bad timeout")
		os.Exit(2)
	}
	if *firstTTL < 1 || *firstTTL > 255 {
		fmt.Fprintln(os.Stderr, "error: ttl must be in range 1..255")
		os.Exit(2)
	}
	timeoutDuration := time.Duration(*timeout * float64(time.Second))

	hostname := flag.Arg(0)

	fmt.Printf("%d %d %f %v %d %s %v\n",
		*max_hops, *nqueries, *timeout, *useICMP, *firstTTL, hostname, timeoutDuration)
}
