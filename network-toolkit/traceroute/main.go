package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	var max_hops int
	var nqueries int
	var timeout float64
	var useICMP bool
	var firstTTL int
	flag.IntVar(&max_hops, "m", 30, "max_hops")
	flag.IntVar(&nqueries, "n", 3, "nqueries")
	flag.Float64Var(&timeout, "w", 3.0, "timeout")
	flag.BoolVar(&useICMP, "I", false, "ICMP Echo mode")
	flag.IntVar(&firstTTL, "f", 1, "first TTL")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [options] hostname\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	if max_hops < 0 {
		fmt.Fprintln(os.Stderr, "error: max_hops must be non negative")
		os.Exit(2)
	}
	if nqueries < 0 {
		fmt.Fprintln(os.Stderr, "error: nqueries must be non negative")
		os.Exit(2)
	}
	if timeout < 0.05 {
		fmt.Fprintln(os.Stderr, "error: bad timeout")
		os.Exit(2)
	}
	if firstTTL < 1 || firstTTL > 255 {
		fmt.Fprintln(os.Stderr, "error: ttl must be in range 1..255")
		os.Exit(2)
	}
	timeoutDuration := time.Duration(timeout * float64(time.Second))

	hostname := flag.Arg(0)

	fmt.Printf("%d %d %f %v %d %s %v\n",
		max_hops, nqueries, timeout, useICMP, firstTTL, hostname, timeoutDuration)
}
