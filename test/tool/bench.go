package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// benchResult has times in microseconds.
type benchResult struct {
	Count     int     `json:"count"`
	PerSecond float64 `json:"perSecond"`
	Failures  int     `json:"failures"`
	FirstErr  string  `json:"firstErr,omitempty"`
	P50       float64 `json:"p50"`
	P99       float64 `json:"p99"`
	Max       float64 `json:"max"`
}

// benchMain measures how long new connections take, or with --echo the round trips on
// one established connection. With --rate, connections start at fixed times whatever
// the earlier ones do, and the time counts from then, so that a stall is not hidden.
func benchMain(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	to := fs.String("to", "", "host:port")
	d := fs.Duration("for", 5*time.Second, "")
	workers := fs.Int("workers", 1, "")
	rate := fs.Int("rate", 0, "connections per second; 0: as many as possible")
	echo := fs.Bool("echo", false, "round trips on an established connection")
	check(fs.Parse(args))
	var mu sync.Mutex
	var all []time.Duration
	var r benchResult
	ctx, cancel := context.WithTimeout(context.Background(), *d)
	defer cancel()
	begin := time.Now()
	if *echo {
		all = echoes(ctx, *to)
	} else {
		var next chan time.Time
		if *rate > 0 {
			next = make(chan time.Time, *rate*int(d.Seconds()+1))
			go func() {
				defer close(next)
				for n := 0; ctx.Err() == nil; time.Sleep(time.Millisecond) {
					for ; n < int(time.Since(begin).Seconds()*float64(*rate)); n++ {
						next <- begin.Add(time.Duration(n) * time.Second / time.Duration(*rate))
					}
				}
			}()
		}
		var wg sync.WaitGroup
		for range *workers {
			wg.Go(func() {
				var mine []time.Duration
				var errs []error
				for ctx.Err() == nil {
					start := time.Now()
					if next != nil {
						t, ok := <-next
						if !ok {
							break
						}
						start = t
					}
					c, err := net.DialTimeout("tcp", *to, 5*time.Second)
					if err != nil {
						errs = append(errs, err)
						continue
					}
					mine = append(mine, time.Since(start))
					_ = c.(*net.TCPConn).SetLinger(0) // a reset, so that the port is free at once
					c.Close()
				}
				mu.Lock()
				defer mu.Unlock()
				all = append(all, mine...)
				r.Failures += len(errs)
				if len(errs) > 0 {
					r.FirstErr = errs[0].Error()
				}
			})
		}
		wg.Wait()
	}
	r.Count, r.PerSecond = len(all), float64(len(all))/time.Since(begin).Seconds()
	if len(all) > 0 {
		slices.Sort(all)
		at := func(p float64) float64 { return float64(all[int(p*float64(len(all)-1))].Nanoseconds()) / 1000 }
		r.P50, r.P99, r.Max = at(.5), at(.99), at(1)
	}
	check(json.NewEncoder(os.Stdout).Encode(r))
}

func echoes(ctx context.Context, to string) (all []time.Duration) {
	c, err := net.DialTimeout("tcp", to, 5*time.Second)
	check(err)
	defer c.Close()
	b := make([]byte, 256)
	_, err = c.Read(b) // the greeting
	check(err)
	for ctx.Err() == nil {
		start := time.Now()
		check(c.SetDeadline(start.Add(5 * time.Second)))
		_, err := c.Write(b[:4])
		check(err)
		_, err = io.ReadFull(c, b[:4])
		check(err)
		all = append(all, time.Since(start))
	}
	return all
}
