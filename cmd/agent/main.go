// Command agent runs on every node, decides the connections of its pods and logs
// them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"kubeknock/internal/product"
)

const usage = `usage:
  agent run --config FILE        protect the pods of this node
  agent detach --all [--config FILE]
                                 remove all rules from this node, without the server,
                                 and keep it that way until "attach"
  agent attach                   undo detach
  agent version`

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil))) // stdout is for events only
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := command(ctx, os.Args[1:]); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func command(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	config := f.String("config", "/etc/agent/agent.yaml", "configuration file")
	all := f.Bool("all", false, "confirm that every pod of this node loses its protection")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "run":
		err := run(ctx, *config)
		for errors.Is(err, errDetached) { // stay, or "detach" would be cut off when this process ends
			slog.Warn("detached", "result", err)
			err = run(ctx, *config)
		}
		return err
	case "detach":
		if !*all {
			return errors.New("detach removes the protection of every pod on this node; confirm with --all")
		}
		return detach(ctx, *config)
	case "attach":
		return attach()
	case "version":
		fmt.Println(product.Name, product.Version)
		return nil
	}
	return errors.New(usage)
}
