package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/lachaloupe/cli"
)

// LogFormat is the format of brig's log.
type LogFormat string

const (
	LogText LogFormat = "text"
	LogJSON LogFormat = "json"
)

func (LogFormat) Strings() []string { return []string{string(LogText), string(LogJSON)} }

// openLog is the log args says, which it adds to, readable by its owner only.
func openLog(ctx context.Context, args RunArgs) (log *slog.Logger, closeLog func(), err error) {
	w := cli.Stderr(ctx)
	closeLog = func() {}
	if args.Log != "" {
		f, err := os.OpenFile(args.Log, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return nil, nil, err
		}
		w, closeLog = f, func() { f.Close() }
	}
	if args.LogFormat == LogJSON {
		return slog.New(slog.NewJSONHandler(w, nil)), closeLog, nil
	}
	return slog.New(slog.NewTextHandler(w, nil)), closeLog, nil
}
