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

// openLog is the log in the file at path, which it adds to, readable by its owner only, or on stderr without one.
func openLog(ctx context.Context, path string, format LogFormat) (log *slog.Logger, closeLog func(), err error) {
	w := cli.Stderr(ctx)
	closeLog = func() {}
	if path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return nil, nil, err
		}
		w, closeLog = f, func() { f.Close() }
	}
	if format == LogJSON {
		return slog.New(slog.NewJSONHandler(w, nil)), closeLog, nil
	}
	return slog.New(slog.NewTextHandler(w, nil)), closeLog, nil
}
