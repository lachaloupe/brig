package main

import (
	"context"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/lachaloupe/brig/internal/image"
	"github.com/lachaloupe/brig/internal/userns"
	"github.com/lachaloupe/cli"
)

func openImages(exclusive bool) (*image.Store, error) {
	// Layers have files of other users than root.
	if err := userns.Enter(); err != nil {
		return nil, err
	}
	dir, err := image.DefaultDir()
	if err != nil {
		return nil, err
	}
	return image.Open(dir, exclusive)
}

// newTable aligns lines whose columns end with tabs.
func newTable(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
}

type ImagePullArgs struct {
	// The image's reference, such as alpine:3 or node:22-slim@sha256:HEX.
	//cli:arg
	//cli:required
	Image string
}

// RunImagePull pulls an image from its registry, again if brig has it already, for the next sandboxes.
func RunImagePull(ctx context.Context, args ImagePullArgs) error {
	s, err := openImages(false)
	if err != nil {
		return err
	}
	defer s.Close()
	img, err := s.Pull(ctx, args.Image, cli.Stderr(ctx))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cli.Stdout(ctx), "%s %s\n", img.Name, img.Digest)
	return err
}

// RunImageList lists the images brig has.
func RunImageList(ctx context.Context) error {
	s, err := openImages(false)
	if err != nil {
		return err
	}
	defer s.Close()
	images, err := s.List()
	if err != nil {
		return err
	}
	w := newTable(cli.Stdout(ctx))
	fmt.Fprintln(w, "NAME\tDIGEST\tLAYERS\tCREATED")
	for _, img := range images {
		fmt.Fprintf(w, "%s\t%.19s\t%d\t%s\n", img.Name, img.Digest, len(img.Layers), img.Created.Local().Format(time.DateTime))
	}
	return w.Flush()
}

type ImageRemoveArgs struct {
	// The image's reference.
	//cli:arg
	//cli:required
	Image string
}

// RunImageRemove has brig forget an image, whose layers brig image prune then removes.
func RunImageRemove(ctx context.Context, args ImageRemoveArgs) error {
	s, err := openImages(false)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Remove(args.Image)
}

// RunImagePrune removes the layers no image has, when no sandbox runs on an image.
func RunImagePrune(ctx context.Context) error {
	s, err := openImages(true)
	if err != nil {
		return err
	}
	defer s.Close()
	n, err := s.Prune()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cli.Stdout(ctx), "removed %d layers\n", n)
	return err
}
