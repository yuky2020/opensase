// Command isolation-convert is the only program of the converter container (ADR-0073): it reads
// one file from standard input and writes its pages as raw pixels to standard output. The
// isolation node starts one container per file, without network and without mounts.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/yuky2020/opensase/internal/isolation/convert"
	"github.com/yuky2020/opensase/internal/isolation/safecopy"
)

func main() {
	// The limit holds also when the node that started the container is gone.
	ctx, cancel := context.WithTimeout(context.Background(), safecopy.Timeout)
	err := convert.Run(ctx, os.Stdin, os.Stdout, os.TempDir())
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolation-convert:", err)
		os.Exit(1)
	}
}
