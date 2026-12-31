package cli

import (
	"context"
	"io"
	"os"
)

func run(args []string, stdout, stderr io.Writer) int {
	return Run(context.Background(), args, os.Stdin, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return Run(ctx, args, os.Stdin, stdout, stderr)
}
