package proto

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// ClosureDigest hashes every path of the closure with its content hash. A store
// path alone names how something was built, so a compromised cache signer could
// otherwise deliver different content under an approved path.
func ClosureDigest(ctx context.Context, path string) (string, error) {
	out, err := nixStore(ctx, "--query", "--requisites", path)
	if err != nil {
		return "", err
	}
	paths := strings.Fields(out)
	sort.Strings(paths)
	h := sha256.New()
	for start := 0; start < len(paths); start += 500 {
		chunk := paths[start:min(start+500, len(paths))]
		out, err := nixStore(ctx, append([]string{"--query", "--hash"}, chunk...)...)
		if err != nil {
			return "", err
		}
		hashes := strings.Fields(out)
		if len(hashes) != len(chunk) {
			return "", fmt.Errorf("nix-store върна %d хеша за %d пътя", len(hashes), len(chunk))
		}
		for i, p := range chunk {
			fmt.Fprintf(h, "%s %s\n", p, hashes[i])
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func nixStore(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "nix-store", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("nix-store: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}
