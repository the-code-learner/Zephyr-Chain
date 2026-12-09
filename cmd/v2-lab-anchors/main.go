// Command v2-lab-anchors independently validates a public-only temporary
// multi-runner genesis and derives its Protocol V2 network and validator pins.
// It must never be used as evidence of mainnet identity or trusted key custody.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zephyr-chain/zephyr-chain/internal/v2/genesis"
)

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("v2-lab-anchors", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	ack := flags.Bool("acknowledge-lab-only", false, "required devnet-only guard")
	path := flags.String("genesis", "", "temporary public-only V2 genesis JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !*ack || *path == "" || flags.NArg() != 0 {
		return errors.New("lab acknowledgement and genesis required")
	}
	info, err := os.Lstat(*path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 1<<20 {
		return errors.New("invalid temporary genesis file")
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	g, err := genesis.ParseJSON(raw)
	if err != nil {
		return err
	}
	if !strings.Contains(strings.ToLower(g.ChainName), "lab") ||
		len(g.Validators) != 4 || len(g.Allocations) != 0 {
		return errors.New("only empty four-validator devnet lab genesis supported")
	}
	anchor, err := g.TrustAnchor()
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Mode          string `json:"mode"`
		NetworkID     string `json:"networkId"`
		ValidatorRoot string `json:"validatorRoot"`
	}{
		Mode:          "ephemeral-two-runner-devnet-not-mainnet",
		NetworkID:     anchor.Network.String(),
		ValidatorRoot: anchor.ValidatorRoot.String(),
	})
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "V2 public lab genesis pinning refused:", err)
		os.Exit(1)
	}
}
