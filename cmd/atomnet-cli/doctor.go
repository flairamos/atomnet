package main

import (
	"fmt"

	"atomnet/core/diag"
	"atomnet/core/identity"
)

func runDoctor(ident *identity.Identity, cfg *config) []diag.Check {
	return diag.Run(ident, cfg)
}

func cmdDoctor() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ident, err := loadIdentity(true)
	if err != nil {
		return err
	}

	checks := runDoctor(ident, cfg)
	failures := 0
	for _, c := range checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
			failures++
		}
		fmt.Printf("%s %-18s %s\n", mark, c.Name, c.Detail)
	}
	if failures > 0 {
		return fmt.Errorf("%d check(s) failed", failures)
	}
	fmt.Println("\nall checks passed")
	return nil
}
