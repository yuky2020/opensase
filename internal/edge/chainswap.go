package edge

// swapChain makes chain, jumped to from position 1 of hook, hold exactly rules (each without
// "-A <chain>"). The rules go into a second chain first, and one replace command switches to
// it, so no packet passes while the list is half written, and a failure leaves the old rules
// in place. active is the chain in use ("" before the first call); the caller keeps it.
//
// The first call after a start empties chain before it fills it: rules of an earlier process
// may still be there, and no device has a tunnel yet.
func swapChain(ipt func(args ...string) error, hook, chain string, active *string, rules [][]string) error {
	next := chain + "-A"
	if *active == next {
		next = chain + "-B"
	}
	if *active == "" {
		_ = ipt("-N", chain) // ignore "Chain already exists"; permission errors surface below
		if ipt("-C", hook, "-j", chain) != nil {
			if err := ipt("-I", hook, "1", "-j", chain); err != nil {
				return err
			}
		}
		if err := ipt("-F", chain); err != nil {
			return err
		}
	}
	_ = ipt("-N", next)
	if err := ipt("-F", next); err != nil {
		return err
	}
	for _, r := range rules {
		if err := ipt(append([]string{"-A", next}, r...)...); err != nil {
			return err
		}
	}
	if *active == "" {
		if err := ipt("-A", chain, "-j", next); err != nil {
			return err
		}
	} else if err := ipt("-R", chain, "1", "-j", next); err != nil {
		*active = "" // someone else changed the chain: start over at the next call
		return err
	}
	*active = next
	return nil
}
