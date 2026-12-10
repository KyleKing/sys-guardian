//go:build !darwin

package proc

// Terminal reports no terminal: pane hints are darwin only.
func Terminal(int32) (func(string) error, bool) {
	return nil, false
}
