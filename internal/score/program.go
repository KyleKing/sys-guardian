package score

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/kyleking/sys-guardian/internal/proc"
)

var interpreters = map[string]bool{
	"bash": true, "bun": true, "deno": true, "node": true, "perl": true,
	"python": true, "ruby": true, "sh": true, "zsh": true,
}

// programNames lists the lowercased names p runs as: its own, its executable,
// the script or module an interpreter runs, and Chromium-style --type flags.
func programNames(p proc.Proc) []string {
	names := []string{p.Name}
	if len(p.Args) == 0 {
		return lowerAll(names)
	}
	exe := filepath.Base(p.Args[0])
	names = append(names, exe)
	rest := p.Args[1:]
	if interpreters[strings.TrimRight(strings.ToLower(exe), "0123456789.")] {
		names = append(names, scriptNames(rest)...)
	}
	for _, arg := range rest {
		if strings.HasPrefix(arg, "--type=") {
			names = append(names, arg)
		}
	}

	return lowerAll(names)
}

// scriptNames returns nothing for inline code (-c, -e): its text is not a program.
func scriptNames(args []string) []string {
	for i, arg := range args {
		switch {
		case arg == "-c" || arg == "-e":
			return nil
		case arg == "-m" && i+1 < len(args):
			return []string{args[i+1]}
		case !strings.HasPrefix(arg, "-"):
			base := filepath.Base(arg)

			return append(packageNames(arg), strings.TrimSuffix(base, filepath.Ext(base)))
		}
	}

	return nil
}

// packageNames returns the npm package, with any scope, that owns path.
func packageNames(path string) []string {
	const marker = "node_modules/"
	i := strings.LastIndex(path, marker)
	if i < 0 {
		return nil
	}
	parts := strings.Split(path[i+len(marker):], "/")
	if len(parts) > 1 && strings.HasPrefix(parts[0], "@") {
		return []string{parts[0] + "/" + parts[1]}
	}

	return parts[:1]
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}

	return out
}

// RunsPytest reports whether p is a pytest process or a runner wrapping it.
func RunsPytest(p proc.Proc) bool {
	return slices.ContainsFunc(programNames(p), func(name string) bool {
		return strings.Contains(name, "pytest")
	})
}
