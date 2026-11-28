package main

import "runtime/debug"

// version is set at build time by the release workflow and Containerfile:
//
//	go build -ldflags "-X main.version=v1.2.3"
var version = ""

// versionString reports the version for -version. Without a version from the
// build, it uses the one the Go toolchain recorded: the module version for
// "go install ...@v1.2.3", or a pseudo-version with the git commit (and
// "+dirty" for uncommitted changes) for a build from a checkout.
func versionString() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
