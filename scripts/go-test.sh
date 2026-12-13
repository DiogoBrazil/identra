#!/usr/bin/env bash
# Runs `go test -v` with the given arguments, prints only each package result and the output of
# the packages that failed (as `go test` without -v does), and ends with a colored count of tests
# and subtests. Exits with the same code as `go test`.
set -o pipefail

go test -v "$@" 2>&1 | awk '
	BEGIN { BLUE = "\033[34m"; RED = "\033[31m"; GREEN = "\033[32m"; YELLOW = "\033[33m"; RESET = "\033[0m" }

	/^ *--- PASS:/ { passed++ }
	/^ *--- FAIL:/ { failed++ }
	/^ *--- SKIP:/ { skipped++ }

	/^(ok|\?) / { print; package_output = ""; next }
	/^FAIL\t/   { printf "%s", package_output; print; package_output = ""; next }
	/^(PASS|FAIL)$/ { next }
	/^ *(=== (RUN|PAUSE|CONT|NAME)|--- (PASS|SKIP):)/ { next }
	{ package_output = package_output $0 "\n" }

	END {
		printf "\n%sTotal: %d%s\n", BLUE, passed + failed + skipped, RESET
		printf "%sPassed: %d%s\n", GREEN, passed, RESET
		printf "%sFailed: %d%s\n", RED, failed, RESET
		printf "%sSkipped: %d%s\n", YELLOW, skipped, RESET
	}
'
