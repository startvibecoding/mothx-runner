#!/bin/bash
#
# Checks executed inside the Alpine test image. PROFILE selects which Linux
# backend the container is expected to exercise:
#
#   bwrap    privileged container: bwrap can create namespaces, expect full
#   landlock restricted container: bwrap cannot mount proc, expect landlock
#   none     explicit mode=none sanity checks
#
# The script must stay runnable with the image's minimal userland (bash, jq,
# busybox). It is invoked by hack/podman-linux-test.sh.

set -uo pipefail

RUNNER=${RUNNER:-/usr/local/bin/mothx-runner}
STATE=${STATE:-/state}
WORK=${WORK:-/work}
PROFILE=${PROFILE:-bwrap}
OUTSIDE=${OUTSIDE:-/escape}

passed=0
failed=0
skipped=0
errors=/tmp/mothx-runner-checks.err

ok() { printf 'PASS  %-42s %s\n' "$1" "${2:-}"; passed=$((passed + 1)); }
bad() { printf 'FAIL  %-42s %s\n' "$1" "${2:-}"; failed=$((failed + 1)); }
skip() { printf 'SKIP  %-42s %s\n' "$1" "${2:-}"; skipped=$((skipped + 1)); }

jassert() { # name, json, jq expression
	local name=$1 json=$2 expr=$3
	if printf '%s' "$json" | jq -e "$expr" >/dev/null 2>&1; then
		ok "$name"
	else
		bad "$name" "assertion failed: $expr"
		printf '%s' "$json" >>"$errors"
		printf '\n' >>"$errors"
	fi
}

exec_json() { # name, request json, extra args...
	local name=$1 json=$2
	shift 2
	local out rc
	out=$(printf '%s' "$json" | "$RUNNER" exec --request - --format json \
		--state-dir "$STATE" "$@" 2>"$errors")
	rc=$?
	if [ "$rc" -ne 0 ]; then
		bad "$name" "runner exited $rc: $(tr '\n' ' ' <"$errors")"
		return 1
	fi
	printf '%s' "$out"
}

reset_work() {
	rm -rf "$WORK" "$OUTSIDE" "$STATE"
	mkdir -p "$WORK" "$STATE"
}

bwrap_checks() {
	echo "== bwrap: namespaces available (privileged container)"

	local doc
	doc=$("$RUNNER" doctor --format json --state-dir "$STATE" 2>"$errors")
	if [ $? -ne 0 ]; then
		bad "doctor" "$(cat "$errors")"
		return
	fi
	jassert "doctor: linux host" "$doc" '.goos == "linux"'
	jassert "doctor: bwrap available" "$doc" \
		'([.backends[] | select(.name == "bwrap")][0].available) == true'
	jassert "doctor: landlock available" "$doc" \
		'([.backends[] | select(.name == "landlock")][0].available) == true'

	local sel
	sel=$("$RUNNER" selftest --format json --state-dir "$STATE" 2>"$errors")
	if [ $? -ne 0 ]; then
		bad "selftest" "$(cat "$errors")"
		return
	fi
	jassert "selftest: bwrap selected" "$sel" '.backend == "bwrap"'
	jassert "selftest: full enforcement" "$sel" '.enforcement == "full"'
	jassert "selftest: all 12 cases pass" "$sel" '.passed == 12 and .failed == 0 and .skipped == 0'

	cli_checks bwrap
}

landlock_checks() {
	echo "== landlock: restricted container without user namespaces"

	local doc
	doc=$("$RUNNER" doctor --format json --state-dir "$STATE" 2>"$errors")
	if [ $? -ne 0 ]; then
		bad "doctor" "$(cat "$errors")"
		return
	fi
	jassert "doctor: bwrap unavailable" "$doc" \
		'([.backends[] | select(.name == "bwrap")][0].available) == false'
	jassert "doctor: landlock available" "$doc" \
		'([.backends[] | select(.name == "landlock")][0].available) == true'

	local sel
	sel=$("$RUNNER" selftest --format json --state-dir "$STATE" 2>"$errors")
	local sel_rc=$?
	if [ "$sel_rc" -eq 125 ]; then
		bad "selftest" "$(cat "$errors")"
		return
	fi
	jassert "selftest: landlock selected" "$sel" '.backend == "landlock"'
	jassert "selftest: partial enforcement reported" "$sel" '.enforcement == "partial"'

	# Landlock cannot express the deny set, and it does not remap TMPDIR from
	# /tmp to the task scratch (the scratch write is denied). Both show up as
	# case failures instead of being hidden; anything else failing is a
	# regression.
	local failed_names
	failed_names=$(printf '%s' "$sel" | jq -r '.cases[] | select(.status == "fail") | .name' | sort)
	local expected=$'governance-readonly\nscratch-persistence\nstrict-mode-readonly'
	if [ "$failed_names" = "$expected" ]; then
		ok "selftest: only known landlock gaps fail" \
			"governance carve-out, strict require, TMPDIR remap"
	else
		bad "selftest: unexpected landlock failures" \
			"$(printf '%s' "$failed_names" | tr '\n' ' ')"
	fi
	printf '%s' "$sel" | jq -r '.cases[] | "      \(.status) \(.name) \(.detail // "")"' >>"$errors"

	landlock_scope_checks
	cli_checks landlock
}

landlock_scope_checks() {
	local root="$WORK/landlock-root"
	mkdir -p "$root"

	# A fresh root has no deny entries, so landlock can report full enforcement.
	local inside
	inside=$(exec_json "landlock: write inside root" "$(cat <<EOF
{"policy":{"workspaceRoots":["$root"],"mode":"standard"},"command":"echo inside > $root/inside.txt"}
EOF
)")
	[ $? -eq 0 ] && {
		jassert "landlock: selected backend" "$inside" '.backend == "landlock"'
		jassert "landlock: write inside succeeds" "$inside" '.exitCode == 0'
		if [ -f "$root/inside.txt" ]; then ok "landlock: file appears on the host"; else bad "landlock: file appears on the host"; fi
	}

	local outside
	outside=$(exec_json "landlock: write outside root" "$(cat <<EOF
{"policy":{"workspaceRoots":["$root"],"mode":"standard"},"command":"echo escaped > $OUTSIDE"}
EOF
)")
	if [ $? -eq 0 ]; then
		jassert "landlock: outside write denied" "$outside" '.exitCode != 0 and .denied == true'
		if [ -e "$OUTSIDE" ]; then bad "landlock: escape file absent"; else ok "landlock: escape file absent"; fi
	fi

	local read
	read=$(exec_json "landlock: read unrestricted" "$(cat <<EOF
{"policy":{"workspaceRoots":["$root"],"mode":"standard"},"command":"cat /etc/hostname"}
EOF
)")
	[ $? -eq 0 ] && jassert "landlock: read succeeds" "$read" '.exitCode == 0'

	# Document the carve-out gap rather than pretend it is covered: with a
	# .git in the root the result must be partial and the write must go through.
	mkdir -p "$root/.git"
	printf 'orig\n' >"$root/.git/config"
	local gap
	gap=$(exec_json "landlock: governance carve-out gap" "$(cat <<EOF
{"policy":{"workspaceRoots":["$root"],"mode":"standard"},"command":"echo hacked >> $root/.git/config"}
EOF
)")
	if [ $? -eq 0 ]; then
		jassert "landlock: deny gap reported" "$gap" \
			'.enforcement == "partial" and (.enforcementGaps | index("deny-entries")) != null'
		jassert "landlock: gap is observable" "$gap" '.exitCode == 0'
		if grep -q hacked "$root/.git/config"; then
			ok "landlock: governance write went through (known gap)"
		else
			bad "landlock: governance write went through" "deny set was unexpectedly enforced"
		fi
	fi
}

cli_checks() {
	local backend=$1

	# The command's exit code stays in the result; the runner itself exits 0.
	local exitcode
	exitcode=$(exec_json "$backend: command exit code preserved" "$(cat <<EOF
{"policy":{"workspaceRoots":["$WORK"],"mode":"standard"},"command":"exit 7"}
EOF
)")
	[ $? -eq 0 ] && jassert "$backend: command exit code in result" "$exitcode" \
		'.exitCode == 7 and .network == "not-isolated"'

	# Resource limits must go through the shim helper even in a minimal image.
	local limits
	limits=$(exec_json "$backend: resource limits via shim" "$(cat <<EOF
{"policy":{"workspaceRoots":["$WORK"],"mode":"standard"},"command":"ulimit -n","limits":{"maxOpenFiles":64}}
EOF
)")
	[ $? -eq 0 ] && {
		jassert "$backend: nofile limit recorded" "$limits" \
			'(.appliedLimits | index("nofile=64")) != null'
		jassert "$backend: nofile limit applied" "$limits" \
			'(.stdout | gsub("\\s"; "")) == "64"'
	}

	# Audit records carry names, never values.
	local audit="$STATE/audit.jsonl"
	rm -f "$audit"
	local audited
	audited=$(printf '%s' "$(cat <<EOF
{"policy":{"workspaceRoots":["$WORK"],"mode":"standard"},"command":"echo \$MOTHX_SECRET","env":{"MOTHX_SECRET":"do-not-log-123"}}
EOF
)" | "$RUNNER" exec --request - --format json --state-dir "$STATE" \
		--audit "$audit" 2>"$errors")
	if [ $? -eq 0 ]; then
		ok "$backend: audit command ran"
		if [ -s "$audit" ] && ! grep -q 'do-not-log-123' "$audit"; then
			ok "$backend: audit omits env values"
		else
			bad "$backend: audit omits env values" "value leaked or record missing"
		fi
		if jq -e '.envKeys | index("MOTHX_SECRET")' "$audit" >/dev/null 2>&1; then
			ok "$backend: audit keeps env keys"
		else
			bad "$backend: audit keeps env keys"
		fi
	fi

	# A runner-side failure exits 125 and never starts a command.
	printf '{' | "$RUNNER" exec --request - --format json >/dev/null 2>"$errors"
	local bad_rc=$?
	if [ "$bad_rc" -eq 125 ]; then
		ok "$backend: bad request exits 125"
	else
		bad "$backend: bad request exits 125" "exit=$bad_rc"
	fi

	"$RUNNER" >/dev/null 2>&1
	if [ $? -eq 2 ]; then
		ok "$backend: usage error exits 2"
	else
		bad "$backend: usage error exits 2"
	fi
}

none_checks() {
	echo "== none: explicit unsandboxed mode"
	if [ -e "$OUTSIDE" ]; then
		bad "none: precondition" "$OUTSIDE exists before the run"
		return
	fi
	local res
	res=$(exec_json "none: writes outside" "$(cat <<EOF
{"policy":{"workspaceRoots":["$WORK"],"mode":"none"},"command":"echo unsandboxed > $OUTSIDE"}
EOF
)")
	[ $? -eq 0 ] && {
		jassert "none: backend selected" "$res" '.backend == "none"'
		jassert "none: no enforcement claimed" "$res" '.enforcement == "none"'
		jassert "none: write succeeds" "$res" '.exitCode == 0'
		if [ -f "$OUTSIDE" ]; then ok "none: write really happened"; else bad "none: write really happened"; fi
	}
	record_doctor_common
}

record_doctor_common() {
	local doc
	doc=$("$RUNNER" doctor --format json --state-dir "$STATE" 2>"$errors")
	if [ $? -eq 0 ]; then
		jassert "doctor: network gap is stated" "$doc" \
			'(.notes | join(" ")) | contains("network isolation is not implemented")'
	fi
}

reset_work
case "$PROFILE" in
bwrap) bwrap_checks ;;
landlock) landlock_checks ;;
none) none_checks ;;
*)
	echo "unknown PROFILE=$PROFILE" >&2
	exit 2
	;;
esac

echo
echo "profile $PROFILE: passed $passed, failed $failed, skipped $skipped"
if [ "$failed" -ne 0 ]; then
	echo "---- captured diagnostics ----" >&2
	cat "$errors" >&2
	exit 1
fi
