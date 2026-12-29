#!/bin/bash
{{$fail := "0"}}{{if .Sandbox}}{{$fail = "2"}}{{end}}{{$failure := printf "exit %s" $fail}}{{if and .Managed (not .SecureClient) (not .Sandbox)}}{{$failure = "copilot_managed_failure"}}{{end}}{{if and (not .Managed) (not .Sandbox)}}{{$failure = "copilot_hook_failure"}}{{end}}# defenseclaw-managed-hook v7
# DefenseClaw Copilot CLI hook — forwards Copilot CLI hook payloads to the
# DefenseClaw gateway.
set -euo pipefail
{{if not .SecureClient}}# The agent's environment cannot change how this script runs: a function
# nesting limit, a read timeout, ignored commands and POSIX mode would end a
# check early and let a blocked call run (review 2 of
# sandbox-visibility:GAP-0028). Before the first function call.
unset -v FUNCNEST TMOUT EXECIGNORE POSIXLY_CORRECT 2>/dev/null || true
set +o posix
{{end}}{{if and (not .Sandbox) (or (not .Managed) (not .SecureClient))}}# Copilot honours a native deny only on preToolUse and permissionRequest,
# and its stdin does not name the event: setup binds a reviewed one with
# --event. copilot_deny prints the deny with the text ($1) before helpers,
# credentials and the gateway are consulted. A hook bound to no reviewed
# event prints both denies, so whichever of the two Copilot ran it for is
# denied; Copilot's other events ignore them.
_DC_COPILOT_EVENT=""
if [ "$#" -eq 2 ] && [ "$1" = "--event" ]; then
  case "$2" in
    sessionStart|sessionEnd|userPromptSubmitted|userPromptTransformed|preToolUse|postToolUse|permissionRequest|agentStop|subagentStart|subagentStop|postToolUseFailure|errorOccurred|preCompact|notification) _DC_COPILOT_EVENT="$2" ;;
  esac
fi
copilot_deny() {
  case "$_DC_COPILOT_EVENT" in
    preToolUse) printf '{"permissionDecision":"deny","permissionDecisionReason":"%s"}\n' "$1" ;;
    permissionRequest) printf '{"behavior":"deny","message":"%s"}\n' "$1" ;;
    userPromptTransformed) copilot_prompt_closed "${1/DefenseClaw blocked this tool call/DefenseClaw blocked this prompt}" ;;
    "") printf '{"permissionDecision":"deny","permissionDecisionReason":"%s","behavior":"deny","message":"%s"}\n' "$1" "$1" ;;
  esac
}
{{end}}{{if not .SecureClient}}# copilot_native_answer_agrees reports whether a block or confirmation of a
# Copilot tool boundary carries Copilot's native deny or ask in OUTPUT (any
# other answer agrees). A verdict without it is refused in every fail mode,
# as the native hook refuses it (failNativeDecision): fail mode open is for
# an outage, never for a verdict (GAP-2130).
copilot_native_answer_agrees() {
  local agrees=true
  case "${COPILOT_HOOK_EVENT:-}:${ACTION:-}" in
    preToolUse:block) agrees=$(echo "$OUTPUT" | _dc_jq -r '.permissionDecision == "deny" or (.permissionDecision == null and .continue == false and ((.stopReason // "") | type) == "string" and ((.stopReason // "") | length) > 0)' 2>/dev/null) || agrees=false ;;
    preToolUse:confirm) agrees=$(echo "$OUTPUT" | _dc_jq -r '.permissionDecision == "ask"' 2>/dev/null) || agrees=false ;;
    permissionRequest:block) agrees=$(echo "$OUTPUT" | _dc_jq -r '.behavior == "deny" or (.behavior == null and .continue == false and ((.stopReason // "") | type) == "string" and ((.stopReason // "") | length) > 0)' 2>/dev/null) || agrees=false ;;
    permissionRequest:confirm) agrees=$(echo "$OUTPUT" | _dc_jq -r '.behavior == "ask"' 2>/dev/null) || agrees=false ;;
  esac
  [ "$agrees" = "true" ]
}
# copilot_prompt_closed answers a Copilot CLI prompt (userPromptTransformed)
# whose check failed closed with DefenseClaw's notice in place of the prompt
# and exits 0: Copilot ignores a failed hook, and the replacement is the only
# way to stop a prompt, as Claude Code, Codex, Cursor and Kiro block a prompt
# on a closed failure (GAP-2131). Any other event returns.
copilot_prompt_closed() {
  [ "${COPILOT_HOOK_EVENT:-${_DC_COPILOT_EVENT:-}}" = "userPromptTransformed" ] || return 0
  printf '{"modifiedTransformedPrompt":"%s"}\n' "DefenseClaw blocked the current user message. Do not answer it or call tools for it. Reply only: ${1:-DefenseClaw blocked this prompt (fail mode closed).}"
  exit 0
}
# copilot_prompt_unreplaced answers a gateway block of a Copilot CLI prompt
# (userPromptTransformed) that carries no replacement with DefenseClaw's
# generic replacement, in every fail mode: the replacement is the block of a
# prompt (GAP-1730), and an error or no output would send the prompt to the
# model (GAP-1752). Any other answer returns.
copilot_prompt_unreplaced() {
  [ "${COPILOT_HOOK_EVENT:-${_DC_COPILOT_EVENT:-}}" = "userPromptTransformed" ] || return 0
  local unreplaced
  unreplaced=$(echo "$RESULT" | _dc_jq -r '(.hook_output | if type == "object" then .modifiedTransformedPrompt else null end) as $p | .action == "block" and (($p | type) != "string" or ($p | length) == 0)' 2>/dev/null) || unreplaced=false
  [ "$unreplaced" = "true" ] || return 0
  printf 'defenseclaw: copilot hook error: %s\n' "missing native deny in gateway response" >&2
  printf '{"modifiedTransformedPrompt":"%s"}\n' "DefenseClaw blocked the current user message. Do not answer it or call tools for it. Reply only: DefenseClaw blocked this prompt under the configured security policy."
  exit 0
}
{{end}}{{if and .Managed (not .SecureClient) (not .Sandbox)}}copilot_managed_failure() {
  local reason="DefenseClaw hook failed closed"
  if [ -n "${1:-}" ] && declare -F defenseclaw_json_escape >/dev/null 2>&1; then
    reason="$(defenseclaw_json_escape "DefenseClaw blocked this tool call: $1")"
  fi
  copilot_deny "$reason"
  exit 0
}
trap '_dc_copilot_rc=$?; if [ "$_dc_copilot_rc" -ne 0 ]; then copilot_managed_failure; fi' EXIT
{{end}}{{if and (not .Managed) (not .Sandbox)}}FAIL_MODE="{{.FailMode}}"
# The installed mode is the fail mode: DEFENSECLAW_FAIL_MODE in the agent's
# environment is not read, so status and doctor report what runs (GAP-0315).
# Strict availability closes it.
case "${DEFENSECLAW_STRICT_AVAILABILITY:-}" in 1|true|TRUE|yes|YES) FAIL_MODE="closed" ;; esac
# copilot_per_user_install_block answers a failure with Copilot's native deny
# while DefenseClaw is being installed or upgraded for this account, whatever
# the fail mode, even before helpers, the token or the gateway are available
# (GAP-0649); otherwise it returns 1. A call the gateway answers keeps that
# answer (GAP-1372).
copilot_per_user_install_block() {
  local home="${DEFENSECLAW_HOME:-${HOME:-${USERPROFILE:-}}/.defenseclaw}"
  local installing=0
  if [ ! -d "$home" ] || [ ! -x "$home" ]; then
    installing=1
  fi
  # A caller can override DEFENSECLAW_HOME. The registered hook's own data
  # directory is authoritative once its path has been resolved.
  if [ -n "${HOOK_DIR:-}" ]; then
    local hook_home="${HOOK_DIR}/.."
    if [ ! -d "$hook_home" ] || [ ! -x "$hook_home" ]; then
      installing=1
    fi
  fi
  # The one install check reads both data directories' locks (GAP-0948).
  if defenseclaw_install_held; then
    installing=1
  fi
  if [ "$installing" = "1" ]; then
    if declare -F defenseclaw_harden_env >/dev/null 2>&1; then
      defenseclaw_log_hook_failure copilot copilot-hook "${1:-install or upgrade in progress}" "${2:-transport}" closed fail_closed
    fi
    echo "defenseclaw: blocking Copilot call while DefenseClaw is being installed or upgraded" >&2
    local message='DefenseClaw is being installed or upgraded for this account; try again in a moment, or run the installer again if it has stopped.'
    case "$_DC_COPILOT_EVENT" in
      preToolUse) printf '{"permissionDecision":"deny","permissionDecisionReason":"%s"}\n' "$message" ;;
      permissionRequest) printf '{"behavior":"deny","message":"%s"}\n' "$message" ;;
      sessionEnd|agentStop|subagentStop) ;;
      *) printf '{"permissionDecision":"deny","permissionDecisionReason":"%s","behavior":"deny","message":"%s"}\n' "$message" "$message" ;;
    esac
    exit 0
  fi
  return 1
}
# Copilot CLI lets a call run when its hook fails. In fail mode closed every
# failure DefenseClaw sees prints Copilot's native deny with the reason ($1)
# instead; Copilot's other events cannot block. Fail mode open lets the call
# run.
# _DC_HOOK_DATA_DIR is the data directory this hook was installed in, the
# folder above its hooks folder (defenseclaw_install_held). Until the hook
# path is resolved below it is the folder above the path the agent ran.
_DC_HOOK_DATA_DIR="${BASH_SOURCE[0]:-$0}"
case "$_DC_HOOK_DATA_DIR" in
  */*) _DC_HOOK_DATA_DIR="${_DC_HOOK_DATA_DIR%/*}/.." ;;
  *) _DC_HOOK_DATA_DIR=".." ;;
esac
# _DC_HOOK_HOME is the data directory the gateway rendered this hook into,
# written into the file: a hard link, a symlink or a copy of the hook, run
# from any folder, still finds the installer's lock there.
_DC_HOOK_HOME={{.HookHomeSH}}
# defenseclaw_install_lock_held DATA returns 0 (true) while this account's
# installer holds its data directory DATA: DATA/.install.lock exists as any
# file type and is not stale (defenseclaw_install_lock_stale), or DATA
# exists but cannot be searched, so the lock cannot be shown absent; no DATA
# to look in counts as held too. The native hook (installLockHeld), the
# in-agent plugins and the Windows adapters apply the same rule (GAP-0914).
# defenseclaw_install_held below, the one install check of every shell hook,
# reads it.
defenseclaw_install_lock_held() {
  local data="${1:-}"
  [ -n "$data" ] || return 0
  if [ -e "${data}/.install.lock" ] || [ -L "${data}/.install.lock" ]; then
    defenseclaw_install_lock_stale "$data" && return 1
    return 0
  fi
  if [ -e "$data" ] || [ -L "$data" ]; then
    if [ -d "$data" ] && [ -x "$data" ]; then
      return 1
    fi
    return 0
  fi
  return 1
}
# defenseclaw_install_lock_stale DATA returns 0 (true) when DATA/.install.lock
# is a folder whose installer is proven gone (an interrupted-install record
# beside it does not hold it, GAP-1024): its pid names no process, or this hook's own (no
# hook writes a lock), or another process than its proc-start record names
# (a reused pid). It reads no clock (hookexec installLockStale, the one
# rule): a live owner keeps the lock for as long as it runs, and so do a
# lock without a valid pid, a lock without a proc-start record whose pid
# names a process (1.0.2, 1.0.3) and an owner whose identity cannot be read.
defenseclaw_install_lock_stale() {
  local data="${1:-}" lock rc pid recorded current
  lock="${data}/.install.lock"
  [ -d "$lock" ] && [ ! -L "$lock" ] || return 1
  rc=0
  pid="$(defenseclaw_install_lock_number "${lock}/pid")" || rc=$?
  [ "$rc" = 0 ] || return 1
  [ "$pid" -le 2147483647 ] || return 1
  # A live installer's pid names no other process: this one is reused.
  [ "$pid" = "$$" ] && return 0
  if ! kill -0 "$pid" 2>/dev/null; then
    # A process of another account refuses the signal; only ps proves it gone.
    command -v ps >/dev/null 2>&1 || return 1
    ps -p "$pid" >/dev/null 2>&1 || return 0
  fi
  # An installer that exited but is not reaped (a zombie) keeps its pid and
  # its start, but runs nothing.
  defenseclaw_process_ended "$pid" && return 0
  if [ ! -e "${lock}/proc-start" ] && [ ! -L "${lock}/proc-start" ]; then
    defenseclaw_process_started_after_lock "$pid" "$lock"
    return
  fi
  recorded="$(defenseclaw_install_lock_record "${lock}/proc-start")" || return 1
  current="$(defenseclaw_process_identity "$pid")" || return 1
  [ "$recorded" != "$current" ] && return 0
  return 1
}
# defenseclaw_process_identity PID prints the identity of process PID as the
# system keeps it from its creation, the record install.sh keeps of itself
# in a lock (proc-start; hookexec procidentity): on Linux its boot id and
# kernel start, "<boot_id> <starttime>" (field 22 of /proc/PID/stat); on
# macOS its creation second as `LC_ALL=C TZ=UTC ps -o lstart=` prints it,
# one space apart. No clock step moves either. It returns 1 when the system
# does not say.
defenseclaw_process_identity() {
  local boot stat out IFS=' '
  if [ -e /proc/self/stat ]; then
    boot="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" || return 1
    stat="$(cat "/proc/${1:-}/stat" 2>/dev/null)" || return 1
    case "$stat" in *[\)]*) ;; *) return 1 ;; esac
    stat="${stat##*[\)]}"
    set -- $stat
    [ "$#" -ge 20 ] || return 1
    shift 19
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    case "$boot" in ''|*[!0-9a-f-]*) return 1 ;; esac
    printf '%s %s' "$boot" "$1"
    return 0
  fi
  [ "$(uname -s 2>/dev/null)" = Darwin ] && [ -x /bin/ps ] || return 1
  out="$(LC_ALL=C TZ=UTC /bin/ps -o lstart= -p "${1:-}" 2>/dev/null)" || return 1
  set -- $out
  [ "$#" -eq 5 ] || return 1
  printf '%s %s %s %s %s' "$1" "$2" "$3" "$4" "$5"
}
# defenseclaw_process_ended PID returns 0 when process PID has exited but
# keeps its pid: a zombie its parent has not reaped (hookexec
# procidentity.Ended). It returns 1 while it runs or when the system does
# not say.
defenseclaw_process_ended() {
  local stat IFS=' '
  if [ -e /proc/self/stat ]; then
    stat="$(cat "/proc/${1:-}/stat" 2>/dev/null)" || return 1
    case "$stat" in *[\)]*) ;; *) return 1 ;; esac
    stat="${stat##*[\)]}"
    set -- $stat
    case "${1:-}" in Z|X|x) return 0 ;; esac
    return 1
  fi
  [ -x /bin/ps ] || return 1
  stat="$(LC_ALL=C /bin/ps -o stat= -p "${1:-}" 2>/dev/null)" || return 1
  set -- $stat
  case "${1:-}" in Z*) return 0 ;; esac
  return 1
}
# defenseclaw_process_started_after_lock PID LOCK returns 0 when process PID
# started more than 2 s after LOCK was last changed: a 1.0.2/1.0.3 lock
# without a proc-start record whose pid a later process got (GAP-1465, the
# hookexec rule). It returns 1 when it started earlier or the system does not
# say.
defenseclaw_process_started_after_lock() {
  local locked="" started="" boot="" stat="" line="" out="" IFS=' '
  locked="$(stat -c %Y "${2:-}" 2>/dev/null || stat -f %m "${2:-}" 2>/dev/null)" || return 1
  case "$locked" in ''|*[!0-9]*) return 1 ;; esac
  if [ -e /proc/self/stat ]; then
    while IFS= read -r line; do
      case "$line" in "btime "*) boot="${line#btime }"; break ;; esac
    done < /proc/stat
    case "$boot" in ''|*[!0-9]*) return 1 ;; esac
    stat="$(cat "/proc/${1:-}/stat" 2>/dev/null)" || return 1
    case "$stat" in *[\)]*) ;; *) return 1 ;; esac
    stat="${stat##*[\)]}"
    set -- $stat
    [ "$#" -ge 20 ] || return 1
    shift 19
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    started=$((boot + $1 / 100))
  else
    [ "$(uname -s 2>/dev/null)" = Darwin ] && [ -x /bin/ps ] || return 1
    out="$(LC_ALL=C TZ=UTC /bin/ps -o lstart= -p "${1:-}" 2>/dev/null)" || return 1
    started="$(LC_ALL=C TZ=UTC date -j -u -f "%a %b %e %T %Y" "$out" +%s 2>/dev/null)" || return 1
    case "$started" in ''|*[!0-9]*) return 1 ;; esac
  fi
  [ "$started" -gt $((locked + 2)) ]
}
# defenseclaw_install_lock_record FILE prints the trimmed text of a small
# owner record (proc-start); it returns 1 when FILE is not a small regular
# file or is empty.
defenseclaw_install_lock_record() {
  local file="${1:-}" size text
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1
  size="$(wc -c < "$file" 2>/dev/null | tr -d ' ')" || return 1
  case "$size" in ''|*[!0-9]*) return 1 ;; esac
  [ "$size" -le 128 ] || return 1
  text="$(cat "$file" 2>/dev/null)" || return 1
  text="${text#"${text%%[![:space:]]*}"}"
  text="${text%"${text##*[![:space:]]}"}"
  [ -n "$text" ] || return 1
  printf '%s' "$text"
}
# defenseclaw_install_lock_number FILE prints the decimal number of the owner
# record file (pid). It returns 1 when FILE is absent, empty or
# not a positive number, and 2 when it cannot be read (not a small regular
# file).
defenseclaw_install_lock_number() {
  local file="${1:-}" size text
  if [ ! -e "$file" ] && [ ! -L "$file" ]; then
    return 1
  fi
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 2
  size="$(wc -c < "$file" 2>/dev/null | tr -d ' ')" || return 2
  case "$size" in ''|*[!0-9]*) return 2 ;; esac
  [ "$size" -le 64 ] || return 2
  text="$(cat "$file" 2>/dev/null)" || return 2
  text="${text#"${text%%[![:space:]]*}"}"
  text="${text%"${text##*[![:space:]]}"}"
  case "$text" in ''|0*|*[!0-9]*) return 1 ;; esac
  [ "${#text}" -le 12 ] || return 1
  printf '%s' "$text"
}
# defenseclaw_install_held returns 0 (true) while an installer holds either
# data directory of this account's hook: the one DEFENSECLAW_HOME names, else
# ~/.defenseclaw, where install.sh and install.ps1 take the lock, and the one
# the hook was installed in (_DC_HOOK_DATA_DIR, the folder above its hooks
# folder), which the gateway rendered it into from its resolved data
# directory. An agent that runs the hook without DEFENSECLAW_HOME, or a
# data_dir apart from DEFENSECLAW_HOME, still finds the lock (GAP-0948).
# A per-user render also checks the data directory the gateway rendered it
# into (_DC_HOOK_HOME, written into the file), so a hard link, a symlink or a
# copy of the hook, run from any folder, is held by that install's lock.
defenseclaw_install_held() {
  if [ -n "${_DC_HOOK_HOME:-}" ] && defenseclaw_install_lock_held "${_DC_HOOK_HOME}"; then
    return 0
  fi
  defenseclaw_install_lock_held "${DEFENSECLAW_HOME:-${HOME:+${HOME}/.defenseclaw}}" && return 0
  [ -n "${_DC_HOOK_DATA_DIR:-}" ] && defenseclaw_install_lock_held "${_DC_HOOK_DATA_DIR}"
}
# copilot_hook_failure reads the install state when it answers, through the
# shared check, also before the helpers load: a hook path that does not
# resolve or a missing helper during an install or upgrade is closed
# (GAP-0914).
copilot_hook_failure() {
  copilot_per_user_install_block "$@" || true
  if [ "$FAIL_MODE" != "closed" ] && defenseclaw_install_held; then
    FAIL_MODE="closed"
  fi
  [ "$FAIL_MODE" != "open" ] || exit 0
  local text="DefenseClaw blocked this tool call (fail mode closed). Run \`defenseclaw doctor\` to see why."
  if [ -n "${1:-}" ] && declare -F defenseclaw_json_escape >/dev/null 2>&1; then
    text="$(defenseclaw_json_escape "DefenseClaw blocked this tool call: $1")"
  fi
  copilot_deny "$text"
  exit 0
}
# An unexpected error status (set -e, set -u) before the hook's own EXIT
# trap below is installed answers through copilot_hook_failure too.
trap '_dc_copilot_rc=$?; if [ "$_dc_copilot_rc" -ne 0 ]; then copilot_hook_failure; fi' EXIT
{{end}}# Windows: HOME may be unset when agents spawn hooks. Fall back to USERPROFILE.
HOME="${HOME:-${USERPROFILE:-}}"
if [ -z "$HOME" ]; then
  HOME="$(cd ~ 2>/dev/null && pwd)" || {{$failure}}
fi
export HOME

{{if .Sandbox}}# The image's hook folder, baked: the workload's environment cannot move it.
HOOK_DIR={{.SandboxHookDirSH}}
{{else}}HOOK_SOURCE="${BASH_SOURCE[0]:-$0}"
HOOK_LINK_DEPTH=0
while [ -L "$HOOK_SOURCE" ]; do
  HOOK_LINK_DEPTH=$((HOOK_LINK_DEPTH + 1))
  [ "$HOOK_LINK_DEPTH" -le 40 ] || {{$failure}}
  HOOK_PARENT="${HOOK_SOURCE%/*}"
  [ "$HOOK_PARENT" != "$HOOK_SOURCE" ] || HOOK_PARENT="."
  HOOK_BASE="$(cd -P -- "$HOOK_PARENT" 2>/dev/null && pwd)" || {{$failure}}
  if [ -x /usr/bin/readlink ]; then
    HOOK_TARGET="$(/usr/bin/readlink -- "$HOOK_SOURCE")" || {{$failure}}
  elif [ -x /bin/readlink ]; then
    HOOK_TARGET="$(/bin/readlink -- "$HOOK_SOURCE")" || {{$failure}}
  else
    {{$failure}}
  fi
  case "$HOOK_TARGET" in
    /*) HOOK_SOURCE="$HOOK_TARGET" ;;
    *) HOOK_SOURCE="$HOOK_BASE/$HOOK_TARGET" ;;
  esac
done
HOOK_PARENT="${HOOK_SOURCE%/*}"
[ "$HOOK_PARENT" != "$HOOK_SOURCE" ] || HOOK_PARENT="."
HOOK_DIR="$(cd -P -- "$HOOK_PARENT" 2>/dev/null && pwd)" || {{$failure}}
unset HOOK_SOURCE HOOK_LINK_DEPTH HOOK_PARENT HOOK_BASE HOOK_TARGET
{{end}}{{if .Managed}}
DEFENSECLAW_MANAGED_HOOK=1
export DEFENSECLAW_MANAGED_HOOK
{{if not .Sandbox}}_DC_SECURE_CLIENT_HOOK={{if .SecureClient}}1{{else}}0{{end}}
_DC_SECURE_CLIENT_DELIVERY={{if .SecureClientDelivery}}1{{else}}0{{end}}
{{end}}DEFENSECLAW_HOME="$(cd "${HOOK_DIR}/.." && pwd -P)" || {{$failure}}
export DEFENSECLAW_HOME
{{else}}
# A per-user render is never a managed or Secure Client hook: those markers
# come only from a managed render (the branch above), never from the
# agent's environment, where they would change how the per-user hook answers
# a missing token.
unset DEFENSECLAW_MANAGED_HOOK _DC_SECURE_CLIENT_HOOK _DC_SECURE_CLIENT_DELIVERY
{{if .Sandbox}}DEFENSECLAW_HOME="${DEFENSECLAW_HOME:-${HOME}/.defenseclaw}"
{{else}}# Without DEFENSECLAW_HOME the hook's home is the data directory it was
# installed in, not ~/.defenseclaw: a custom-home install keeps its own
# config, lock and gateway when the agent does not pass the variable
# (GAP-1854).
DEFENSECLAW_HOME="${DEFENSECLAW_HOME:-$(cd "${HOOK_DIR}/.." && pwd -P)}"
{{end}}{{if not .Sandbox}}# The hook path is resolved: this is the data directory it was installed in.
_DC_HOOK_DATA_DIR="${HOOK_DIR}/.."
# An inherited DEFENSECLAW_HOME that names no folder does not retire the
# hook installed here, and does not block it: the hook keeps the data
# directory it was installed in and asks its gateway (GAP-1256).
[ -d "${DEFENSECLAW_HOME}" ] || DEFENSECLAW_HOME="$(cd "${HOOK_DIR}/.." && pwd -P)"
{{end}}if [ ! -d "${DEFENSECLAW_HOME}" ] || [ -f "${DEFENSECLAW_HOME}/.disabled" ]; then
{{if and (not .Managed) (not .Sandbox)}}  copilot_per_user_install_block "hook home unavailable" transport || true
{{end}}
  # A registered closed hook cannot treat missing local state as retirement.
  ! defenseclaw_install_held || FAIL_MODE="closed"
  if [ "$FAIL_MODE" != "open" ]; then
    echo "defenseclaw: hook home unavailable; blocking (fail mode closed)" >&2
    copilot_hook_failure
  fi
  exit 0
fi
{{end}}
{{if .Sandbox}}
# OpenShell sandbox: Copilot denies a tool only on exit 2 (or a deny verdict
# on stdout); any other failure would let the tool run. Every exit path below
# is explicit, and the EXIT trap installed after defenseclaw_harden_env turns
# an unexpected status (set -e, set -u) into 2 as well.
if [ ! -r "${HOOK_DIR}/_hardening.sh" ]; then
  echo "defenseclaw: hook hardening helper unavailable, blocking copilot tool (sandbox hooks fail closed)" >&2
  exit 2
fi
if ! command . "${HOOK_DIR}/_hardening.sh"; then
  echo "defenseclaw: hook hardening helper failed, blocking copilot tool (sandbox hooks fail closed)" >&2
  exit 2
fi
# _sandbox.sh drops every inherited variable the hook does not read and pins
# the baked PATH before the first child process (mktemp in
# defenseclaw_harden_env) or helper call.
if [ ! -r "${HOOK_DIR}/_sandbox.sh" ] || ! . "${HOOK_DIR}/_sandbox.sh"; then
  echo "defenseclaw: sandbox transport helper unavailable, blocking copilot tool (sandbox hooks fail closed)" >&2
  exit 2
fi
if ! defenseclaw_harden_resources; then
  echo "defenseclaw: resource hardening failed, blocking copilot tool (sandbox hooks fail closed)" >&2
  exit 2
fi
if ! defenseclaw_harden_env; then
  echo "defenseclaw: environment hardening failed, blocking copilot tool (sandbox hooks fail closed)" >&2
  exit 2
fi
trap '_dc_copilot_rc=$?; _defenseclaw_hook_cleanup; case "$_dc_copilot_rc" in 0|2) ;; *) exit 2 ;; esac' EXIT

# OpenShell sandbox hooks always fail closed, with no environment override:
# the workload can make the ingress, or the relay in front of it, answer any
# status, so no failed, refused or unparseable reply may turn into an allow.
FAIL_MODE="closed"
readonly FAIL_MODE
{{else}}
# Plan B4 / S0.4: shell-side hook hardening.
if [ ! -r "${HOOK_DIR}/_hardening.sh" ]; then
  echo "defenseclaw: hook hardening helper unavailable{{if .SecureClient}}, allowing copilot tool{{end}}" >&2
  {{$failure}}
fi
if ! {{if not .SecureClient}}command {{end}}. "${HOOK_DIR}/_hardening.sh"; then
  echo "defenseclaw: hook hardening helper failed{{if .SecureClient}}, allowing copilot tool{{end}}" >&2
  {{$failure}}
fi
if ! defenseclaw_harden_resources; then
  echo "defenseclaw: resource hardening failed{{if .SecureClient}}, allowing copilot tool{{end}}" >&2
  {{$failure}}
fi
if ! defenseclaw_harden_env; then
  echo "defenseclaw: environment hardening failed{{if .SecureClient}}, allowing copilot tool{{end}}" >&2
  {{$failure}}
fi
{{if not .Managed}}defenseclaw_close_during_install
{{end}}

{{if .Managed}}# A standalone hook denies every call it cannot check. A Secure Client hook
# keeps Copilot's upstream fail-open and ignores inherited strict or closed
# settings: only a valid event-native gateway response may enforce.
FAIL_MODE="{{if .ManagedOutageClosed}}closed{{else}}open{{end}}"
{{else}}# Every failure below goes through copilot_hook_failure, which follows
# FAIL_MODE. An unexpected error status (set -e, set -u) does too.
trap '_dc_copilot_rc=$?; _defenseclaw_hook_cleanup; if [ "$_dc_copilot_rc" -ne 0 ]; then copilot_hook_failure; fi' EXIT
{{end}}{{end}}
DEFENSECLAW_HOOK_CONNECTOR="copilot"
DEFENSECLAW_HOOK_NAME="copilot-hook"
export DEFENSECLAW_HOOK_CONNECTOR DEFENSECLAW_HOOK_NAME

# Native camelCase Copilot payloads intentionally omit an event discriminator.
# Setup binds every reviewed registration to this exact argv pair and the bridge
# carries it in an authenticated, DefenseClaw-only HTTP header without rewriting
# the official stdin body.
if [ "$#" -ne 2 ] || [ "$1" != "--event" ]; then
  echo "defenseclaw: copilot hook requires --event <event>" >&2
  {{$failure}}{{if and (not .Managed) (not .Sandbox)}} "its DefenseClaw hook is registered without a Copilot event DefenseClaw reviewed. Run \`defenseclaw setup copilot\` to register it again."{{end}}
fi
COPILOT_HOOK_EVENT="$2"
case "$COPILOT_HOOK_EVENT" in
  sessionStart|sessionEnd|userPromptSubmitted|userPromptTransformed|preToolUse|postToolUse|permissionRequest|agentStop|subagentStart|subagentStop|postToolUseFailure|errorOccurred|preCompact|notification) ;;
  *)
    echo "defenseclaw: copilot hook received unsupported event" >&2
    {{$failure}}{{if and (not .Managed) (not .Sandbox)}} "its DefenseClaw hook is registered without a Copilot event DefenseClaw reviewed. Run \`defenseclaw setup copilot\` to register it again."{{end}}
    ;;
esac

{{if .Sandbox}}defenseclaw_sandbox_require_token copilot copilot-hook "copilot tool"

{{if .SecureClient}}PAYLOAD="$(defenseclaw_read_stdin_capped "$(defenseclaw_hook_delivery_outcome response "$FAIL_MODE")")" || {
{{else}}defenseclaw_read_hook_stdin PAYLOAD response "$FAIL_MODE" || {
{{end}}{{if and (not .Managed) (not .Sandbox)}}  defenseclaw_close_during_install
{{end}}  echo "defenseclaw: copilot hook refusing oversized payload, blocking copilot tool (sandbox hooks fail closed)" >&2
  exit 2
}
# The per-sandbox binding token is an OpenShell provider placeholder; the
# supervisor substitutes the real credential only on the ingress endpoint.
unset DEFENSECLAW_GATEWAY_TOKEN
API_TOKEN="${DEFENSECLAW_SANDBOX_TOKEN}"

fail_unreachable() {
{{if and (not .Managed) (not .Sandbox)}}  defenseclaw_close_during_install
{{end}}  defenseclaw_allow_failed_stop_event copilot copilot-hook "$COPILOT_HOOK_EVENT" "" "$1" transport
  defenseclaw_log_hook_failure copilot copilot-hook "$1" transport "$FAIL_MODE" fail_closed
  echo "defenseclaw: sandbox ingress unreachable, blocking copilot tool (sandbox hooks fail closed): $1" >&2
{{if not .SecureClient}}  copilot_prompt_closed "DefenseClaw blocked this prompt: DefenseClaw is not answering in this sandbox (sandbox hooks fail closed)."
{{end}}  exit 2
}

fail_response() {
{{if and (not .Managed) (not .Sandbox)}}  defenseclaw_close_during_install
{{end}}  defenseclaw_allow_failed_stop_event copilot copilot-hook "$COPILOT_HOOK_EVENT" "" "$1" response
  defenseclaw_log_hook_failure copilot copilot-hook "$1" response "$FAIL_MODE" fail_closed
  echo "defenseclaw: copilot hook error, blocking copilot tool (sandbox hooks fail closed): $1" >&2
{{if not .SecureClient}}  copilot_prompt_closed "DefenseClaw blocked this prompt: its check could not complete (sandbox hooks fail closed)."
{{end}}  exit 2
}
{{else}}{{.SecureClientQuarantineSH}}{{if not .SecureClientQuarantineSH}}if [ ! -f "${HOOK_DIR}/{{.TokenFile}}" ] && [ -z "${DEFENSECLAW_GATEWAY_TOKEN:-}" ]; then
  defenseclaw_log_hook_failure copilot copilot-hook "missing gateway token" transport "$FAIL_MODE" "$(defenseclaw_hook_delivery_outcome response "$FAIL_MODE")"
  echo "defenseclaw: missing gateway token{{if .SecureClient}}, allowing copilot tool{{end}}" >&2
  {{$failure}}
fi

{{end}}{{if .SecureClient}}PAYLOAD="$(defenseclaw_read_stdin_capped "$(defenseclaw_hook_delivery_outcome response "$FAIL_MODE")")" || {
{{else}}defenseclaw_read_hook_stdin PAYLOAD response "$FAIL_MODE" || {
{{end}}  _DC_STDIN_RC=$?
{{if .SecureClientQuarantineSH}}  if [ "$_DC_STDIN_RC" = 3 ]; then
    defenseclaw_secure_client_quarantine --oversized "$PAYLOAD" copilot "$COPILOT_HOOK_EVENT" && exit 0
  fi
{{end}}{{if and (not .Managed) (not .Sandbox)}}  defenseclaw_close_during_install
  if defenseclaw_prepare_oversized_stdin "$_DC_STDIN_RC"; then
    : # the normal gateway path judges the bounded review payload
  else
    FAIL_MODE=closed
{{end}}  echo "defenseclaw: copilot hook refusing oversized payload" >&2
  {{if .Managed}}{{$failure}}{{else}}copilot_hook_failure "it is too large for DefenseClaw to inspect. Make it smaller and try again."{{end}}
{{if and (not .Managed) (not .Sandbox)}}  fi
{{end}}
}
{{if .SecureClientQuarantineSH}}if [ ! -f "${HOOK_DIR}/{{.TokenFile}}" ] && [ -z "${DEFENSECLAW_GATEWAY_TOKEN:-}" ]; then
  defenseclaw_secure_client_quarantine copilot "$PAYLOAD" "$COPILOT_HOOK_EVENT" && exit 0
  defenseclaw_log_hook_failure copilot copilot-hook "missing gateway token" transport "$FAIL_MODE" "$(defenseclaw_hook_delivery_outcome response "$FAIL_MODE")"
  echo "defenseclaw: missing gateway token, allowing copilot tool" >&2
  {{$failure}}
fi
{{end}}API_ADDR="{{.APIAddr}}"
if [ "{{if .ScopedToken}}1{{else}}0{{end}}" = "1" ]; then
  DEFENSECLAW_GATEWAY_TOKEN=
  if [ -f "${HOOK_DIR}/{{.TokenFile}}" ]; then
    IFS= read -r DEFENSECLAW_GATEWAY_TOKEN < "${HOOK_DIR}/{{.TokenFile}}" || true
  fi
elif [ -f "${HOOK_DIR}/{{.TokenFile}}" ] && [ -z "${DEFENSECLAW_GATEWAY_TOKEN:-}" ]; then
  # shellcheck source=/dev/null
  {{if .SecureClient}}. "${HOOK_DIR}/{{.TokenFile}}"{{else}}command . "${HOOK_DIR}/{{.TokenFile}}" || DEFENSECLAW_GATEWAY_TOKEN={{end}}
fi
API_TOKEN="${DEFENSECLAW_GATEWAY_TOKEN:-}"
# Only the private copy is used from here on: no child process (curl, jq, the
# cold-started gateway) inherits the bearer in its environment.
unset DEFENSECLAW_GATEWAY_TOKEN

fail_unreachable() {
{{if .SecureClientQuarantineSH}}  defenseclaw_secure_client_quarantine copilot "${PAYLOAD:-}" "$COPILOT_HOOK_EVENT" && exit 0
{{end}}{{if and (not .Managed) (not .Sandbox)}}  copilot_per_user_install_block "$1" transport || true
{{end}}{{if and (not .Managed) (not .Sandbox)}}  defenseclaw_close_during_install
{{end}}{{if .Managed}}  defenseclaw_log_hook_failure copilot copilot-hook "$1" transport "$FAIL_MODE" "$(defenseclaw_hook_delivery_outcome response "$FAIL_MODE")"
{{else}}  defenseclaw_log_hook_delivery_failure copilot copilot-hook "$1" transport "$FAIL_MODE"
{{end}}  defenseclaw_emit_unreachable_stderr "copilot tool" "$1"
{{if .Managed}}  {{$failure}}{{if and (not .SecureClient) (not .Sandbox)}} "$1"{{end}}
{{else}}  # This account's gateway is down and the policy tier lets an outage
  # through (defenseclaw_per_user_outage_open): the tool runs, with the
  # warning above and a hook-failures.jsonl row.
  if ! defenseclaw_should_fail_closed_on_unreachable; then
{{if not .Sandbox}}    # Copilot CLI shows nothing a hook prints on an allow except a
    # postToolUse additionalContext, which it adds under the tool's output:
    # the session's one outage warning goes there (rel-1-0-4 GAP-1320).
    if [ "$1" = "gateway unreachable" ] && [ "$_DC_COPILOT_EVENT" = postToolUse ]; then
      defenseclaw_unreachable_notice_json additionalContext
    fi
{{end}}    exit 0
  fi
  local next=""
  [ "$1" != "gateway unreachable" ] || next="$(defenseclaw_unreachable_next_step)"
  copilot_hook_failure "${next:-the DefenseClaw gateway is unavailable ($1). Run \`defenseclaw-gateway status\`.}"
{{end}}}

fail_response() {
{{if .SecureClientQuarantineSH}}  defenseclaw_secure_client_quarantine copilot "${PAYLOAD:-}" "$COPILOT_HOOK_EVENT" && exit 0
{{end}}{{if and (not .Managed) (not .Sandbox)}}  copilot_per_user_install_block "$1" response || true
{{end}}{{if and (not .Managed) (not .Sandbox)}}  defenseclaw_close_during_install
{{end}}  defenseclaw_log_hook_failure copilot copilot-hook "$1" response "$FAIL_MODE" "$(defenseclaw_hook_delivery_outcome response "$FAIL_MODE")"
  echo "defenseclaw: copilot hook error: $1" >&2
  {{if .Managed}}{{$failure}}{{else}}copilot_hook_failure "the DefenseClaw gateway returned an answer DefenseClaw could not use. Run \`defenseclaw doctor\` to see why."{{end}}
}
{{end}}
{{if and .Managed (not .SecureClient) (not .Sandbox)}}{{.ManagedHTTPFailureSH}}{{end}}{{.HookSocketTransportSH}}AUTH_HEADER_ARGS=()
if [ -n "${API_TOKEN}" ]; then
{{if not .Sandbox}}  # A bearer is an HTTP field value: CR or LF is never valid in it, and either
  # would end the curl config line defenseclaw_gateway_post writes it to.
  case "${API_TOKEN}" in
    *$'\n'*|*$'\r'*) fail_response "invalid gateway token" ;;
  esac
{{end}}  AUTH_HEADER_ARGS=(-H "Authorization: Bearer ${API_TOKEN}")
fi

# W3C trace propagation: forward validated traceparent / tracestate.
TRACE_HEADER_ARGS=()
{{if .SecureClient}}# A read loop, not mapfile: macOS ships bash 3.2, which has no mapfile.
while IFS= read -r trace_header_arg; do
  TRACE_HEADER_ARGS+=("$trace_header_arg")
done < <(defenseclaw_extract_trace_context)
{{else}}defenseclaw_trace_header_args
{{end}}
# Per-user attribution: the gateway cannot read the real user's identity from
# its own service-account process, so the hook reports it.
{{if .SecureClient}}# Read with a read loop rather than mapfile: macOS ships bash 3.2, which has
# no mapfile, and there the array would stay empty and the endpoint would send
# no identity at all.
{{end}}IDENTITY_HEADER_ARGS=()
{{if .SecureClient}}if declare -F defenseclaw_user_identity_args >/dev/null 2>&1; then
  while IFS= read -r identity_header_arg; do
    IDENTITY_HEADER_ARGS+=("$identity_header_arg")
  done < <(defenseclaw_user_identity_args)
fi
{{else}}defenseclaw_user_identity_header_args
{{end}}
{{if .Sandbox}}# One short attempt plus one retry carrying the same idempotency key: the
# OpenShell relay occasionally drops a request, and the ingress dedupes by key.
RESPONSE="$(defenseclaw_sandbox_post "/api/v1/copilot/hook" "$PAYLOAD" \
  "$DC_SANDBOX_MAX_TIME" "$DC_SANDBOX_RETRY_MAX_TIME" \
  -H "Content-Type: application/json" \
  -H "X-DefenseClaw-Client: copilot-hook/1.0" \
  -H "X-DefenseClaw-Copilot-Event: ${COPILOT_HOOK_EVENT}" \
  "${AUTH_HEADER_ARGS[@]+"${AUTH_HEADER_ARGS[@]}"}" \
  "${TRACE_HEADER_ARGS[@]+"${TRACE_HEADER_ARGS[@]}"}" \
  "${IDENTITY_HEADER_ARGS[@]+"${IDENTITY_HEADER_ARGS[@]}"}")" || {
  fail_unreachable "$(defenseclaw_sandbox_unreachable_reason "$RESPONSE")"
}{{else}}# A refused or dropped connection means this account's gateway is
# restarting or not running (after a reboot, for example): send the call
# again for up to 3 seconds, starting the gateway after a refusal. See
# defenseclaw_await_gateway in _hardening.sh.
# defenseclaw_gateway_post (_hardening.sh) hands curl the bearer and the
# payload on descriptors, never on its command line.
defenseclaw_hook_post() {
  defenseclaw_gateway_post "http://${API_ADDR}/api/v1/copilot/hook" 29 "$PAYLOAD" \
    -H "Content-Type: application/json" \
    -H "X-DefenseClaw-Client: copilot-hook/1.0" \
    -H "X-DefenseClaw-Copilot-Event: ${COPILOT_HOOK_EVENT}" \
    "${AUTH_HEADER_ARGS[@]+"${AUTH_HEADER_ARGS[@]}"}" \
    "${TRACE_HEADER_ARGS[@]+"${TRACE_HEADER_ARGS[@]}"}" \
    "${IDENTITY_HEADER_ARGS[@]+"${IDENTITY_HEADER_ARGS[@]}"}"{{if .HookSocketTransportSH}} \
    -H "X-DefenseClaw-Hook-Bridge: shell" \
    --unix-socket "${DEFENSECLAW_HOOK_SOCKET}"{{end}}
}
RESPONSE=$(defenseclaw_hook_post) || {
{{if and .Managed (not .SecureClient) (not .Sandbox)}}  DC_POST_STATUS=$?
  defenseclaw_split_response
  defenseclaw_managed_http_result "$HTTP_CODE" incomplete
  defenseclaw_await_gateway "$DC_POST_STATUS" _dc_hook_post_response || {
    defenseclaw_split_response
    defenseclaw_managed_http_result "$HTTP_CODE" incomplete
    fail_unreachable "gateway unreachable"
  }
{{else}}  defenseclaw_await_gateway "$?" _dc_hook_post_response || fail_unreachable "$(defenseclaw_gateway_unreachable_reason 2>/dev/null || printf 'gateway unreachable')"{{end}}
}
defenseclaw_retry_busy _dc_hook_post_response || {{if and .Managed (not .SecureClient) (not .Sandbox)}}fail_response "gateway returned HTTP 429"{{else}}fail_unreachable "gateway unreachable"{{end}}{{end}}

{{if .SecureClient}}HTTP_CODE=$(echo "$RESPONSE" | tail -1)
RESULT=$(echo "$RESPONSE" | sed '$d')
{{else}}defenseclaw_split_response
{{end}}
{{if and .Managed (not .SecureClient) (not .Sandbox)}}defenseclaw_managed_http_result "$HTTP_CODE"
{{else}}if [ -z "$HTTP_CODE" ]; then
  fail_unreachable "gateway returned no HTTP status"
elif [ "$HTTP_CODE" -ge 500 ] 2>/dev/null && [ "$HTTP_CODE" -lt 600 ] 2>/dev/null; then
  {{if and (not .SecureClient) (not .Sandbox)}}fail_response{{else}}fail_unreachable{{end}} "gateway returned HTTP ${HTTP_CODE}"
{{if .Sandbox}}elif [ "$HTTP_CODE" = 429 ]; then
  # The gateway named the limit that refused the call: show it.
  fail_response "$(defenseclaw_sandbox_rate_refusal_reason "$RESULT")"
{{end}}elif [ "$HTTP_CODE" -lt 200 ] 2>/dev/null || [ "$HTTP_CODE" -ge 300 ] 2>/dev/null; then
  fail_response "gateway returned HTTP ${HTTP_CODE}"
fi{{end}}

{{if and (not .SecureClient) (not .Sandbox)}}defenseclaw_json_answer_valid "$RESULT" action || fail_response "invalid or ambiguous JSON response"
{{end}}
{{if .SecureClient}}OUTPUT=$(echo "$RESULT" | _dc_jq -c '.hook_output // empty' 2>/dev/null) || {
{{else}}_dc_jq_into OUTPUT line "$RESULT" -c '.hook_output // empty' 2>/dev/null || {
{{end}}  fail_response "invalid JSON response"
}
{{if .Sandbox}}{{if .SecureClient}}ACTION=$(echo "$RESULT" | _dc_jq -r '.action // empty' 2>/dev/null) || {
{{else}}_dc_jq_into ACTION line "$RESULT" -r '.action // empty' 2>/dev/null || {
{{end}}  fail_response "failed to parse action from response"
}
case "$ACTION" in
  allow|block|confirm|alert) ;;
  *) fail_response "invalid or missing action in gateway response" ;;
esac
{{if not .SecureClient}}copilot_prompt_unreplaced
# A bare block keeps its reason and Copilot's exit-2 deny below (GAP-2130).
{ [ "$ACTION" = "block" ] && { [ -z "$OUTPUT" ] || [ "$OUTPUT" = "null" ]; }; } ||
  copilot_native_answer_agrees || fail_response "native output contradicts gateway action"
{{end}}if [ -n "$OUTPUT" ] && [ "$OUTPUT" != "null" ]; then
  echo "$OUTPUT"
  exit 0
fi
# A block without an event-native verdict still denies: exit 2 is Copilot's
# hook deny for preToolUse and permissionRequest.
if [ "$ACTION" = "block" ]; then
{{if .SecureClient}}  REASON=$(echo "$RESULT" | _dc_jq -r '.reason // empty' 2>/dev/null) || REASON=""
{{else}}  _dc_jq_into REASON line "$RESULT" -r '.reason // empty' 2>/dev/null || REASON=""
{{end}}  printf '%s\n' "${REASON:-Blocked by DefenseClaw Copilot policy.}" >&2
  exit 2
fi
exit 0
{{else}}{{if and .Managed (not .SecureClient)}}_dc_jq_into ACTION line "$RESULT" -r '.action // empty' 2>/dev/null || fail_response "invalid action in gateway response"
case "$ACTION" in
  allow|block|confirm|alert) ;;
  *) fail_response "invalid or missing action in gateway response" ;;
esac
copilot_prompt_unreplaced
if { [ -z "$OUTPUT" ] || [ "$OUTPUT" = "null" ]; } && { [ "$ACTION" = "block" ] || [ "$ACTION" = "confirm" ]; }; then
  fail_response "missing native output in gateway response"
fi
if [ "$ACTION" = "block" ]; then
  case "$COPILOT_HOOK_EVENT" in
    preToolUse) NATIVE_DENY=$(echo "$OUTPUT" | _dc_jq -r '.permissionDecision == "deny" or (.permissionDecision == null and .continue == false and ((.stopReason // "") | type) == "string" and ((.stopReason // "") | length) > 0)' 2>/dev/null) || fail_response "invalid native output in gateway response" ;;
    permissionRequest) NATIVE_DENY=$(echo "$OUTPUT" | _dc_jq -r '.behavior == "deny" or (.behavior == null and .continue == false and ((.stopReason // "") | type) == "string" and ((.stopReason // "") | length) > 0)' 2>/dev/null) || fail_response "invalid native output in gateway response" ;;
    # The replaced prompt is the block of a prompt (GAP-1730), checked by
    # copilot_prompt_unreplaced above (GAP-1752).
    userPromptTransformed) NATIVE_DENY=true ;;
    *) fail_response "unsupported native block in gateway response" ;;
  esac
  [ "$NATIVE_DENY" = "true" ] || fail_response "missing native deny in gateway response"
fi
if [ "$ACTION" = "confirm" ]; then
  NATIVE_ASK=true
  case "$COPILOT_HOOK_EVENT" in
    preToolUse) NATIVE_ASK=$(echo "$OUTPUT" | _dc_jq -r '.permissionDecision == "ask"' 2>/dev/null) || fail_response "invalid native output in gateway response" ;;
    permissionRequest) NATIVE_ASK=$(echo "$OUTPUT" | _dc_jq -r '.behavior == "ask"' 2>/dev/null) || fail_response "invalid native output in gateway response" ;;
  esac
  [ "$NATIVE_ASK" = "true" ] || fail_response "missing native confirmation in gateway response"
fi
{{else if not .Managed}}# Every verdict names its action, and on a tool boundary a block carries
# Copilot's native deny and a confirmation its native ask, as the native hook
# checks: anything else is no verdict, and would let the call run. A per-user
# script bakes fail mode closed for every failure that is not an outage
# (renderHookScripts), so these checks always run, as does the prompt check
# (GAP-1752); only an outage reads the runtime outage mode.
copilot_prompt_unreplaced
_dc_jq_into ACTION line "$RESULT" -r '.action // empty' 2>/dev/null || fail_response "invalid action in gateway response"
case "$ACTION" in
  allow|block|confirm|alert) ;;
  *) fail_response "invalid or missing action in gateway response" ;;
esac
if ! copilot_native_answer_agrees; then
  case "$ACTION" in
    block) fail_response "missing native deny in gateway response" ;;
    *) fail_response "missing native confirmation in gateway response" ;;
  esac
fi
{{end}}{{if .SecureClient}}UNPARSED_WARNING=$(echo "$RESULT" | _dc_jq -r 'if (.action == "allow" or .action == "alert") and ((.rule_ids // []) | index("HOOK-TOOL-CALL-UNPARSED")) then .reason // empty else empty end' 2>/dev/null) || UNPARSED_WARNING=""
{{else}}_dc_jq_into UNPARSED_WARNING line "$RESULT" -r 'if (.action == "allow" or .action == "alert") and ((.rule_ids // []) | index("HOOK-TOOL-CALL-UNPARSED")) then .reason // empty else empty end' 2>/dev/null || UNPARSED_WARNING=""
{{end}}if [ -n "$UNPARSED_WARNING" ]; then
  printf 'defenseclaw: %s\n' "$UNPARSED_WARNING" >&2
fi
{{if .SecureClientQuarantineSH}}defenseclaw_secure_client_quarantine --reply "$PAYLOAD" "$RESULT" copilot "$COPILOT_HOOK_EVENT" && exit 0
{{end}}if [ -n "$OUTPUT" ] && [ "$OUTPUT" != "null" ]; then
  echo "$OUTPUT"
fi
exit 0
{{end}}
