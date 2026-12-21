# The Secure Client hooks use this on a failed Gateway check and before
# forwarding a completed answer. The installed binary only emits native blocks.
defenseclaw_secure_client_quarantine() {
  # Bash supplies this read-only build target. The launcher can override OSTYPE.
  case "${BASH_VERSINFO[5]}" in *-apple-darwin*) ;; *) return 1 ;; esac
  local selector="$1" payload="$2"
  shift 2
  local reply
  if [ "$selector" = --reply ]; then
    reply="$1"
    shift
  fi
  local root=/opt/cisco/secureclient/defenseclaw
  local binary="$root/bin/defenseclaw-gateway"
  [ -f "$root/quarantine/hooks-v2.json" ] || [ -f "$root/quarantine/hooks.json" ] || return 1
  [ -f "$binary" ] && [ -x "$binary" ] || return 1

  # Establish custody before executing the image or piping hook input to
  # it. The helper independently verifies its install and the projection.
  local path owner mode links metadata acl answer
  local -a paths=(/ /opt /opt/cisco /opt/cisco/secureclient "$root" "$root/bin" "$binary")
  for path in "${paths[@]}"; do
    [ ! -L "$path" ] || return 1
    [ "$path" = "$binary" ] || [ -d "$path" ] || return 1
    metadata="$(/usr/bin/stat -f '%u %Lp %l' "$path" 2>/dev/null)" || return 1
    read -r owner mode links <<< "$metadata" || return 1
    [ "$owner" = 0 ] || return 1
    case "$mode" in ''|*[!0-7]*) return 1 ;; esac
    [ $((8#$mode & 8#022)) -eq 0 ] || return 1
    [ "$path" != "$binary" ] || [ "$links" = 1 ] || return 1
  done
  acl="$(LC_ALL=C /bin/ls -lde -- "${paths[@]}" 2>/dev/null)" || return 1
  LC_ALL=C /usr/bin/awk '
    /^[[:space:]]*[0-9]+:/ && / allow / {
      sub(/^.* allow /, "")
      if ($0 ~ /(^|,)(write|append|add_file|add_subdirectory|delete|delete_child|writeattr|writeextattr|writesecurity|chown)(,|$)/) exit 1
    }
  ' <<< "$acl" || return 1

  answer="$(
    # The reply probe may stop reading at its cap. Preserve its exit status
    # even if the writer gets SIGPIPE on a larger reply.
    if [ "$selector" = --reply ]; then set +o pipefail; fi
    {
      printf '%s' "$payload"
      if [ "$selector" = --reply ]; then printf '\0%s' "$reply"; fi
    } | /usr/bin/env -i PATH=/usr/bin:/bin LANG=C \
    "$binary" hook-quarantine "$selector" "$@" 2>/dev/null)" || return 1
  [ -n "$answer" ] || return 1
  printf '%s\n' "$answer"
}
