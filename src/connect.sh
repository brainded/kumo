# Saves a Kumo sign-in for Kiri. Printed by `kumo connect`; contains the token.
kumo_connect() (
  set -eu
  umask 077
  server='@SERVER@'
  dir="$HOME/.kiri"
  file="$dir/share.json"
  backup="$dir/share.before-kumo.json"
  mkdir -p "$dir"

  # Keep the sign-in that undoing should restore. Kiri Cloud's has no server.
  if [ -f "$file" ]; then
    if ! grep -q '"server"' "$file"; then
      cp "$file" "$backup"
    elif [ ! -e "$backup" ] && ! grep -qF "\"$server\"" "$file"; then
      cp "$file" "$backup"
    fi
  fi

  tmp="$(mktemp "$dir/share.json.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  cat > "$tmp" <<'KUMO_SIGN_IN'
@CONFIG@
KUMO_SIGN_IN
  mv -f "$tmp" "$file"

  echo "Kiri now shares through $server."
  if [ -e "$backup" ]; then
    echo "To undo: mv ~/.kiri/share.before-kumo.json ~/.kiri/share.json"
  else
    echo "To undo: rm ~/.kiri/share.json"
  fi
  if [ -n "${KIRI_SHARE_SERVER:-}${KIRI_SHARE_TOKEN:-}${KIRI_SHARE_CONFIG:-}" ]; then
    echo "Warning: KIRI_SHARE_* variables are set in this terminal and override this sign-in." >&2
  fi
)
kumo_connect
