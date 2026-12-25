#!/bin/sh
# ownmail installer for macOS and Linux. Installs for your user only and needs
# no administrator password. It starts nothing and keeps no data by itself.
#
#   curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/ownmail/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/ownmail/main/install.sh | sh -s uninstall
#
# It takes the latest release and compares its checksum. If there is no release
# yet, it builds the main branch on this computer, which needs Go.
#
# Options, as environment variables:
#   OWNMAIL_VERSION=v0.2.0   a certain release instead of the latest
#   OWNMAIL_SOURCE=main      build this branch or tag, even if there is a release
set -eu

REPO="Abhishek-Punhani/ownmail"
BIN="$HOME/.local/bin"
SHARE="$HOME/.local/share/ownmail"

say()  { printf '%s\n' "$*"; }
fail() { printf 'ownmail: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

if [ -n "${OWNMAIL_URL:-}" ]; then BASE="$OWNMAIL_URL"
elif [ -n "${OWNMAIL_VERSION:-}" ]; then BASE="https://github.com/$REPO/releases/download/$OWNMAIL_VERSION"
else BASE="https://github.com/$REPO/releases/latest/download"; fi

# Is there a release? "Not found" means no. Any other problem stops here, so
# that a bad connection never turns into a surprise build.
find_release() {
    [ -z "${OWNMAIL_SOURCE:-}" ] || return 1
    code=$(curl -sSL --retry 2 -o "$TMP/SHA256SUMS" -w '%{http_code}' "$BASE/SHA256SUMS") || fail "could not reach $BASE"
    case "$code" in
        200|000) return 0 ;; # 000: a file:// address, used by the tests
        404) [ -z "${OWNMAIL_VERSION:-}" ] || fail "there is no release $OWNMAIL_VERSION."; return 1 ;;
        *) fail "the download server answered $code. Try again later." ;;
    esac
}

fetch() { # name of the file
    want=$(awk -v n="$1" '$2 == n || $2 == "*" n { print $1; exit }' "$TMP/SHA256SUMS")
    [ -n "$want" ] || fail "the release has no file $1 for this computer."
    say "Downloading $1"
    curl -fsSL --retry 2 -o "$TMP/new/$1" "$BASE/$1" || fail "could not download $BASE/$1"
    if have sha256sum; then got=$(sha256sum "$TMP/new/$1"); else got=$(shasum -a 256 "$TMP/new/$1"); fi
    [ "${got%% *}" = "$want" ] || fail "the download is damaged (checksum does not match). Nothing was installed."
}

build() {
    have go || fail "there is no release yet, so ownmail is built on this computer. That needs Go 1.21 or later: https://go.dev/dl"
    if [ -n "${OWNMAIL_DIR:-}" ]; then SRC="$OWNMAIL_DIR" # used by the tests
    else
        say "Downloading the source"
        curl -fsSL --retry 2 -o "$TMP/src.tar.gz" "https://github.com/$REPO/archive/${OWNMAIL_SOURCE:-main}.tar.gz" || fail "could not download the source. Is there an internet connection?"
        mkdir "$TMP/src"; tar -xzf "$TMP/src.tar.gz" -C "$TMP/src"; SRC=$(echo "$TMP"/src/*)
    fi
    say "Building it on this computer. The first time takes a minute or two."
    (cd "$SRC" && export CGO_ENABLED=0 &&
        go build -trimpath -ldflags="-s -w" -o "$TMP/new/$mine" ./cmd/ownmail &&
        { [ "$mine" = "$server" ] || GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$TMP/new/$server" ./cmd/ownmail; }) >"$TMP/log" 2>&1 ||
        { tail -20 "$TMP/log" >&2; fail "the build did not work. Nothing was installed."; }
}

put() { # Replace in one step, so that a running ownmail is not disturbed.
    chmod 755 "$1"; cp -p "$1" "$2.new"; mv -f "$2.new" "$2"
}

install() {
    case "$(uname -m)" in aarch64|arm64) arch=arm64 ;; x86_64|amd64) arch=amd64 ;; *) fail "there is no version for $(uname -m)." ;; esac
    mine="ownmail-$os-$arch"
    server="ownmail-linux-amd64" # for "ownmail launch", which puts it on the server that you rent
    [ ! -d "$BIN/ownmail" ] || fail "$BIN/ownmail is a folder. Move it away first."
    mkdir "$TMP/new"
    if find_release; then fetch "$mine"; [ "$mine" = "$server" ] || fetch "$server"; else build; fi
    chmod 755 "$TMP/new/$mine"
    "$TMP/new/$mine" version >/dev/null 2>&1 || fail "the program does not run on this computer. Nothing was installed."
    mkdir -p "$BIN" "$SHARE"
    put "$TMP/new/$server" "$SHARE/$server"
    put "$TMP/new/$mine" "$BIN/ownmail"
    say "Installed $BIN/ownmail"
    say ""
    say "Try it here, without a domain. All mail stays on this computer:"
    say "  ownmail dev"
    say "Set up a real server for your domain. It asks before anything costs money:"
    say "  ownmail launch"
    case ":$PATH:" in *":$BIN:"*) ;; *) say ""; say "To use the word ownmail in a terminal, add this line to your shell's settings file:"; say "  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;; esac
}

uninstall() {
    rm -f "$BIN/ownmail" "$SHARE/ownmail-linux-amd64"
    rmdir "$SHARE" 2>/dev/null || true
    say "Removed the program. Your mail and keys were not touched."
    [ ! -d "$HOME/.ownmail" ] || say "$HOME/.ownmail holds the keys of servers that you launched. Keep it as long as they run."
}

main() {
    [ "$(id -u)" != 0 ] || [ -n "${OWNMAIL_ALLOW_ROOT:-}" ] || fail "run this as yourself, not with sudo."
    have curl || fail "needs curl."
    TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
    case "$(uname -s)" in Darwin) os=darwin ;; Linux) os=linux ;; *) fail "this installer runs on macOS and Linux only." ;; esac
    case "${1:-install}" in
        install) install ;;
        uninstall) uninstall ;;
        *) fail "unknown command: $1" ;;
    esac
}
main "$@" # Last line, so that a download cut short does nothing.
