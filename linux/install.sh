#!/bin/sh
# Installs the Discord Phoenix Patcher for Linux into ~/.local/bin.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bindir="${HOME}/.local/bin"
target="${bindir}/discord-phoenix-patcher"

if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 is required (apt install python3 / dnf install python3 / pacman -S python)" >&2
    exit 1
fi

mkdir -p "$bindir"
cp "$here/discord_phoenix_patcher.py" "$target"
chmod 755 "$target"
echo "Installed: $target"
case ":${PATH}:" in
    *":${bindir}:"*) ;;
    *) echo "Note: ${bindir} is not in your PATH. Add it or run: ${target}" ;;
esac
echo "Usage: discord-phoenix-patcher --check"
