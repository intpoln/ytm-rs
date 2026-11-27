#!/bin/sh
# Install ytm-rs for this user: the app in ~/.local/lib/ytm-rs, a `ytm-rs` command in
# ~/.local/bin, and a menu entry with its icon.
#
# From a reviewed checkout: sh linux/install.sh [release-tag].
# Needs curl, jq, sha256sum and tar. Use --uninstall to remove the app.
set -e

repo=intpoln/ytm-rs
data=${XDG_DATA_HOME:-$HOME/.local/share}
lib=$HOME/.local/lib/ytm-rs
bin=$HOME/.local/bin
desktop=$data/applications/ytm-rs.desktop
icon=$data/icons/hicolor/256x256/apps/ytm-rs.png

refresh() {
    update-desktop-database -q "$data/applications" 2>/dev/null || true
    gtk-update-icon-cache -q -t "$data/icons/hicolor" 2>/dev/null || true
}

if [ "$#" = 1 ] && [ "$1" = "--uninstall" ]; then
    rm -rf "$lib"
    rm -f "$desktop" "$icon"
    [ -L "$bin/ytm-rs" ] && rm -f "$bin/ytm-rs"
    refresh
    echo "ytm-rs is uninstalled. Settings are still in $data/ytm-rs, and sign-ins in your keyring."
    exit 0
fi

# Read the fork's release metadata and verify the exact archive before extracting
# any files. The caller can pin a release or choose the latest stable one.
fail() {
    echo "$*" >&2
    exit 1
}
valid_tag() {
    jq -en --arg tag "$1" '$tag | test("\\Av[0-9]+\\.[0-9]+\\.[0-9]+(-nightly\\.[0-9]+(\\.[0-9]+)?)?\\z")' >/dev/null
}
fetch() {
    curl -q --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 15 --max-time 300 "$1" -o "$2"
}

[ "$#" -le 1 ] || fail "Usage: $0 [release-tag | --uninstall]"
for tool in curl jq sha256sum tar; do
    command -v "$tool" >/dev/null || fail "Install $tool before running this installer."
done
feed=latest
if [ "$#" = 1 ]; then
    valid_tag "$1" || fail "Invalid release tag."
    feed=tags/$1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch "https://api.github.com/repos/$repo/releases/$feed" "$tmp/release.json"
tag=$(jq -er '.tag_name' "$tmp/release.json")
valid_tag "$tag" || fail "Invalid tag in release metadata."
[ "$feed" = latest ] || [ "$1" = "$tag" ] || fail "Release tag mismatch."
dir=ytm-rs-${tag#v}-linux-$(uname -m)
asset=$dir.tar.gz
sum=$(jq -er --arg name "$asset" '
    [.assets[] | select(.name == $name)] | select(length == 1) | .[0].digest
    | strings | select(test("\\Asha256:[0-9a-f]{64}\\z")) | ltrimstr("sha256:")
' "$tmp/release.json") || fail "No $asset with a SHA-256 digest in $tag."
echo "Downloading $asset from $repo"
fetch "https://github.com/$repo/releases/download/$tag/$asset" "$tmp/archive.tar.gz"
(cd "$tmp" && printf '%s  archive.tar.gz\n' "$sum" | sha256sum -c -) || fail "Archive verification failed."

# Write only the expected files into the private staging directory. tar's stdout
# mode avoids creating archive-supplied paths and links in the filesystem.
here=$tmp/files
mkdir "$here"
for file in ytm-rs install.sh ytm-rs.desktop ytm-rs.png; do
    tar -xOzf "$tmp/archive.tar.gz" -- "$dir/$file" > "$here/$file"
    [ -s "$here/$file" ] || fail "Missing file in release: $file"
done

mkdir -p "$lib" "$bin" "$data/applications" "$(dirname "$icon")"
# Put the new binary next to the old one and rename it over, so a copy that's
# running keeps going.
cp "$here/ytm-rs" "$lib/ytm-rs.new"
chmod 755 "$lib/ytm-rs.new"
mv -f "$lib/ytm-rs.new" "$lib/ytm-rs"
cp "$here/install.sh" "$lib/install.sh"
chmod 755 "$lib/install.sh"
echo "Installed by install.sh. This file lets ytm-rs update itself." > "$lib/install.txt"
ln -sf "$lib/ytm-rs" "$bin/ytm-rs"
sed "s|^Exec=ytm-rs|Exec=$lib/ytm-rs|" "$here/ytm-rs.desktop" > "$desktop"
cp "$here/ytm-rs.png" "$icon"
refresh

# Libraries: WebKitGTK (sign-in, lyrics), GTK, the tray's appindicator and ALSA. And
# desktop-file-utils: browsers find the app for `ytm-rs://` links in its MIME cache.
# Look up runtime libraries in the system cache without loading the new binary.
ldconfig=$(command -v ldconfig || echo /sbin/ldconfig)
libraries=$("$ldconfig" -p 2>/dev/null || true)
missing=
for libname in libwebkit2gtk-4.1.so.0 libgtk-3.so.0 libasound.so.2; do
    case $libraries in
        *"$libname "*) ;;
        *) missing="$missing$libname " ;;
    esac
done
case $libraries in
    *libayatana-appindicator3.so*|*libappindicator3.so*) ;;
    *) missing="${missing}libayatana-appindicator3.so.1 (the tray icon) " ;;
esac
command -v update-desktop-database >/dev/null || missing="${missing}desktop-file-utils "
if [ -n "$missing" ]; then
    echo "ytm-rs needs these, which aren't installed: $missing"
    if [ -e /run/ostree-booted ] && command -v rpm-ostree >/dev/null; then
        # Fedora Atomic (Silverblue, Kinoite, Bazzite...): dnf can't change the system,
        # packages are layered on it with rpm-ostree, which takes a restart.
        echo "On this system they're added with rpm-ostree, then a restart: for the tray icon,"
        echo "  rpm-ostree install libayatana-appindicator-gtk3"
        echo "(The others come from webkit2gtk4.1, gtk3, alsa-lib and desktop-file-utils.)"
    elif command -v apt-get >/dev/null; then
        echo "Install them with: sudo apt-get install libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 libasound2 desktop-file-utils"
    elif command -v dnf >/dev/null; then
        echo "Install them with: sudo dnf install webkit2gtk4.1 gtk3 libayatana-appindicator-gtk3 alsa-lib desktop-file-utils"
    elif command -v pacman >/dev/null; then
        echo "Install them with: sudo pacman -S --needed webkit2gtk-4.1 gtk3 libayatana-appindicator alsa-lib desktop-file-utils"
    elif command -v zypper >/dev/null; then
        echo "Install them with: sudo zypper install libwebkit2gtk-4_1-0 libgtk-3-0 libayatana-appindicator3-1 alsa desktop-file-utils"
    else
        echo "Install the missing dependencies with your system package manager."
    fi
fi

echo "ytm-rs is installed. Open YT Music from your app menu, or run ytm-rs."
echo "To uninstall: $lib/install.sh --uninstall"
