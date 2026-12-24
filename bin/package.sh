#!/bin/sh
# Builds dist/pushmylog.zip (cPanel) and dist/pushmylog-directadmin.zip from this folder.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rm -rf "$root/dist"
mkdir -p "$root/dist" "$tmp/pushmylog"
tar cf - -C "$root" --exclude=./.git --exclude=./dist --exclude=./config.php --exclude='./storage/*' . | tar xf - -C "$tmp/pushmylog"
touch "$tmp/pushmylog/storage/.gitkeep"
(cd "$tmp" && zip -qr "$root/dist/pushmylog.zip" pushmylog)
# DirectAdmin always serves public_html, so that folder replaces public and the rest sits beside it.
mv "$tmp/pushmylog/public" "$tmp/pushmylog/public_html"
rm "$tmp/pushmylog/.htaccess"
(cd "$tmp/pushmylog" && zip -qr "$root/dist/pushmylog-directadmin.zip" .)
ls -l "$root/dist"
