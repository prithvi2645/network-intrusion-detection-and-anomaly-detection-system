#!/bin/sh
# Push this repo to GitHub and fast-forward the Kali shared copy to match.
# Runs automatically after every commit (.git/hooks/post-commit); run by hand any time.
KALI="/c/Users/Admin/Documents/kalishare/NIDS/Network-Intrusion-Detection-System"
cd "$(dirname "$0")" || exit 1
git push origin main || { echo "sync: push failed (offline?)"; exit 0; }
if [ -d "$KALI/.git" ]; then
  git -C "$KALI" pull --ff-only origin main || echo "sync: kalishare has local changes or diverged; resolve there"
else
  echo "sync: $KALI not found"
fi
