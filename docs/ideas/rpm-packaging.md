# rpm packaging

## Problem

Fedora and openSUSE users can't install spicealert.

## Sketch

Add `-p rpm` to `just package`. Map the dependency names (Fedora's `opensnitch` and `opensnitch-ui`), switch the Python path to `site-packages`, and check the presets' program paths (Firefox, Chromium) on those distros.

## Cost

A second CI smoke job in a Fedora container, plus presets per distro.

## Open questions

- Fedora ships OpenSnitch 1.6+? Check the formats in docs/architecture.md.
- SELinux contexts for `/var/lib/spicealert` lists read by opensnitchd.
