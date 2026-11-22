#!/bin/sh
# Spamhaus DROP: hijacked netblocks that should never be contacted.
# Prints the raw list; spicealert extracts domains, IPs and CIDRs itself.
set -eu
exec curl -fsSL --max-time 50 --retry 2 'https://www.spamhaus.org/drop/drop.txt'
