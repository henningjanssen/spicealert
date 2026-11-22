#!/bin/sh
# abuse.ch Feodo Tracker: botnet C2 server IPs.
# Prints the raw list; spicealert extracts domains, IPs and CIDRs itself.
set -eu
exec curl -fsSL --max-time 50 --retry 2 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'
