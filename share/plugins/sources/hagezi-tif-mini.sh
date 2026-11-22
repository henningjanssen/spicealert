#!/bin/sh
# hagezi Threat Intelligence Feeds (mini): malware, phishing, C2 domains.
# Prints the raw list; spicealert extracts domains, IPs and CIDRs itself.
set -eu
exec curl -fsSL --max-time 50 --retry 2 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt'
