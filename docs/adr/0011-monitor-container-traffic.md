# 0011: Monitor container and VM traffic on the forward path

- Status: accepted
- Date: 2026-11-22

## Context

OpenSnitch only queues the host's `mangle output` chain. Docker bridge containers, Podman, libvirt VMs and LXD send their traffic through the host's **forward** path, so it went unmonitored. That is a real blind spot: a compromised container is a classic way in.

## Decision

- New system key `net.forward_interfaces`. By default it holds Docker, Podman, libvirt and LXD bridge names, and nft wildcards like `br-*` are allowed. `apply` writes three rules per pattern into OpenSnitch's `system-fw.json` (`inet mangle forward`), tagged `spicealert:`:
  1. accept traffic that stays on the bridge (container to container);
  2. queue UDP DNS answers going to the bridge, so the daemon can name destinations;
  3. queue new connections coming from the bridge.
- `InterceptUnknown: true` in `default-config.json`, so connections that can't be attributed are still decided by rules (blocklists apply), shown in popups and logged.
- `analyze` annotates events with `container` (via `docker`/`podman inspect`), and the shipped analyzers include it in their messages.
- An empty `forward_interfaces = []` turns it off. In general an empty list now clears earlier layers.

## Consequences

- Blocklists, popups and alerts cover containers and VMs with no extra daemon.
- Mangle runs before Docker's filter and NAT chains, so Docker's own rules keep working. Netfilter re-checks an accepted packet against later chains.
- Process attribution for container traffic depends on OpenSnitch's eBPF lookup. When it fails, the popup shows an unknown process, and program-based exclusions can't match; destination-based rules still do.
- Process paths of container processes look like host paths (`/usr/bin/curl`), so a host exclusion for that path also silences the container's process.
- `InterceptUnknown` also makes unattributable host connections (for example kernel NFS) visible. That is what we want, but expect a few more popups at first.
- This needs OpenSnitch's nftables backend (`"Firewall": "nftables"`, Ubuntu's default); `doctor` checks it.

## Alternatives considered

- **conntrack event listener + analyzers only:** alert-only (no blocking or popups), plus another long-running service and the `conntrack` dependency.
- **Queue all forwarded traffic:** it would also catch published-port connections *into* containers, which generate popups for incoming traffic.
- **Per-container exclusions by IP:** container IPs change when containers restart. Left as an idea.
