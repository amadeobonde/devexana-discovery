# Devexana read-only domain discovery

Standalone, **read-only / non-destructive** network discovery for a domain-joined Windows
machine. Authorized enumeration only — it finds the domain controllers via DNS SRV, reads
Active Directory computer objects over LDAP (your own user context), lists DHCP servers
authorized in AD (if RSAT is present), and reads the local ARP/neighbor cache. It never
scans, probes, pings, connects to a discovered host, or writes anything. Every step is
logged with a microsecond timestamp; discovered systems are listed `pending` for approval.

## Run

```cmd
git clone https://github.com/amadeobonde/devexana-discovery.git
cd devexana-discovery
run.cmd
```

Save the full timestamped log to JSON as well:

```cmd
run.cmd -LogPath "%USERPROFILE%\Desktop\discovery-log.json"
```

No admin required — it runs as your normal domain user.
