# Roadmap

## After v0.1

- Add a compatibility matrix for additional stock Kiri releases and container target resolution on each supported client platform.
- Measure memory and throughput at larger connection counts and tune the provided limits from that evidence.
- Reload certificates and rotate secrets without interrupting unrelated work.
- Evaluate persistent names and per-publisher credentials for small teams.

## Later candidates

Custom visitor domains, HTTP/2, extra publisher lanes, automated certificate provisioning, and multi-node routing need separate compatibility and operating designs. The current release uses a single publisher connection per share, keeps routing state in memory, and requires the operator to manage DNS and certificates.
