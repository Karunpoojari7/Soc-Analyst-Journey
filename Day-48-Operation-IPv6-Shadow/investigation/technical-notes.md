# Technical Notes — CVE-2026-139281

The flaw is in Linux Netfilter conntrack IPv6 fragment reassembly code (`net/ipv6/netfilter/nf_conntrack_reasm.c`). The reported code stored a header-field position in a value limited to 0–255. A long IPv6 extension-header chain could push the position beyond that range; the stored offset wrapped and reassembly could update the wrong byte.

Conntrack could consequently record a different destination tuple from the one used by IPv6 local delivery. The article's example: conntrack records UDP destination port 53, while the payload is delivered to UDP port 9999. Stateful filtering based on the conntrack tuple may therefore disagree with the actual service destination.

This lab models the integer truncation and tuple mismatch abstractly. It does not construct extension headers, fragments, packets, or reproduce kernel memory/header mutation.
