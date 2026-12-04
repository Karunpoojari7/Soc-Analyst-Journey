# Day 48 Lab Report — Operation IPv6 Shadow

## Objective
Understand how an offset truncation in IPv6 fragment reassembly can make Netfilter conntrack and packet delivery disagree.

## Method
A local Python model compares 8-bit truncation with full-width integer storage, then models a conntrack tuple, receiver tuple and stateful policy decision.

## Expected observations
- Conceptual offset 260 is stored as 4 in the vulnerable model.
- Teaching model: conntrack sees UDP/53; receiver sees UDP/9999.
- Firewall model allows based on the conntrack interpretation, while the receiver-port policy blocks.
- Fixed model retains offset 260 and the interpretations align.

## Assessment
This is a synthetic detection/education exercise, not a kernel exploit, packet-level reproduction, scanner, or proof that a host is vulnerable.

## Defensive actions
Patch using the distribution's advisory; verify package backports; review reliance on conntrack for sensitive services; investigate suspicious IPv6 fragmentation and policy/delivery discrepancies. Disable IPv6 only on systems that do not need it and through an approved process.
