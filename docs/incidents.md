# Incident assembly

`incident.Assemble` turns findings into incidents. Its inputs are the events,
the graph and the findings; it uses no model, and the same case always gives
the same result, whatever order the events came in.

## Which findings are one incident

Two findings are one incident if any of these is true:

- they share a graph node that ties them (an address, a user other than
  root, a process, a session, a file, a domain) and are within 24 hours of each
  other. A host, a root account and an address that belongs to one of our own
  hosts are too common to tie anything;
- they are on the same host within six hours (24 hours when one is a backup
  verdict, since the backup system often notices late);
- one is the lateral move that joins an attack on one host to an attack on the
  next.

Linking costs time in proportion to the findings, not their square: findings
are read in time order, and for each node and host only the groups still in
reach are kept, so a hundred thousand findings on one host are as cheap as ten.

A group becomes an incident only if it holds at least one strong finding (high
severity, or medium with a confidence of 0.6 or more). A group of weak findings
is returned as **notices**: a login from a new address, or a log line that reads
like another, is not an incident by itself.

## When it began and how it got in

The **onset** is the time of the earliest strong finding in the incident.
The **initial access** is the earliest strong initial-access finding. If an
initial-access finding comes after other strong activity, it is not the way in:
the result says so (`Seen` is false) and names what was seen first.

## What the attacker controlled

Starting from the processes and sessions in the evidence of the strong
findings, from the addresses the findings name as the attacker's, and from
the sessions those addresses opened after the onset, the graph is followed:

- a session to the processes it ran and the user it ran as;
- a process to what it spawned, what it became, and the user it ran as;
- a user to the account it became through sudo or su.

An edge from before the onset is not followed. An address that belongs to one
of our own hosts is never an attacker's address.

## The blast radius

- **Direct:** what the attacker's processes created, wrote, read, deleted,
  changed the mode of, renamed or connected to after the onset, and what the
  findings cite whoever did it. Files beyond 200 are grouped by directory; a
  run that touches a very large number of files is counted by directory as it
  is read.
- **Reached:** the hosts the attack got to from another.
- **Exposed:** credentials that were read. What they unlock is at risk even if
  nothing has used them yet.

Every item keeps up to ten event IDs.

## Recovery points

For each affected host, and each asset the backup system lists for it, the
recovery point is the newest snapshot taken at least an hour before the
host's onset (the time of its first strong finding, or when the attack got
there) and not marked suspect or infected. Snapshots after the onset are never
trusted, even when the backup system called them clean: it may not have seen
the attack yet. If a snapshot is marked bad and was taken before the first
finding, the onset is taken to be its time, since the data was already bad.
If no snapshot qualifies, or the host has none, the answer is to rebuild, and
the reason says why. Rejected snapshots are listed with their reason.

## The playbook

Steps come in this order: contain, accounts, malware, persistence, credentials,
restore, logging, verify. Each comes from a finding or a ring of the blast
radius, and carries the events behind it.
