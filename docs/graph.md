# The entity graph

`graph.Build(events, hosts)` links what events talk about. `hosts` is the
case's inventory (host name to addresses). The graph never reads anything but
events, and every edge keeps the IDs of the events behind it, so a link can
be followed back to raw lines.

## Nodes

| Kind | ID | Made from |
|---|---|---|
| user | `user:name@host` | any event with a user |
| host | `host:name` | the host an event was recorded on, and the inventory |
| process | `process:host:pid:start` | an `exec` event; the start is its time in milliseconds |
| file | `file:host:path` | file events |
| ip | `ip:address` | logins, connections, DNS answers, the inventory |
| domain | `domain:name` | DNS queries |
| session | `session:host:N` | a login |

Host and user names come from log lines and can hold `:` and `@`, so they are
escaped in IDs (`%`, `:` and `@` become `%25`, `%3A` and `%40`). Two different
things never share an ID.

A process that did something but was never seen to start gets
`process:host:pid:?day`, so a pid seen on two days is two processes.

## Edges

| From to | Relation | From |
|---|---|---|
| ip to session | `login` | an accepted login, a session opened |
| ip to user | `failed-login` | failed logins |
| session or process to user | `as` | who a login, or a process, ran as |
| session to process | `ran` | a process started inside a login session |
| process to process | `spawned` | a process and the one that started it |
| process to process | `became` | the same pid running another program within ten seconds |
| user to user | `became` | `sudo`, `su` |
| process or host to file | `created`, `wrote`, `read`, `deleted`, `chmod`, `renamed` | file events |
| file to file | `renamed-to` | a rename |
| process or host to ip | `connected` | connections (an inbound one points from the address to the host) |
| host to domain | `queried` | DNS |
| domain to ip | `resolves` | DNS answers that are addresses |
| host to ip | `owns` | the inventory |
| host to host | `ssh` | a login on one host from an address another owns |

An edge keeps at most 50 event IDs and counts them all.

## How sessions are joined

One login shows up in the auth log (a pid, a user, an address) and in the
audit log (the same pid, a session number). Records of the same host and pid
within sixty seconds, for the same user, are one login. When the audit log
gives a session number, that is the session's ID; otherwise it is
`session:host:ssh:pid:time`. A process in the audit log carries the session
number of the login that started it, which ties it to the session.

## What it does not do

- Process identity comes from `exec` events. An audit log without `execve`
  records gives only the unknown-start processes above.
- A pid that did something long after its last `exec` is taken as that
  process, since a long-running process is more likely than a reused pid.
- A sudo line marked ambiguous makes no `became` edge.
- The graph is bounded: at 2 million nodes or 4 million edges, further ones
  are counted in `Dropped` and left out.
