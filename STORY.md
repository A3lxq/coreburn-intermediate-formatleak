# Case File 3: coreburnd, a different kind of careless

The NX patch held. Dax Oyelaran comes back for unit three expecting
the same overflow, the same ROP chain, a quick close-out. Instead he
finds a second bug nobody flagged as urgent: `NOTE` takes whatever
you send it and hands it straight to `dprintf()` as the format string.
No `"%s"` wrapper. No sanitization. Somebody's old review ticket is
still attached to the function -- "low severity, needs local access,
won't fix this cycle" -- closed by someone who tested it from a
terminal on the same box and never once pointed it at the actual
network port.

It takes Dax four lines of `%N$p` to prove the ticket wrong. The
sentinel value he wasn't supposed to be able to see comes straight
back over the wire, no crash, no corruption, nothing that looks like
an attack in any log anyone's watching. Format strings don't need to
break anything to leak something. That's the whole problem with
"needs local access" as a severity rating: it assumes the local/remote
line means something to a bug that was never checking where its
caller stood.

The overflow underneath is exactly where he left it last time. Same
offset, same chain, same shell. Fenwick didn't add a new way in here
-- they just didn't notice they'd left two doors unlocked instead of
one.
