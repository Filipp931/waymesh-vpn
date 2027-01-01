# Waymesh link

An owner endpoint holds a numeric IPv4 address, an unprivileged port and a
32-byte randomly generated key. The relay file contains only the port and
standard padded base64 key. Treat both the file and library configuration as
secrets. Keep them out of command lines and logs.

`Endpoint::probe` requires separate fresh, authenticated TCP and UDP echoes
within five seconds. The relay handles `192.0.2.1:1` internally.
A successful probe establishes reachability and shared credentials. Internet
egress, DNS, TUN capture and system routing need independent checks.
