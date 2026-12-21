# Private Sandcrab link

Use this optional Linux command to give one trusted caller access to a
**dedicated installation** over a private network. Both relay processes,
the client UID and holders of either private key are trusted. The client
can control every profile, run, session and volume available on the
[native socket](../../../../crates/sandcrab/docs/http.md). Keep application
authorization, durable effects and [Host Call](../../../../crates/sandcrab/host-calls.md)
handlers with the caller. Keep both endpoints and all credentials outside
guest mounts and reach. Leave the daemon's TCP listener disabled.

Build with Go 1.27 from `sdk/go` using `go build ./cmd/sandcrab-link`.
Install on both hosts. Restrict ingress to the paired host by firewall.
Use a literal RFC 1918, IPv6 unique-local or loopback IP and a nonzero port.
Never expose this port through public routing, forwarding or a load balancer.

On each host prepare a separate mode 0700 directory owned by the relay
user. Use the daemon's configured client UID on the node and the application
UID on the caller. Generate separate self-signed certificates locally.
For example, set `role=node` or `role=client` in the corresponding directory.

```sh
umask 077
openssl req -x509 -newkey ed25519 -nodes -days 30 -subj "/CN=sandcrab-$role" \
  -addext "subjectAltName=DNS:sandcrab-$role" -addext basicConstraints=CA:FALSE \
  -keyout "$role.key" -out "$role.pem"
```

Exchange only the public PEM files over an authenticated channel. TLS 1.3
checks validity and pins the exact peer certificate on every connection.
The node certificate must match DNS name `sandcrab-node`. Use clean
absolute paths without links. Credentials and ancestors must be owned by
root or the relay user and deny group and other writes. Keep keys mode 0600.
The native socket and its ancestors must be root-owned. The node verifies
a root Unix peer before forwarding.

```sh
# Dedicated node
sandcrab-link node -address 10.0.0.2:9443 -socket /var/lib/sandcrab/runtime/control.sock \
  -cert /run/link/node.pem -key /run/link/node.key -peer /run/link/client.pem

# Caller
sandcrab-link client -address 10.0.0.2:9443 -socket /run/link/api.sock \
  -cert /run/link/client.pem -key /run/link/client.key -peer /run/link/node.pem
```

Pass `/run/link/api.sock` to [NewClient](../../README.md#use-the-native-unix-client).
The client creates a 0600 socket and checks the connecting UID. Each Unix
connection gets one fresh TLS connection to the fixed node. Both processes
stream bytes unchanged, including event streams, with no HTTP redirects,
retries or fallback. Each admits 32 simultaneous connections, allows five
seconds for setup and closes at six minutes of forwarding or 65 MiB per
direction including headers. Excess connections close immediately.

To revoke access, stop the node process and confirm exit. Stop both processes
before replacing credentials and peer pins, then restart. Files load only at
startup. Stopping cuts active connections. Expiry blocks new handshakes.
A disconnect or timeout can leave a mutation committed and work running.
Reconcile with the original server epoch and object IDs before further action.
