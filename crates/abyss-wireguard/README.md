# abyss-wireguard

One userspace WireGuard peer over a connected datagram channel. The caller owns peer discovery, target selection and access policy. Keep the tunnel alive for the duration of all streams. Dropping its last owner aborts the packet driver. No operating system interface or routes are installed.
