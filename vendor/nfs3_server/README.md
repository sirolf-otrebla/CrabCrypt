# nfs3_server 0.11.1

On macOS, CrabCrypt mounts a private NFSv3 filesystem containing one file, [`volume.img`][image]. DiskImages attaches that file as a disk. The [mount worker][worker] passes each connection from a Unix socket to `process_socket` without opening a TCP port.

## Why CrabCrypt vendors this crate

CrabCrypt’s [Cargo manifest][manifest] selects this copy through `[patch.crates-io]` and enables `__test_reexports` on macOS to expose `process_socket`.

The local patch lets the macOS client recover from lost replies. When upgrading, check three behaviors.

- If a reply write fails, the [socket handler][socket] closes the connection so the client can reconnect.
- When the client retries a completed `FSSTAT` request, the [RPC dispatcher][rpc] lets the server recalculate filesystem statistics.
- For a matching `WRITE` or `COMMIT` retry, the server [replays the cached reply][tracker] without repeating the operation.

## Origin

[Vaiz/nfs3](https://github.com/Vaiz/nfs3) began as a fork of [xetdata/nfsserve](https://github.com/xetdata/nfsserve) and retains substantial code from that project. CrabCrypt bundles the library source and manifests. The [examples](https://github.com/Vaiz/nfs3/tree/main/crates/nfs3_server/examples) live upstream.

[image]: https://github.com/sirolf-otrebla/CrabCrypt/blob/main/src/mount/writable_bridge/filesystem.rs
[worker]: https://github.com/sirolf-otrebla/CrabCrypt/blob/main/src/mount/writable_bridge.rs
[manifest]: https://github.com/sirolf-otrebla/CrabCrypt/blob/main/Cargo.toml
[socket]: https://github.com/sirolf-otrebla/CrabCrypt/blob/main/vendor/nfs3_server/src/tcp.rs
[rpc]: https://github.com/sirolf-otrebla/CrabCrypt/blob/main/vendor/nfs3_server/src/rpcwire.rs
[tracker]: https://github.com/sirolf-otrebla/CrabCrypt/blob/main/vendor/nfs3_server/src/transaction_tracker.rs
