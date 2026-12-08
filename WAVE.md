# wave-mesh fork of wireguard-go

This branch (`wave/hybrid-handshake`) is upstream wireguard-go at
`ecfc5a8d5446` plus exactly one change: the optional hybrid post-quantum
handshake from tailscale/wireguard-go#98 (Noise
`IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`, reviewed by Deirdre Connolly),
ported to the upstream API. The wire format is the same as Tailscale's.

- Per peer, over the UAPI: `hybrid=true|false`. `get` prints `hybrid=true`
  only when it is on. Both peers must agree; there is no fallback between
  handshake types, so wave-mesh decides per pair in its signed netmap.
- The hybrid initiation is 1348 bytes, the response 1196 bytes.
- `go.mod` keeps the module path `golang.zx2c4.com/wireguard`, so consumers use
  a `replace` directive; it asks for Go 1.24 because of `crypto/mlkem`.

Why and how wave-mesh uses it: decision D17 in `docs/PLAN.md` of
moellenbeck-digital/wave-mesh. When the upstream pin moves, rebase this branch
onto the new commit and run `go test -race ./device`.
