# Code by others

- [Rattle](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
  supplies the runtime, library and the DEFLATE decoder for small buffers.
  Its Apache 2.0 licence, notices and the licence texts for code it adapts
  are in LICENSES-OF-OTHERS.txt in the binary archive.
- [attested v0.1.0](https://github.com/BackendCat/attested/tree/v0.1.0)
  supplies incremental SHA-256 and uses the definition from
  [passhash v0.2.0](https://github.com/BackendCat/passhash/tree/v0.2.0).
  Both use the same MIT text as layertrail.
- [olivetty/zstd-decoder](https://github.com/olivetty/zstd-decoder/tree/8f2b103fc3968b77199cc62e696eeea313507308)
  is included under third_party/zstd_decoder with its MIT licence and
  LICENSE-LIBZSTD. The local changes let a caller supply one block at
  a time, retain the window and update the XXH64 checksum across blocks.
