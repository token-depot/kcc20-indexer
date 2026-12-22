# Dependencies and attribution

The release keeps the following upstream material under its original terms.

- [Kaspa v2.3.0](https://github.com/kaspanet/rusty-kaspa/tree/2607c4629fe3eddad4e957247c6955358fc96e04) supplies the WebAssembly SDK and JavaScript bindings under `vendor/sdk23`. See [SDK license](vendor/sdk23/LICENSE). The optional node patch uses the same upstream tree. See [node license](node/LICENSE-ISC).
- [Argent KCC20 reference](https://github.com/argent-lang/kcc20-reference/blob/27f8403fee55863125b044c73b2c9449d997a6ca/fixtures/public-mint/artifact.json) supplies `static/covenants/kcc20-public-mint/artifact.json` as inert program data. The [pinned upstream manifest](https://github.com/argent-lang/kcc20-reference/blob/27f8403fee55863125b044c73b2c9449d997a6ca/Cargo.toml) identifies ISC. Credit belongs to the argent-lang/kcc20-reference contributors.
- The OMA KCC20 v1 artifact is bundled separately under `static/covenants/oma-kcc20-v1`. The operator uses pinned program bytes and the public launch and transfer readers. No wallet executable is included.

## ISC notice for the Argent reference artifact

Copyright belongs to the KCC20 reference contributors.

Permission to use, copy, modify, and distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

## Pinned SHA-256 values

| File | SHA-256 |
| --- | --- |
| `vendor/sdk23/package.json` | `7eb188256ab673ac36a2773548b64654bea992ab231c484cd229183a83229af1` |
| `vendor/sdk23/kaspa.js` | `7c7ccaa470c98e6c60c0aad4da8b721c50d59c649245dc3837e9278487a93bf6` |
| `vendor/sdk23/kaspa_bg.wasm` | `a0e2f48d05519b438e4248d8c8728010af6049af0d41290c1d01c674efcd5eff` |
| `static/covenants/kcc20-public-mint/artifact.json` | `b5f93220b005f39ece92347f5226b2dd4b2f8f8c65b38b359c95133fdcf1c41e` |
| `static/covenants/oma-kcc20-v1/artifact.json` | `cfc59381ae12eb1b87b0309cc3fa6946be5c312ddd2b80555559a8dd4b7d5db9` |
