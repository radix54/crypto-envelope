[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# crypto-envelope

Padding, ML-KEM-768 + HKDF-SHA3-256 + AES-256-GCM sealing, AES-GCM key wrapping and the Argon2id key file.

Part of the anonymous feedback system (anon-fb). See the architecture and
crypto protocol spec for the design; decision numbers (D1-D20) refer to it.


## Layout

| Package | Contents |
| --- | --- |
| `pad` | ISO/IEC 7816-4 padding to a 2048-byte block for messages of up to 2047 bytes |
| `kem` | Per-item encryption to the Evaluator using ML-KEM-768, HKDF-SHA3-256, and AES-256-GCM (D3, D10) |
| `wrap` | AES-256-GCM wrapping of Participant secrets, round keys, and staging records |
| `keyfile` | Argon2id and AES-256-GCM protection of the Evaluator's ML-KEM seed in a [versioned binary file](keyfile/keyfile.go) (D7) |

The protocol layer supplies the context for encryption and defines the bytes
to serialize and sign. It calls `pad.Pad` before `kem.Seal` and calls
`pad.Unpad` after a successful `kem.Open`.


## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
