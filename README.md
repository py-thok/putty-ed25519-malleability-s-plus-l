# PuTTY Ed25519 `S+L` Malleability Verification

This verification checks whether PuTTY's Ed25519 verifier accepts a malleated
signature where `S` is replaced by `S + L` (group order), i.e. no strict
`S < L` rejection.

## Scope

- Target source tree: `putty`
- Verifier path: `crypto/ecc-ssh.c` (`eddsa_verify`)
- Runtime verifier used in PoC: PuTTY `testcrypt` (`ssh_key_verify`)

## Run

```bash
bash check.sh
```

`check.sh` is fully automatic: if `testcrypt` is missing, it will run CMake
to build `testcrypt`, then execute the PoC.

Default paths:

`putty/build/testcrypt`

You can override with environment variables:

```bash
PUTTY_SRC_DIR=/path/to/putty \
PUTTY_BUILD_DIR=/path/to/build \
PUTTY_TESTCRYPT=/path/to/testcrypt \
bash check.sh
```

## Expected

If vulnerable to this malleability class, output will contain:

- `putty verify(orig) = True`
- `putty verify(S+L)  = True`
