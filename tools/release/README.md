# Release signing

Each release's `SHA256SUMS.txt` is signed locally with
[minisign](https://jedisct1.github.io/minisign/). The secret key never goes to
CI. The public key is `crates/rosetun-core/keys/minisign.pub`. The signature is
`SHA256SUMS.txt.minisig`, with the trusted comment `rosetun <version>`.

`release.yml` creates the release as a draft. Then, on the machine that holds
the key (Windows or Linux; needs Python 3, `gh` logged in, and `minisign` on
PATH):

```sh
python3 tools/release/sign.py --version 0.8.0 --secret-key path/to/rosetun.key
```

On Windows, use `python` instead of `python3` if needed.

The script checks that `v<version>` is a draft, downloads its `SHA256SUMS.txt`,
signs it (minisign asks for the key password), verifies the signature with the
public key, checks that it is prehashed (`ED`) with the exact trusted comment,
and uploads the `.minisig`. It does not publish. Look at the draft, then publish
it with `gh release edit v<version> --draft=false`, or run the script again with
`--publish`. The key is never read, copied, printed or stored by the script, and
the temporary folder is removed at the end.

## Codeberg mirror

Rosetun looks for updates on [Codeberg](https://codeberg.org/eoftgge/rosetun) when
GitHub does not give them. After publishing on GitHub, push the tag to Codeberg,
create a release for the same tag there and attach the same files, including
`SHA256SUMS.txt` and `SHA256SUMS.txt.minisig`:

```sh
gh release download v<version> --dir path/to/empty/folder
```

Without the signature the app refuses the mirror's files. Keep the newest
releases there and delete older ones when the storage quota runs out.

## Stage 12 QEMU release gate (1.0.0+)

Stable releases starting at `1.0.0` require a signed Stage 12 QEMU evidence pack
before `release.yml` builds installers:

```sh
# 1. Run full qualification and build the evidence pack on the Linux KVM stand
uv run tools/vm/stand.py qualify --build --out ./evidence-1.0.0 --commit <SHA>

# 2. Sign manifest.json locally with the owner minisign key (trusted comment: rosetun-evidence <SHA>)
python3 -B -m tools.vm.matrix sign-evidence --pack ./evidence-1.0.0 --secret-key path/to/rosetun.key

# 3. Verify locally and upload the tarball to the release-evidence GitHub release
python3 -B -m tools.vm.matrix gate --pack ./evidence-1.0.0 --commit <SHA>
tar -czf "evidence-<SHA>.tar.gz" -C ./evidence-1.0.0 .
gh release upload release-evidence "evidence-<SHA>.tar.gz" --clobber
```

When tag `v1.0.0` is pushed, `release.yml` downloads `evidence-${GITHUB_SHA}.tar.gz`
from `release-evidence` and runs `tools/release/assemble.py check-gate` before
building release artifacts.
