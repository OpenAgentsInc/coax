# Invariants

Repository-level invariants for `OpenAgentsInc/coax`. Compiler- and language-specific invariants live in [coax/INVARIANTS.md](coax/INVARIANTS.md).

1. **Zero external dependencies:** No file in `OpenAgentsInc/coax` may `#load` or `#import_proto` outside this repository.
2. **Checked provenance:** Every installed `coax/bin/coax` matches `coax/provenance.sh verify`, and every published release tarball matches its manifest SHA-256 and `source-fingerprint` with zero surviving mutants.
3. **Single source of release metadata:** `coax/release.coax` and `scripts/coax-release.sh --check --binary coax/bin/coax` keep `coax/src/release.h`, `coax/STATUS.md`, `coax/release-status.json`, `coax/CHANGELOG.md`, and `books/coax/` version banners synchronized.
4. **Public repository hygiene:** Never commit secrets, credentials, private repository URLs, or licensed third-party assets.
5. **Tools-in-Coax:** Every tracked `.ts`/`.py`/`.js`/`.sh`/`.cjs` file carries a `Firm reason:` header or is listed in `coax/tools-port.txt` (`coax/web/tool.sh tools-check`).
