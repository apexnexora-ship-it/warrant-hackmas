# Publishing Warrant — whitelist only

Only the files below may be published (public repo, tarball, or any
other public copy). Everything else in this directory is internal and
must not be published — including `AUDIT.md`, `WIN-PLAN.md`,
`SUBMIT-DRAFT.md`, `DEPLOY.md`, `DESIGN-*.md`, `RESEARCH.md`,
`preview-*.png` (stale), `mirror.json`, `proofelf-hackmas.tar.gz`,
`data/` (state), `__pycache__/`, and `.env`.

`.gitignore` enforces this by default-deny: it ignores everything and
re-allows only the whitelist. Adding a public file means adding it to
both this list and `.gitignore`, in the same change. Public docs must
not link internal files.

## Public files (exact whitelist)

- `.gitignore`
- `DEMO-SILENT.md`
- `LICENSE`
- `PUBLISH.md`
- `README.md`
- `agent.py`
- `demo-captions.srt`
- `favicon.svg`
- `logo.svg`
- `remotion/package.json`
- `remotion/src/WarrantDemo.tsx`
- `remotion/src/index.tsx`
- `remotion/tsconfig.json`
- `tests/test_agent.py`

## Generated artifacts (not source, never committed)

`mirror.json` and `proofelf-hackmas.tar.gz` are regenerated from the
whitelist, are gitignored, and are not part of the whitelist. The
mirror is a static read-only snapshot from the fresh labelled seed —
not the runtime, and not a substitute for a live Sprite demo. The
tarball contains exactly the whitelist files and nothing else.

Regenerate both from a clean state:

```bash
python3 -c "import copy,json,agent; open('mirror.json','w').write(json.dumps(agent.mirror_snapshot(copy.deepcopy(agent.SEED)),indent=1)+'\n')"
tar --sort=name --owner=0 --group=0 --numeric-owner \
  --mtime='2026-12-31 00:00:00 UTC' -cf - \
  .gitignore DEMO-SILENT.md LICENSE PUBLISH.md README.md agent.py \
  demo-captions.srt favicon.svg logo.svg \
  remotion/package.json remotion/src/WarrantDemo.tsx \
  remotion/src/index.tsx remotion/tsconfig.json tests/test_agent.py \
  | gzip -n > proofelf-hackmas.tar.gz
tar tzf proofelf-hackmas.tar.gz   # must equal the whitelist above
sha256sum mirror.json proofelf-hackmas.tar.gz
```

Publishing itself (push, upload, share, submit) is a separate owner
decision. This file only fixes what may go out if that decision is
made.
