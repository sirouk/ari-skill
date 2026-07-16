# ARI Portability and Distribution Contract

## Contents

1. [Common package contract](#common-package-contract)
2. [Supported host locations](#supported-host-locations)
3. [Installer behavior](#installer-behavior)
4. [Update and uninstall behavior](#update-and-uninstall-behavior)
5. [Agent orchestration portability](#agent-orchestration-portability)
6. [Release validation](#release-validation)

## Common package contract

Keep one canonical Agent Skills-compatible folder named `ari`. Use only `name`
and `description` in `SKILL.md` frontmatter. Keep host-specific metadata out of
frontmatter. Other hosts may ignore `agents/openai.yaml` safely.

Do not use host-specific dynamic shell blocks, tool allowlists, model names,
permission-bypass flags, transcript formats, or environment variables in the
core imaging protocol. Resolve bundled paths from the directory containing
`SKILL.md` or each script's own location.

Install only a payload allowlist. Do not copy the repository wholesale: nested
fixtures containing another `SKILL.md` can become accidental skills, and source
trees may contain development secrets or VCS data.

Use physical copy mode only. Reject symlink payload roots, payload entries,
staging entries, and requested symlink installation modes so the installed
doctor and ownership model remain coherent on every host.

Require Python 3.9 or newer. `install.sh` must test that baseline with an
isolated `python3 -I -c` probe before parsing a bundled helper or the inline
bootstrap, so an older interpreter fails deliberately rather than emitting a
raw syntax error.

## Supported host locations

Use these user-scope targets:

| Target | Destination | Hosts served |
|---|---|---|
| shared | `${AGENTS_HOME:-$HOME/.agents}/skills/ari` | Codex, Gemini CLI, OpenCode, Cursor, GitHub Copilot, and Agent Skills-compatible hosts |
| claude | `${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills/ari` | Claude Code |
| hermes | `${HERMES_HOME:-$HOME/.hermes}/skills/software-development/ari` | Hermes Agent |

For project scope, use `<project>/.agents/skills/ari` and, when Claude is a
target, `<project>/.claude/skills/ari`. Hermes has no universal project-scope
location; require an explicit external-directory decision.

Codex's legacy `${CODEX_HOME:-$HOME/.codex}/skills` may still work but is not
the primary target. Target aliases `codex`, `gemini`, `opencode`, `cursor`, and
`copilot` should resolve to `shared` and deduplicate to one physical install.

Do not silently edit Hermes configuration to add external skill directories.
If the operator configures Hermes to scan `~/.agents/skills`, detect and report
a duplicate local Hermes install because local precedence can leave a stale
copy active.

Shared and Claude roots can also be visible to one host. When a command selects
multiple physical destinations, or when managed sibling roots already contain
ARI, report every path and recorded manifest digest. Emit an explicit divergent
sibling warning when those digests differ. A target alias deduplicating to the
shared path does not prove that all host-visible copies are coherent.

## Installer behavior

The installer must support local clones and pinned remote installation. Expose
at least:

```text
install.sh install|status|update|uninstall
  --targets auto|all|shared,claude,hermes
  --scope user|project
  --project PATH
  --dest PATH
  --dry-run
  --force
```

Environment overrides may mirror these options for curl-piped use, but CLI
arguments take precedence.

### Detection

For `auto`, inspect configuration directories and known executable locations
without launching an agent. Do not rely on `PATH` alone. Always permit explicit
targets even when the corresponding CLI is absent.

### Source and integrity

- Resolve a mutable remote ref to a full 40-hex commit before fetching payload.
- Fetch from a commit-pinned immutable raw URL.
- Verify every payload file against `payload.manifest.json` before staging.
- For local sources, require the source root and its manifest control file to
  be physical, no-follow objects; a symlinked local manifest is not a trusted
  way to select payload bytes for install or status.

Reject or record the remaining integrity conditions explicitly:

- Reject unknown/missing files, path traversal, absolute paths, symlinks, and
  digest mismatch.
- Record source, ref, commit, payload manifest hash, per-file hashes, target,
  mode, dirty-source state, and install time in `.ari-install.json`.
- Treat `.ari-install.json` and `payload.manifest.json` as no-follow physical
  control files. A metadata symlink makes ownership unprovable; a manifest
  symlink is a local change. Never follow either outside the installed tree.
- Treat SHA-256 custody as protection against accidental or local payload
  changes. Publisher identity still depends on repository account, transport
  and commit trust unless releases are independently signed.

### Transaction and ownership

- Assemble every destination in a mode-`0700` same-parent staging directory.
- Validate staged frontmatter, references, scripts, and exactly one
  `SKILL.md` before swapping.
- Stage all targets before changing any target.
- Refuse to replace an unmanaged destination unless `--force` is explicit.
- Refuse to replace a managed destination whose files differ from recorded
  hashes unless `--force` is explicit.
- Retain backups until every target swap succeeds; roll back earlier swaps if a
  later swap fails.

Preserve replaced content and constrain cleanup:

- On forced replacement, preserve the prior directory as a timestamped backup
  instead of deleting it.
- Use an ownership marker for temporary/staging cleanup and never remove a path
  merely because its name resembles an ARI stage.
- Treat a stale stage marker as discoverable but forgeable. Automatically
  clean only a stage owned by the current in-memory transaction; preserve
  interrupted-process stages until an authenticated cleanup journal exists or
  the operator reviews them.

Bind filesystem identity through the swap:

- Seal the physical identity of every destination-parent ancestor, use stable
  no-follow directory descriptors for swaps, and abort if an ancestor changes.
- Hash the exact destination tree before staging and recheck it after staging,
  immediately before any swap. A concurrent edit aborts and remains untouched.
- After moving an old destination to its backup name, recheck that backup
  against the pre-swap custody before exposing the staged replacement and
  again before cleanup. This closes the final custody-to-rename window; an
  uncertain backup is restored or preserved, never silently deleted.
- Lock concurrent installer transactions.

This transactional protocol lasts for one installer process. It does not
provide a crash-atomic multi-target commit. Atomic rename protects each individual destination, while
power loss or process death can occur between destinations. Preserve owned
stages/backups for inspection and recovery; do not describe the group as an
atomic filesystem transaction until an authenticated recovery journal exists.

Refresh/restart instructions after installation:

- restart/refresh Codex when the skill list is cached;
- Claude normally hot-reloads, but restart if the skills root was newly created;
- use `/skills reload` in Gemini when applicable;
- use `/reload-skills` in Hermes.

## Update and uninstall behavior

Update awareness is the first pre-run step. Before creating any run, a managed
canonical copy invokes its installed checker against its exact destination and
an external trusted authority, literally:

```sh
ARI_UPDATE_SOURCE=https://github.com/sirouk/ari-skill.git
ARI_UPDATE_REF=main
ARI_UPDATE_RECEIPT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ari-update.XXXXXX")"
chmod 700 "$ARI_UPDATE_RECEIPT_DIR"
ARI_UPDATE_RECEIPT="$ARI_UPDATE_RECEIPT_DIR/preflight.json"
"$ARI_DIR/install.sh" status --dest "$ARI_DIR" \
  --source "$ARI_UPDATE_SOURCE" --ref "$ARI_UPDATE_REF" \
  --receipt "$ARI_UPDATE_RECEIPT"
```

The trusted `--source` and `--ref` must match managed metadata before any
remote lookup. A mismatch reports `ERROR ... reason=PROVENANCE_MISMATCH
remote_lookup=skipped`; mutable `.ari-install.json` never chooses a network
destination. Omitting `--source` preserves local/custom-source status behavior;
supplying `--ref` without `--source` is a provenance error.

`--receipt` is valid only when status resolves exactly one destination. It
atomically creates one `ari.update-preflight.v1` document and prints its exact
path and SHA-256. An existing path is refused until the operator explicitly
selects `--force`; the command
never accepts a multi-target check as one run's preflight. The document binds:

- `checked_at` and `mode` (`online` or `offline`);
- sanitized requested source/ref plus hashes of the exact requested values;
- destination path, target, device, inode, kind, and mode;
- managed state, commit, install-metadata hash, payload-manifest hashes,
  payload-file-map hash, and exact destination-tree custody hash;
- network use/freshness and a closed machine result/reason code.

Credential userinfo, URL query strings, and fragments are never persisted.
Do not put credentials in source URLs or argv; use the host's credential
helper. Keep the receipt outside the subject project in a private directory.

For an online trusted remote status, resolve the ref to an immutable commit,
fetch that commit's `payload.manifest.json`, validate its schema, and compare
both its raw digest and exact file map with installed metadata before reporting
`UP_TO_DATE`. Report a same-commit mismatch as `LOCAL_CHANGED ...
reason=TRUSTED_PAYLOAD_MISMATCH`. That result does not establish freshness.

Never update after `ari_run.py start`. Pass the receipt and the same explicit
trusted authority to run creation:

```sh
python3 "$ARI_DIR/scripts/ari_run.py" start --root "$PROJECT_ROOT" \
  --update-receipt "$ARI_UPDATE_RECEIPT" \
  --update-source "$ARI_UPDATE_SOURCE" --update-ref "$ARI_UPDATE_REF" \
  --update-decision "$ARI_UPDATE_DECISION"
```

The run tool stays network-silent. It imports the exact receipt bytes as
read-only `declared/update-preflight.json`, rejects symlinks and stale receipts,
and re-verifies schema/hash, source/ref, result/reason semantics, physical
destination identity, current metadata/manifest, and the payload custody hash.
Status is derived from the receipt; a free-standing status/digest/decision is
not accepted without it, and a supplied consistency assertion must match.

Handle status states as follows:

- `UP_TO_DATE`: continue to run creation.
- `UPDATE_AVAILABLE`: auto-apply immediately only when the managed copy is
  already canonical, using the installed transaction engine with literal
  arguments `--source https://github.com/sirouk/ari-skill.git --ref main`.
  Never derive either value from install metadata. After success, stop before
  run creation, require the host's refresh/restart procedure, and require ARI
  to be invoked again. Imaging must not continue under already-loaded,
  pre-update instructions.
- `LOCAL_CHANGED` or `LOCAL_SOURCE_DIRTY`: never auto-force. Ask the operator
  whether to stop, repair/update, or continue with the loaded instructions.
- `ERROR`: surface the error and ask whether to continue or stop.
- `UNMANAGED`: do not mutate; a source checkout remains operator-managed.

For local or custom-source installs, never silently switch to canonical. Ask
for an explicit trusted source or an explicit decision to continue without an
update. Every mutating update receives an explicit external
`--source`/`ARI_SOURCE`; `.ari-install.json` is an integrity receipt, never
authority to choose future update provenance. If that explicit authority
differs from installed metadata, a normal update fails with
`PROVENANCE_MISMATCH`; only an operator-reviewed `--force` may intentionally
reclaim the destination.

A read-only status or update check returns exactly one closed result:
`UP_TO_DATE`, `UPDATE_AVAILABLE`, `LOCAL_CHANGED`, `LOCAL_SOURCE_DIRTY`,
`UNMANAGED`, or `ERROR`.

Local self-consistency checks must work offline, but offline mode cannot detect
a coordinated rewrite of payload, local manifest, and metadata. Report
`remote_freshness=offline-unverified`; the machine receipt records
`status=not_checked`, `local_integrity_status=up_to_date`, and
`network.freshness=offline-unverified`, never `up_to_date`. Do not represent
that state as trusted publisher equality or managed closure. A remote
freshness/manifest failure is reported as
`ERROR` and requires an explicit continue/stop choice; it never silently
authorizes or redirects an update.

After an auto-update, the host must refresh/restart and re-enter the update
step. The newly loaded ARI reruns status and imports the new `up_to_date`
receipt; only then may the decision be
`auto_updated_reloaded_before_run`. The pre-update receipt is not reusable.

Refuse update/uninstall when installed files changed unless forced. List exact
changed/missing/extra protected files. Prove the destination is a managed ARI
install under an expected skills root or an exact explicit destination before
removal. Preserve forced removals as backups. Never recursively delete an
unproven user-supplied path. Bind uninstall parents before ownership
inspection, seal the exact destination tree, recheck that custody under the
transaction lock, and move/remove only through the held no-follow parent
descriptor. A coordinated payload+manifest+metadata rewrite with unchanged
high-level state is still a custody change and must abort removal.

## Agent orchestration portability

Express tasks in host-neutral packets and outputs. Use native subagent/team
facilities when present, but keep these invariants:

- independent packets are sent before cross-show;
- scanners cannot share mutable ledgers;
- report bytes are sealed before crossing;

Coordinator and host constraints remain visible:

- coordinator preserves source receipts and raw reports;
- unavailable peers lower overlap status rather than blocking all useful work;
- permissions remain those of the host/operator; never launch yolo/bypass mode
  as an ARI requirement.

Optional transport adapters may invoke a separate federation skill or external
agent CLI, but they must not alter evidence semantics. Record model/host/tool
versions and whether source left the local confidentiality boundary.

When only one agent is available, use separated anatomy and physiology passes,
label `solo-repeat`, and return a draft/qualification for the independent
overlap dimension.

## Release validation

Use hermetic stdlib tests with temporary homes or projects and no live agent
calls. The release matrix is mandatory:

| Area | Required coverage |
|---|---|
| Skill shape | Common frontmatter, UI metadata and relative references; executable syntax; exactly one installed `SKILL.md` |
| Payload | Allowlist and manifest completeness; digest mismatch |
| Host paths | Shared, Claude and Hermes user paths; project paths and aliases; configuration roots; spaces and Unicode |
| Selection | Explicit and automatic targets without launching host CLIs |
| Ownership | Unmanaged-destination refusal; idempotent reinstall; local-change refusal; backup preservation; uninstall proof |
| Transaction safety | Symlink escape and traversal; malformed or unknown payload files; partial download; staging; rollback; locking; interrupted recovery |
| Adversarial identity | Python baseline rejection; parent replacement; edits after staging; forged stale markers; provenance mismatch without network; divergent siblings |
| Installed behavior | Installed-artifact self-test together with source-tree tests |
| Payload hygiene | No VCS directory, caches, unrelated documentation, fixtures, credentials or duplicate skills |
| Operating systems | macOS and Linux behavior; an explicit Windows strategy whenever native Windows is claimed |

Keep installer tests with the source only unless the installed payload also
contains every source file they require. Never ship tests that fail solely
because the installer omitted their fixture or itself.
