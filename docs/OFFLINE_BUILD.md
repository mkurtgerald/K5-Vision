# Offline Windows build inputs

The Windows payload builder reads an explicitly supplied local dependency store.
It has no public package-index, repository or model-download fallback. Missing,
modified or aliased input objects stop the build. Internet addresses retained in
donor manifests identify provenance; they are not locations the builder opens.
Original archives, wheels, model bytes, license identifiers and notices remain
intact.

Installing and using K5 remains a graphical Windows workflow. The commands below
are maintainer tools, not setup steps required of a camera operator or beta tester.

## Supply and verify local material

The preparation tool reads the payload builder's checked-in input declarations,
the pinned Inno Setup installer and any checked-in build-tool wheel manifest.
Objects are stored as `sha256/<digest>` or `sha384/<digest>` under the chosen
directory. Filenames do not authorize an input; exact size and streamed content
hashes do.

With the existing files available on local disk or removable media:

```text
python scripts/prepare_offline_build_inputs.py import --dependency-root D:\K5-inputs --from E:\saved-wheels --from E:\saved-donors
python scripts/prepare_offline_build_inputs.py inventory --dependency-root D:\K5-inputs
```

Only ordinary local files are considered. Symbolic links, reparse points and
network paths are refused or excluded. An existing damaged store object is never
replaced by this tool. Investigate and remove that object explicitly before
importing its exact replacement. Partial imports report `complete: false` and
return a nonzero exit status; they are not a successful complete supply.

`inventory` returns zero only when every declared object is verified. Missing and
damaged entries remain explicit. No command downloads an alternative version or
silently repairs an input from the internet.

## Transfer a complete portable bundle

```text
python scripts/prepare_offline_build_inputs.py export --dependency-root D:\K5-inputs --output D:\K5-build-inputs.zip
```

The ZIP contains a `dependencies` directory, `offline-input-manifest.json` and
`SHA256SUMS`. The manifest retains input provenance, license identifiers and
content identities. Original wheel/source archives retain their upstream license
files. Checked-in application notices accompany the local source tree.

Export requires every input. A missing, modified or changed-during-copy object
prevents a completed ZIP from being published. An existing destination is never
overwritten. The output is assembled beside its destination and published only
after all input checks finish.

To include the owned source snapshot, first commit the intended source changes
and leave the tracked working tree clean:

```text
python scripts/prepare_offline_build_inputs.py export --dependency-root D:\K5-inputs --output D:\K5-source-and-inputs.zip --with-source
```

This adds the current Git `HEAD` files under `source`, records the commit/tree
identities and hashes each source file. It excludes `.git`, untracked files,
symlinks and submodules. It never contacts a remote repository. A later tracked
change or checkout during export aborts publication. The resulting source is an
ordinary local snapshot, not a Git repository; future builds need no public
checkout.

Extract the complete bundle on the target Windows build station. Use its
`source` directory and pass the extracted `dependencies` directory to the build
tools. A dependency-only ZIP instead accompanies an already retained matching
source tree. The same tool can import its extracted dependency objects into
another local store.

## Native build prerequisites

Builds require native Windows x64, local CPython 3.12, pip and the pinned Hatchling
backend/tool wheels. They also need the admitted Inno Setup compiler and the
Windows-provided .NET compiler. The retained tool inputs are supplied locally;
the build uses `--no-index`, `--no-deps` and a local build backend rather than
online resolution or isolated build-environment downloads.

The standalone [builder bootstrap](../scripts/bootstrap_offline_builder.py) uses
the retained embedded Python and build-tool wheels. Its `--help` describes native
Windows arguments. The payload builder accepts `--dependency-root`; a missing
store is an error. Preserve the exported source identity when supplying the
builder's source-revision argument.

These tools establish local input preparation and reproducible content identity.
They do not establish disconnected Windows execution or camera suitability by
themselves. An actual disconnected native build, graphical installation,
recording/playback, analytics and clock tests remain separate qualification gates.

## Build delivery and retained engineering tools

The retained source-and-inputs bundle is the independent build route. Deliver
installers and build bundles directly in the shared workspace and originating
chat. Do not upload them to GitHub Releases, Actions artifacts or public hosting.
Publishing workflows must stay disabled.

Retained hosted-validation controllers describe explicit acquisition on a
disposable runner before supplying the local store to the payload builder.
Those controllers use the internet and do not authorize publishing a build.
Neither installed K5 nor a build station supplied with the complete bundle needs
GitHub, those controllers or their acquisition helpers.

Legacy alpha launch scripts and upstream donor-engineering utilities are not
part of the native installer route. Rebuilding an upstream donor from its own
source can require additional compiler/module inputs beyond this installer
bundle. The bundle retains the admitted donor binaries, source archives and
notices needed by the K5 installer build; it does not claim to contain every
upstream project's complete development toolchain.
