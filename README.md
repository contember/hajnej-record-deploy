# Record a deploy in Hajnej

A composite action for a deploy pipeline: after the build (and the push, for an image), it makes the SBOMs of what was
deployed with [syft](https://github.com/anchore/syft) and posts them to Hajnej's deploy-record webhook, signed with the
project's key. Hajnej keeps matching the stored SBOMs against OSV and CISA KEV, so nobody pulls the image again.

The action is published in the public repository `contember/hajnej-record-deploy`: a private repository's action
cannot be used by workflows of another organization. Its source is kept privately and only the changes pipelines need
are published, so the published copy can lag behind the source.

## Inputs

| Input | Required | What |
|---|---|---|
| `url` | yes | The project's deploy-record URL, `https://<hajnej>/hooks/deploys/<binding id>`, kept as an Actions secret |
| `key` | yes | The project's deploy-record key, kept as an Actions secret; it signs the body and is never sent |
| `system` | yes | The registry's system id, e.g. `shop/prod@eks` |
| `sha` | no | The deployed commit; default `github.sha`. Set it when the workflow runs on another commit than it deploys (`workflow_run`) |
| `image` | no | The deployed image as `<name>@sha256:<digest>`; empty for an image-less deploy |
| `image-source` | no | Where syft reads the image: `docker-archive:<path>`, `oci-archive:<path>`, `oci-dir:<path>`, `docker:<image>` (the local daemon) or `registry:<image>`; default `registry:<image>`. A `docker:` or `registry:` source must name `image` itself |
| `source-dir` | no | What the source SBOM is made of, one path per line, default `.` (the checkout); empty skips it (a third-party image). In a monorepo, list the app's directory and what its build reads besides it: shared packages, the root lockfile and manifest. One directory is scanned in place; several paths, or a file, are copied with their relative paths into one directory first, so they must be relative and stay inside the working directory. `.github/fixtures` (inputs of the repository's own CI checks) is left out; that exclusion replaces an `exclude` list in the checkout's `.syft.yaml` |
| `runtime` | no | The runtime string of an image-less deploy (`compatibility_date`, `nodejs@20`) |

A system that runs an image needs `image`; Hajnej refuses its record without the image SBOM.

## Use

Use the action at `@v1`, a tag only the public repository's admins may create, move or delete (a ruleset on `v*`
tags; a branch named `v1` is blocked). A repository that must pin a commit pins the SHA `v1` points at. A repository
whose semgrep blocks mutable tags adds `# nosemgrep: github-actions-mutable-action-tag` on that `uses:` line, with a
one-line reason above it. Run it in a job of its own, without deploy credentials and without
`id-token: write`. The job needs only the two secrets and, for an image, the image itself, handed over as an artifact,
so it needs no registry credentials either.

### A container deploy

```yaml
jobs:
  build:
    # … builds and pushes the image; outputs the pushed digest
    steps:
      - id: push
        uses: docker/build-push-action@<sha>
        with: { push: true, tags: registry.example/shop:latest }
      # The build job holds the registry credentials: it pulls what it pushed and hands it over.
      - run: |
          docker pull registry.example/shop@${{ steps.push.outputs.digest }}
          docker save registry.example/shop@${{ steps.push.outputs.digest }} -o image.tar
      - uses: actions/upload-artifact@<sha>
        with: { name: image, path: image.tar, retention-days: 1 }
    outputs:
      digest: ${{ steps.push.outputs.digest }}

  record:
    needs: [build, deploy]
    runs-on: ubuntu-latest
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@<sha>
      - uses: actions/download-artifact@<sha>
        with:
          name: image
          path: ${{ runner.temp }}
      - uses: contember/hajnej-record-deploy@v1
        with:
          url: ${{ secrets.HAJNEJ_DEPLOY_URL }}
          key: ${{ secrets.HAJNEJ_DEPLOY_KEY }}
          system: shop/prod@eks
          image: registry.example/shop@${{ needs.build.outputs.digest }}
          image-source: docker-archive:${{ runner.temp }}/image.tar
```

The archive holds the layers of the runner's platform; the digest Hajnej records is the one `image` names. An image of
several hundred MB makes a slow artifact: `registry:<ref>` with a read-only pull credential in the record job is the
alternative, as long as that credential cannot deploy.

### One app of a monorepo

Without `source-dir`, the source SBOM lists every lockfile of the checkout, so each app is matched against the
packages of all the others. List what the app's build reads instead:

```yaml
      - uses: contember/hajnej-record-deploy@v1
        with:
          # … url, key, system, image, image-source as above
          source-dir: |
            apps/api
            packages/shared
            package.json
            yarn.lock
```

A workspace lockfile at the root still lists the packages of every workspace. With yarn, mind the root `package.json`
beside it: syft takes development packages from there alone ([below](#development-packages)).

### Development packages

What syft lists of a lockfile's development packages depends on its kind:

| Lockfile | Development packages |
|---|---|
| `package-lock.json`, `bun.lock`, `pnpm-lock.yaml` before version 9 | left out |
| `yarn.lock` with the root `package.json` beside it | left out: whatever its `devDependencies` pull in and its `dependencies` do not, by name alone. The manifests of the workspaces are not read, so a package only a workspace has in `dependencies` is left out too when the root's development packages need any version of it |
| `yarn.lock` without it | listed, like all the others |
| `pnpm-lock.yaml` version 9 | listed, like all the others |

A library the build bundles ships wherever `package.json` lists it: keep it in `dependencies`, or it may be missing from the
record. `SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES: 'true'` in the job's `env` lists every development package; the record
then does not tell them from the packages that ship.

### An incomplete package list

syft succeeds even when it cannot read a lockfile, or a part of one. The action then adds a warning to the run that names
the lockfile, when syft reports such an error, when the SBOM holds less than half of the packages it must list of it, or
when it is of a kind syft does not read (`bun.lockb`, `npm-shrinkwrap.json`). Development packages syft leaves out are not
counted. The deploy is recorded as it is, and the log shows nothing of the lockfile but its path and the two counts.

### A bundled app

An image that runs a bundle (`bun build`, esbuild) holds no `node_modules`, so syft finds none of its npm packages in
the image and Hajnej reads them only from the source SBOM, as not shipped. Have the build write a CycloneDX file of the
packages it bundled into the image, e.g. `/app/bundle.cdx.json` from the bundler's metafile: the image scan reads the
SBOM files the image carries (syft's `sbom-cataloger`), so those packages count as shipped, under the image's digest.

- syft reads only SBOM file names: `*.cdx.json` (or `*.cdx`, `*.spdx.json`, `*.syft.json`, `*.bom.*`, `*.sbom.*`, `bom`,
  `sbom`). A file named `sbom.json` is skipped without an error.
- Keep it in the application's directory: Hajnej puts a package found under `/usr/`, `/opt/`, `/var/lib/` and the other
  base paths in the base image's layer.
- Every image is scanned this way, so any such file in an image counts, a dependency's test fixture too: a jump in an
  image's package count after a new record is the sign.

In the workflow, only the action's pin changes.

### An image-less deploy (Workers, Zerops, Vercel, Pages)

```yaml
      - uses: contember/hajnej-record-deploy@v1
        with:
          url: ${{ secrets.HAJNEJ_DEPLOY_URL }}
          key: ${{ secrets.HAJNEJ_DEPLOY_KEY }}
          system: shop/prod@cloudflare
          runtime: compatibility_date=2025-10-01
```

### A third-party image whose pin changed

```yaml
      - uses: contember/hajnej-record-deploy@v1
        with:
          url: ${{ secrets.HAJNEJ_DEPLOY_URL }}
          key: ${{ secrets.HAJNEJ_DEPLOY_KEY }}
          system: cluster/prod-ingress@eks
          image: registry.k8s.io/ingress-nginx/controller@sha256:<digest>
          source-dir: ''
```

## What it runs

- syft 1.57.2 from its GitHub release, checked against its SHA-256 (linux amd64 and arm64; Linux runners only).
- `check-source.sh` on the source SBOM: the warning above. It gets a minute at most and never fails the step.
- `record.sh`: syft for the image (with the SBOM files it carries) and the checkout (CycloneDX JSON; the checkout
  without `.github/fixtures`), a JSON body `{ system, sha, imageDigest?, imageSbom?, sourceSbom?, runtime?, runUrl? }`,
  and a POST with
  `X-Hajnej-Timestamp: <unix seconds>` and `X-Hajnej-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`.
  A 503 (Hajnej answers it with `Retry-After` for a few minutes while it deploys; waited 1-60 s) and a refused,
  timed-out or dropped connection are retried, re-signed each time, for up to 5 minutes; any other non-200 answer fails
  the step at once. A connection lost after Hajnej stored the record makes a second record of the same deploy. Hajnej
  takes a system's newest record as what runs, so two deploys of one system that both wait out the 503 window may land
  in the wrong order; a workflow that deploys a system one run at a time (`concurrency`) is safe. Give the job at least
  9 minutes: the SBOMs, the check, the retries and the last attempt's 60-second limit.
- It needs `bash`, `curl`, `jq`, `tar` and coreutils (`sha256sum`, `od`, `timeout`; all on GitHub's Ubuntu runners). The HMAC is
  computed in bash with `sha256sum`, so the key is on no process's command line.
