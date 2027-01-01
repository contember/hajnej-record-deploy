#!/usr/bin/env bash
# Makes the SBOMs of one deploy and records them in Hajnej. Reads its inputs from the environment:
#   HAJNEJ_DEPLOY_URL  the project's deploy-record URL (https://<hajnej>/hooks/deploys/<binding id>)
#   HAJNEJ_DEPLOY_KEY  the project's key; it signs the body and is never sent
#   SYSTEM             the registry's system id (shop/prod@eks)
#   SHA                the deployed commit
#   IMAGE              optional: the image as <name>@sha256:<digest>, for a container deploy
#   IMAGE_SOURCE       optional: where syft reads the image (docker-archive:, oci-archive:, oci-dir:, docker:, registry:);
#                      default registry:$IMAGE
#   SOURCE_DIR         optional: what the source SBOM is made of (default .), one path per line; empty skips it. One
#                      directory is scanned in place; several paths, or a file, are copied with their relative paths
#                      into one directory first. Its .github/fixtures is left out
#   RUNTIME            optional: the runtime string of an image-less deploy (compatibility_date, nodejs@20)
#   RUN_URL            optional: the pipeline run
#   SYFT               the syft binary
#   RETRY_SECONDS      optional: how long a 503 or a connection error is retried (default 300)
set -euo pipefail

: "${HAJNEJ_DEPLOY_URL:?}" "${SYSTEM:?}" "${SHA:?}" "${SYFT:?}"
# Checked without expanding it: xtrace would print the key itself.
if [[ -z "${HAJNEJ_DEPLOY_KEY:+set}" ]]; then
	echo 'HAJNEJ_DEPLOY_KEY: parameter null or not set' >&2
	exit 1
fi
SOURCE_DIR="${SOURCE_DIR-.}"
source_paths=()
while IFS= read -r line; do
	line="${line#"${line%%[![:space:]]*}"}"
	line="${line%"${line##*[![:space:]]}"}"
	if [[ -n "$line" ]]; then
		source_paths+=("$line")
	fi
done <<< "$SOURCE_DIR"
stage_source=false
if (( ${#source_paths[@]} > 1 )) || { (( ${#source_paths[@]} == 1 )) && [[ ! -d "${source_paths[0]}" ]]; }; then
	stage_source=true
	for path in "${source_paths[@]}"; do
		# cp --parents puts a path under the staging directory as written, so an absolute or .. path would land elsewhere.
		if [[ "$path" == /* || "/$path/" == */../* ]]; then
			echo "SOURCE_DIR paths must be relative and stay inside the working directory: $path" >&2
			exit 1
		fi
		[[ -e "$path" ]] || { echo "SOURCE_DIR path does not exist: $path" >&2; exit 1; }
	done
fi
if [[ -z "${IMAGE:-}" && -n "${IMAGE_SOURCE:-}" ]]; then
	echo "IMAGE_SOURCE needs IMAGE: the digest the deploy runs is what Hajnej records" >&2
	exit 1
fi
work="$(mktemp -d)"
trap 'rm -r -- "$work"' EXIT

# HMAC-SHA256 (RFC 2104) of stdin keyed by HAJNEJ_DEPLOY_KEY, in hex. The key reaches only builtins and pipes, never the
# command line of a process the runner's other users could read; openssl dgst -hmac would take it there.
hmac_sha256() {
	# xtrace would log the key's hex and pads, which the runner's log masking does not recognise.
	local -
	set +x
	local key i ipad='' opad='' inner
	key="$(printf '%s' "$HAJNEJ_DEPLOY_KEY" | od -An -v -tx1 | tr -d ' \n')"
	if (( ${#key} > 128 )); then
		key="$(printf '%s' "$HAJNEJ_DEPLOY_KEY" | sha256sum | cut -c1-64)"
	fi
	while (( ${#key} < 128 )); do
		key+='0'
	done
	for (( i = 0; i < 128; i += 2 )); do
		printf -v ipad '%s\\x%02x' "$ipad" $(( 0x${key:i:2} ^ 0x36 ))
		printf -v opad '%s\\x%02x' "$opad" $(( 0x${key:i:2} ^ 0x5c ))
	done
	inner="$( { printf '%b' "$ipad"; cat; } | sha256sum | cut -c1-64)"
	{
		printf '%b' "$opad"
		for (( i = 0; i < 64; i += 2 )); do
			printf '%b' "\\x${inner:i:2}"
		done
	} | sha256sum | cut -c1-64
}

args=(--arg system "$SYSTEM" --arg sha "$SHA")
filter='{system: $system, sha: $sha}'
if [[ -n "${IMAGE:-}" ]]; then
	digest="${IMAGE##*@}"
	[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "IMAGE must be <name>@sha256:<digest>" >&2; exit 1; }
	source="${IMAGE_SOURCE:-registry:$IMAGE}"
	case "$source" in
		docker-archive:?* | oci-archive:?* | oci-dir:?*) ;;
		# A daemon or registry source names the recorded image itself, so its SBOM cannot be another image's.
		"docker:$IMAGE" | "registry:$IMAGE") ;;
		*) echo "IMAGE_SOURCE must be docker-archive:, oci-archive: or oci-dir:<path>, or docker: or registry:\$IMAGE" >&2; exit 1 ;;
	esac
	# The SBOM cataloger also reads an SBOM file the image carries, e.g. one a bundler's build wrote of the npm packages it
	# bundled, which syft cannot see otherwise; syft leaves it out of an image scan by default.
	"$SYFT" scan "$source" -o "cyclonedx-json=$work/image.cdx.json" --select-catalogers +sbom-cataloger
	args+=(--arg digest "$digest" --rawfile image "$work/image.cdx.json")
	filter="$filter + {imageDigest: \$digest, imageSbom: \$image}"
fi
if (( ${#source_paths[@]} > 0 )); then
	scanned="${source_paths[0]}"
	if [[ "$stage_source" == true ]]; then
		scanned="$work/source"
		mkdir "$scanned"
		cp -R --parents -- "${source_paths[@]}" "$scanned/"
	fi
	# .github/fixtures holds inputs of the repository's own CI checks, deliberately vulnerable ones too; they never ship.
	# syft's own JSON also says what it could not read, which the scan does not fail on; by default syft leaves that out for
	# a file it found at least one package in.
	SYFT_UNKNOWNS_REMOVE_WHEN_PACKAGES_DEFINED=false "$SYFT" scan "dir:$scanned" -o "cyclonedx-json=$work/source.cdx.json" \
		-o "syft-json=$work/source.syft.json" --exclude './.github/fixtures/**'
	# It may not keep the deploy from being recorded, whatever it meets, and needs no key.
	env -u HAJNEJ_DEPLOY_KEY timeout 60 bash "$(dirname -- "${BASH_SOURCE[0]}")/check-source.sh" \
		"$scanned" "$work/source.cdx.json" "$work/source.syft.json" ||
		echo 'The package list was not checked against the lockfiles.'
	args+=(--rawfile source "$work/source.cdx.json")
	filter="$filter + {sourceSbom: \$source}"
fi
if [[ -n "${RUNTIME:-}" ]]; then
	args+=(--arg runtime "$RUNTIME")
	filter="$filter + {runtime: \$runtime}"
fi
if [[ -n "${RUN_URL:-}" ]]; then
	args+=(--arg run "$RUN_URL")
	filter="$filter + {runUrl: \$run}"
fi
jq -cn "${args[@]}" "$filter" > "$work/body.json"

# Signs the body with a new timestamp and posts it: sets status to Hajnej's HTTP status and code to curl's exit code.
post() {
	# xtrace would log the signature, valid with this body for 5 minutes; the runner's log masking does not know it.
	local -
	set +x
	local timestamp signature
	timestamp="$(date +%s)"
	signature="$( { printf '%s.' "$timestamp"; cat "$work/body.json"; } | hmac_sha256)"
	code=0
	status="$(curl -sS -o "$work/answer" -D "$work/headers" -w '%{http_code}' --max-time 60 \
		-H 'Content-Type: application/json' \
		-H "X-Hajnej-Timestamp: $timestamp" \
		-H "X-Hajnej-Signature: sha256=$signature" \
		--data-binary "@$work/body.json" \
		"$HAJNEJ_DEPLOY_URL")" || code=$?
}

# Hajnej answers 503 with Retry-After for a few minutes while it deploys, and a deploy may drop connections: both are
# retried until RETRY_SECONDS have passed. Each attempt signs anew, as Hajnej accepts a timestamp only within 5 minutes.
deadline=$(( $(date +%s) + ${RETRY_SECONDS:-300} ))
attempt=1
while :; do
	post
	if (( code == 0 )) && [[ "$status" == 200 ]]; then
		break
	fi
	if (( code != 0 )); then
		# Refused, timed out, TLS handshake, connection or HTTP/2 stream dropped, answer cut short: transient. A wrong URL
		# or host is not.
		case "$code" in
			7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92) why="curl exit $code" delay=10 ;;
			*) exit "$code" ;;
		esac
	elif [[ "$status" == 503 ]]; then
		why="Hajnej answered 503: $(head -c 200 "$work/answer")"
		delay="$(tr -d '\r' < "$work/headers" | awk 'tolower($1) == "retry-after:" { value = $2 } END { print value }')"
		# Retry-After may also be an HTTP date; anything but seconds waits the default. Kept within 1-60 s.
		if [[ "$delay" =~ ^[0-9]{1,6}$ ]]; then
			delay=$(( 10#$delay < 1 ? 1 : 10#$delay > 60 ? 60 : 10#$delay ))
		else
			delay=10
		fi
	else
		echo "Hajnej answered $status: $(head -c 500 "$work/answer")" >&2
		exit 1
	fi
	if (( $(date +%s) + delay > deadline )); then
		echo "$why; gave up after attempt $attempt, as a retry in ${delay}s would pass the retry time" >&2
		exit 1
	fi
	echo "$why; attempt $attempt, retrying in ${delay}s" >&2
	sleep "$delay"
	attempt=$(( attempt + 1 ))
done
echo "recorded $SYSTEM@$SHA in Hajnej"
