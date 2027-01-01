#!/usr/bin/env bash
# Warns when the source SBOM holds fewer packages than the lockfiles it was made of: syft leaves out what it cannot read
# of a lockfile, up to the whole of it, and its scan still succeeds. Says it in one GitHub annotation with the lockfiles'
# paths and counts, never their contents. It changes nothing: record.sh sends the SBOM as it is, whatever happens here.
#   check-source.sh <the scanned directory> <its SBOM in CycloneDX JSON> <the same scan in syft's JSON>
# What a trace, jq or awk would print may hold a lockfile's contents.
set +x
exec 2> /dev/null
set -uo pipefail

directory="${1%/}" sbom="$2" scan="$3"
problems=()

# Packages with a version, by the file they were found in, as paths from the scanned directory (/apps/web/yarn.lock).
declare -A listed=()
while IFS=$'\t' read -r count path; do
	listed[$path]="$count"
done < <(jq -r '
	[.components[]? | select(.purl != null) | "\(.name)@\(.version)" as $package
		| .properties[]? | select(.name | startswith("syft:location:") and endswith(":path")) | {path: .value, $package}]
	| group_by(.path)[] | [(map(.package) | unique | length), .[0].path] | @tsv' "$sbom")

# Each prints how many packages syft must list of the lockfile on its stdin, or fewer where it may leave out development
# packages that the lockfile does not tell from the others; nothing when the lockfile cannot be read.
pnpm_packages() {
	# The keys of `packages:` in each document; before lockfile version 9 one marked `dev: true` is left out of the SBOM.
	awk '
		function flush() { if (key != "" && !dev) seen[key] = 1; key = ""; dev = 0 }
		{ sub(/\r$/, "") }
		/^[^ ]/ { flush(); inside = /^packages:/; next }
		inside && /^  [^ ]/ {
			flush()
			key = $0
			sub(/^  /, "", key); sub(/:( \{.*\})?$/, "", key); gsub(/\047|"/, "", key)
			sub(/\(.*$/, "", key); sub(/_[^\/]*$/, "", key)
			next
		}
		inside && /^    dev: true$/ { dev = 1 }
		END { flush(); for (key in seen) count++; print count + 0 }'
}
npm_packages() {
	jq '
		def installed: to_entries[] | select(.value.dev != true) | "\(.key)@\(.value.version)", (.value.dependencies // {} | installed);
		[if .packages then .packages | to_entries[] | select(.key != "" and .value.dev != true and .value.link != true)
			| "\(.value.name // (.key | split("node_modules/") | last))@\(.value.version)"
		else .dependencies // {} | installed end] | unique | length'
}
# syft tells yarn development packages by the package.json beside the lockfile: then only the direct ones are certain.
yarn_packages() {
	local manifest="$1/package.json" names
	names="$(awk '/^[^ #].*:\r?$/ && !/^__metadata:/ && !/@workspace:/ { gsub(/"/, ""); print substr($0, 1, 1) substr($0, 2, index(substr($0, 2), "@") - 1) }' | sort -u)"
	if [[ -f "$manifest" ]] && jq -e '.devDependencies // {} | length > 0' "$manifest" > /dev/null; then
		jq -r '.dependencies // {} | keys[]' "$manifest" | sort -u | comm -12 - <(printf '%s\n' "$names") | wc -l
	else
		printf '%s' "$names" | grep -c .
	fi
}
# bun.lock is JSON with trailing commas. It marks no development packages, so only the direct ones are certain.
bun_packages() {
	tr -d '\n' | sed -E 's/,([[:space:]]*[]}])/\1/g' | jq '
		.packages as $packages | [.workspaces[].dependencies // {} | keys[]] | unique
		| map(select($packages[.][0]? // "" | . != "" and (test("@(root|workspace|link|file):") | not))) | length'
}

while IFS= read -r -d '' file; do
	path="${file#"$directory"}"
	beside="${file%/*}"
	expected=''
	case "${file##*/}" in
		pnpm-lock.yaml) expected="$(pnpm_packages < "$file")" ;;
		package-lock.json) expected="$(npm_packages < "$file")" ;;
		yarn.lock) expected="$(yarn_packages "$beside" < "$file")" ;;
		bun.lock) expected="$(bun_packages < "$file")" ;;
		bun.lockb) [[ -e "$beside/bun.lock" ]] || problems+=("$path: syft does not read this format") ;;
		npm-shrinkwrap.json) [[ -e "$beside/package-lock.json" ]] || problems+=("$path: syft does not read this format") ;;
	esac
	expected="${expected//[[:space:]]/}"
	# Half: the counts differ a little where syft reads an entry another way.
	if [[ "$expected" =~ ^[0-9]{1,9}$ ]] && (( ${listed[$path]:-0} * 2 < expected )); then
		problems+=("$path: at least $expected packages, ${listed[$path]:-0} in the SBOM")
	fi
done < <(find "$directory/" \( -name node_modules -o -name .git -o -path "$directory/.github/fixtures" \) -prune -o -type f \
	\( -name pnpm-lock.yaml -o -name package-lock.json -o -name yarn.lock -o -name bun.lock -o -name bun.lockb -o -name npm-shrinkwrap.json \) -print0)

# What syft could not parse. "unable to determine packages" alone is a lockfile of development packages only.
while IFS= read -r path; do
	[[ " ${problems[*]-}" == *" $path: "* ]] || problems+=("$path: syft could not read all of it")
done < <(jq -r '
	.files[]? | select(.location.path | split("/") | last | test("lock|^go\\.mod$|^requirements.*\\.txt$"; "i"))
	| select(any(.unknowns[]?; (endswith(": unable to determine packages") or startswith("unknowns-labeler:")) | not)) | .location.path' "$scan")

(( ${#problems[@]} > 0 )) || exit 0
message="$(printf '%s; ' "${problems[@]:0:5}")"
message="Hajnej gets an incomplete package list of this deploy, so it may miss vulnerabilities. ${message%; }"
if (( ${#problems[@]} > 5 )); then
	message+="; and $(( ${#problems[@]} - 5 )) more"
fi
message="${message//'%'/%25}"
message="${message//$'\r'/%0D}"
message="${message//$'\n'/%0A}"
echo "::warning title=Incomplete package list::$message"
