#!/usr/bin/env bash
set -euo pipefail

base=/data/oneauth
repo=$base/repository.git
repository=tans/oneauth
retry_fetch=$base/retry-fetch
service=oneauth.service
origin=http://127.0.0.1:3494

exec 9>"$base/deploy.lock"
flock 9
touch "$retry_fetch"
rm -f /data/hook/oneauth/inbox/pending

download() {
  curl --fail --silent --show-error --proto '=https' --connect-timeout 5 --max-time 20 "$@"
}

if [[ ! -f $repo/HEAD ]]; then
  install -d -m 0700 "$repo"
  git init --bare --quiet "$repo"
fi

strip_components=0
if timeout -k 2s 12s git -C "$repo" fetch --quiet --no-tags "https://github.com/$repository.git" refs/heads/main; then
  revision=$(git -C "$repo" rev-parse --verify 'FETCH_HEAD^{commit}')
else
  echo 'Git fetch failed. Resolving OneAuth main through the GitHub API.' >&2
  revision=$(download --header 'Cache-Control: no-cache' "https://api.github.com/repos/$repository/git/ref/heads/main" |
    /usr/bin/node -p 'JSON.parse(require("node:fs").readFileSync(0, "utf8")).object.sha')
  strip_components=1
fi
if [[ ! $revision =~ ^[0-9a-f]{40}$ ]]; then
  echo 'GitHub did not return a valid OneAuth commit ID' >&2
  exit 1
fi
release=$base/releases/$revision
previous=$(readlink "$base/current" || true)

is_running() {
  local homepage
  curl --fail --silent --max-time 2 "$origin/health" >/dev/null &&
    homepage=$(curl --fail --silent --max-time 2 "$origin/") &&
    [[ $homepage == *"<code title=\"$1\">"* ]]
}

wait_until_running() {
  for _ in {1..15}; do
    if is_running "$1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

if [[ $previous == "$release" ]] && is_running "$revision"; then
  rm -f "$retry_fetch"
  echo "OneAuth $revision is already running"
  exit 0
fi

scratch=$(mktemp -d "$base/.deploy.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
if [[ ! -d $release ]]; then
  if [[ $strip_components == 0 ]]; then
    git -C "$repo" archive "$revision" > "$scratch/source.tar"
  else
    download "https://codeload.github.com/$repository/tar.gz/$revision" | gzip -dc > "$scratch/source.tar"
    if [[ $(git get-tar-commit-id < "$scratch/source.tar") != "$revision" ]]; then
      echo "GitHub archive does not match OneAuth commit $revision" >&2
      exit 1
    fi
    echo "Downloaded GitHub archive for OneAuth $revision"
  fi
  mkdir "$scratch/release"
  tar -xf "$scratch/source.tar" --strip-components="$strip_components" \
    --no-same-owner --no-same-permissions -C "$scratch/release"
  rm -f "$retry_fetch"
  [[ -f $scratch/release/server.mjs && ! -L $scratch/release/server.mjs ]]
  /usr/bin/node --check "$scratch/release/server.mjs"
  rm -f "$scratch/release/revision.env"
  printf 'ONEAUTH_REVISION=%s\n' "$revision" > "$scratch/release/revision.env"
  mv -T "$scratch/release" "$release"
else
  rm -f "$retry_fetch"
fi

activate() {
  ln -s "$1" "$scratch/current"
  mv -Tf "$scratch/current" "$base/current"
}

activate "$release"
if systemctl restart "$service" && wait_until_running "$revision"; then
  echo "Deployed OneAuth $revision"
  exit 0
fi

echo "OneAuth $revision failed its startup checks" >&2
if [[ -n $previous && $previous != "$release" ]]; then
  activate "$previous"
  systemctl reset-failed "$service"
  if systemctl restart "$service" && wait_until_running "${previous##*/}"; then
    echo "Restored OneAuth ${previous##*/}" >&2
  else
    echo 'Previous OneAuth release also failed its startup checks' >&2
  fi
elif [[ -z $previous ]]; then
  systemctl stop "$service"
  rm -f "$base/current"
fi
exit 1
