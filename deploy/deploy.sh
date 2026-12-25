#!/usr/bin/env bash
set -euo pipefail

base=/data/oneauth
repo=$base/repository.git
remote=https://github.com/tans/oneauth.git
service=oneauth.service
origin=http://127.0.0.1:3494

exec 9>"$base/deploy.lock"
flock 9
rm -f /data/hook/oneauth/inbox/pending

if [[ ! -f $repo/HEAD ]]; then
  install -d -m 0700 "$repo"
  git init --bare --quiet "$repo"
fi

for attempt in 1 2 3; do
  if timeout 45s git -C "$repo" fetch --quiet --no-tags "$remote" refs/heads/main; then
    break
  fi
  if [[ $attempt == 3 ]]; then
    echo 'Could not fetch OneAuth main from GitHub' >&2
    exit 1
  fi
  sleep "$attempt"
done
revision=$(git -C "$repo" rev-parse --verify 'FETCH_HEAD^{commit}')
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
  echo "OneAuth $revision is already running"
  exit 0
fi

scratch=$(mktemp -d "$base/.deploy.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
if [[ ! -d $release ]]; then
  mkdir "$scratch/release"
  git -C "$repo" archive "$revision" | tar -x --no-same-owner --no-same-permissions -C "$scratch/release"
  [[ -f $scratch/release/server.mjs && ! -L $scratch/release/server.mjs ]]
  /usr/bin/node --check "$scratch/release/server.mjs"
  rm -f "$scratch/release/revision.env"
  printf 'ONEAUTH_REVISION=%s\n' "$revision" > "$scratch/release/revision.env"
  mv -T "$scratch/release" "$release"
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
