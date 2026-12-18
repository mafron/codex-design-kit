#!/bin/sh
set -eu
action=${1:?action required}
name=${2:?fresh output name}
case "$name" in ''|*[!a-zA-Z0-9_-]*) exit 2;; esac
shift 2
mkdir -p ../rc7-public
output=$(cd ../rc7-public && pwd)
case "$action" in
  init|issue|recover|audit|revoke|cancel-audit|drill)
    state=${RC7_VOLUME:?Set RC7_VOLUME to the private Docker volume name}
    case "$state" in ''|*[!a-zA-Z0-9_-]*) exit 2;; esac
    docker volume inspect "$state" >/dev/null
    set -- --mount "type=volume,src=$state,dst=/state" cdk32-rc7 "$action" --out "/export/$name" "$@";;
  probe|matrix|trial)
    set -- cdk32-rc7 "$action" --out "/export/$name" "$@";;
  *) exit 2;;
esac
exec docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777 \
  --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add SETUID \
  --cap-add SETGID --cap-add DAC_OVERRIDE --mount "type=bind,src=$output,dst=/export" "$@"
