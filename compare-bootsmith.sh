#!/usr/bin/env bash
# Run with sudo bash compare-bootsmith.sh [ESP mount point]
set -euo pipefail
umask 077
export LC_ALL=C
esp=${1:-/boot}
live=$esp/EFI/limine
state=$esp/EFI/Bootsmith/.state
backups=$state/backups
if [[ ! -r $backups || ! -x $backups || ! -r $live/limine.conf ]]; then
    echo "Cannot read $backups or $live/limine.conf. Check the ESP path and run with sudo." >&2
    exit 1
fi

out=$(mktemp -d /tmp/bootsmith-compare.XXXXXXXX)
finish_report() {
    if (( EUID == 0 )) && [[ -n ${SUDO_UID:-} && -n ${SUDO_GID:-} ]]; then
        chown -- "$SUDO_UID:$SUDO_GID" "$out/report.txt" "$out"
    fi
    echo "Read with: cat $out/report.txt"
}
trap finish_report EXIT
echo "Report directory: $out"
shopt -s nullglob
failed=0
expects_efi() {
    local dir=${1%/} index=$backups/.order.toml
    # Use Bootsmith's generated index to distinguish a missing image from
    # a plain backup. For unindexed directories, inspect the files present.
    if [[ -f $index ]]; then
        local plain
        plain=$(awk -v section="[generations.${dir##*/}]" '
            /^\[/ { selected = ($0 == section) }
            selected && $1 == "plain" { print $3; exit }
        ' "$index")
        case $plain in
            true) return 1 ;;
            false) return 0 ;;
        esac
    fi
    [[ -f $dir/limine_x64.efi ]]
}
compare() {
    local old=$1 new=$2 rc
    if [[ ! -f $old || ! -f $new ]]; then
        echo "Missing file in comparison: $old vs $new"
        failed=1
        return
    fi
    if cmp -s -- "$old" "$new"; then
        echo "Identical: ${old##*/}"
    else
        echo "Different: ${old##*/}"
        if [[ $old == */limine.conf ]]; then
            diff -u -- "$old" "$new" || { rc=$?; if (( rc != 1 )); then failed=1; fi; }
        else
            cmp -- "$old" "$new" || { rc=$?; if (( rc != 1 )); then failed=1; fi; }
        fi
    fi
}
{
    date -u
    for meta in "$state/rollback.toml" "$backups/.order.toml"; do
        if [[ -f $meta ]]; then
            printf '\n--- %s ---\n' "$meta"
            cat -- "$meta"
        fi
    done
    printf '\n--- SHA-256 ---\n'
    dirs=("$backups"/*/)
    images=()
    enrolled=()
    for i in "${!dirs[@]}"; do
        dir=${dirs[i]}
        if expects_efi "$dir"; then
            enrolled[i]=1
            images+=("${dir}limine_x64.efi")
        fi
    done
    if (( ${#images[@]} )); then images+=("$live/limine_x64.efi"); fi
    sha256sum -- "$live/limine.conf" "$backups"/*/limine.conf "${images[@]}" || failed=1
    if (( ${#dirs[@]} == 0 )); then echo 'No backup directories found.'; fi
    for i in "${!dirs[@]}"; do
        dir=${dirs[i]}
        printf '\n--- %s vs live ---\n' "$dir"
        compare "${dir}limine.conf" "$live/limine.conf"
        if [[ ${enrolled[i]:-} ]]; then
            compare "${dir}limine_x64.efi" "$live/limine_x64.efi"
        fi
    done
} > "$out/report.txt" 2>&1
exit "$failed"
