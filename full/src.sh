#!/bin/bash
# src.sh SHA yml : runs a trial on the sources of that commit
cd /home/claude/work/tw; set -e
tmp=$(mktemp -d); export GIT_INDEX_FILE=$tmp/index; git read-tree $1
for f in $(git ls-files .github/workflows); do git update-index --force-remove $f; done
git update-index --add --cacheinfo 100644,$(git hash-object -w ../full/$2),.github/workflows/trial.yml
c=$(git commit-tree $(git write-tree) -p origin/main -m "ci: trial of the sources"); unset GIT_INDEX_FILE
git push -q -f origin $c:refs/heads/trial/windows 2>/dev/null; echo $c
