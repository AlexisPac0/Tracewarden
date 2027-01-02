#!/bin/bash
# go-src.sh YML FOLDER : a trial that builds the working tree, with the files of ../FOLDER beside it
cd /home/claude/work/tw; set -e
tmp=$(mktemp -d); export GIT_INDEX_FILE=$tmp/index; git read-tree HEAD; git add -A
for f in $(git ls-files .github/workflows); do git update-index --force-remove $f; done
add(){ git update-index --add --cacheinfo 100644,$(git hash-object -w $1),$2; }
add ../$2/$1 .github/workflows/trial.yml; for f in $(ls ../$2); do [ -f ../$2/$f ] && add ../$2/$f trial-files/$f; done
c=$(git commit-tree $(git write-tree) -p origin/main -m "ci: trial of the working tree"); unset GIT_INDEX_FILE
git push -q -f origin $c:refs/heads/trial/windows 2>/dev/null; echo $c
