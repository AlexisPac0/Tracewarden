#!/bin/bash
# logs.sh SHA PREFIX : state of the jobs of this trial, and their logs once over in /tmp/PREFIX-NAME.log
R=repos/AlexisPac0/tracewarden; id=$(gh api "$R/actions/runs?branch=trial/windows&per_page=30" --jq "[.workflow_runs[]|select(.head_sha==\"$1\")|.id][0]//empty")
gh api $R/actions/runs/$id/jobs --jq '.jobs[]|"\(.id) \(.status) \(.conclusion) \(.name)"' | while read j s c n; do echo "$n $s $c"; [ $s = completed ] || continue; n=$(echo $n | tr -cd 'a-z0-9-'); [ -s /tmp/$2-$n.log ] || gh api $R/actions/jobs/$j/logs 2>/dev/null | sed -E 's/^\xEF\xBB\xBF//; s/^[0-9T:.-]+Z //' | tr -d '\000\r' > /tmp/$2-$n.log; done
