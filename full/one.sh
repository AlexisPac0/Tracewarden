#!/bin/bash
# one.sh NAME-PART : the log of the last trial for this job, once it is over
R=repos/AlexisPac0/tracewarden; id=$(gh api "$R/actions/runs?branch=trial/windows&per_page=1" --jq '.workflow_runs[0].id'); j=$(gh api $R/actions/runs/$id/jobs --jq ".jobs[]|select(.name|contains(\"$1\"))|.id")
gh api $R/actions/jobs/$j/logs 2>/dev/null | sed -E 's/^\xEF\xBB\xBF//; s/^[0-9T:.-]+Z //' | tr -d '\000\r'
