#!/bin/bash
# wait.sh SHA [secs] : waits for the jobs, writes /tmp/full-JOB.log
R=repos/AlexisPac0/tracewarden; end=$((SECONDS+${2:-540}))
while [ $SECONDS -lt $end ]; do id=$(gh api "$R/actions/runs?branch=trial/windows&per_page=10" --jq "[.workflow_runs[]|select(.head_sha==\"$1\")|.id][0]//empty"); [ -n "$id" ] && break; sleep 4; done
while [ $SECONDS -lt $end ]; do s=$(gh api $R/actions/runs/$id/jobs --jq '[.jobs[]|.name+"="+.status+"/"+(.conclusion//"")]|join(" ")'); [[ $s == *in_progress* || $s == *queued* ]] || break; sleep 8; done
echo "run $id: $s"; gh api $R/actions/runs/$id/jobs --jq '.jobs[]|.name as $n|.steps[]|select(.status=="in_progress")|"\($n): \(.name) since \(.started_at)"'
gh api $R/actions/runs/$id/jobs --jq '.jobs[]|select(.status=="completed")|"\(.id) \(.name)"' | while read j n; do n=$(echo $n | tr -cd 'a-z0-9-'); gh api $R/actions/jobs/$j/logs 2>/dev/null | sed -E 's/^\xEF\xBB\xBF//; s/^[0-9T:.-]+Z //' | tr -d '\000' > /tmp/full-$n.log; wc -l /tmp/full-$n.log; done
