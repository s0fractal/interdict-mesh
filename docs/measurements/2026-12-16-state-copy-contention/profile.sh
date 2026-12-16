cd /home/s0fractal.guest/runs/faults; got=0; gots=0
for k in $(seq 90); do
 for q in "9471 ima0" "9472 imb0"; do set -- $q
  P=$(pgrep -f -- "--interface $2" | head -1); [ -n "$P" ] || continue
  L=$(curl -s -m 2 http://127.0.0.1:$1/metrics | awk '$1=="interdict_state_copy_seconds"{print int($2*1000)}'); [ -n "$L" ] || continue
  if [ "$L" -gt 180 ] && [ $got -lt 2 ]; then got=$((got+1)); n=long$got; elif [ "$L" -gt 50 ] && [ "$L" -lt 90 ] && [ $gots -lt 1 ]; then gots=1; n=short; else continue; fi
  C=$(grep -l '^interdict-copy' /proc/$P/task/*/comm | cut -d/ -f5); W=$(grep -l '^interdict-state' /proc/$P/task/*/comm | cut -d/ -f5)
  perf record -q -F 1999 -t $C,$W -o $n.data sleep 8 2>/dev/null
  L2=$(curl -s http://127.0.0.1:$1/metrics | awk '$1=="interdict_state_copy_seconds"{print int($2*1000)}')
  echo "== $n $(date +%T) $1 copy $L..$L2 ms"
  perf report -i $n.data --comm interdict-copy --sort dso,sym --stdio 2>/dev/null | grep -v '^#' | grep -v '^$' | head -14 | cut -c1-140
  perf script -i $n.data -F comm,time,ip,sym,dso 2>/dev/null >$n.txt; wc -l $n.txt
 done
 [ $got -ge 2 ] && [ $gots -ge 1 ] && break; sleep 4
done; echo done got=$got
