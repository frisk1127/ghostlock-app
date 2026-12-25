#!/system/bin/sh
cd /data/data/com.termux/files/home || exit 1
for d in 34 20 38 3c 40 1c 44 18 48 14 4c 10 50 54 58 5c 60; do
  rm -f go_$d.log
  ./ghost318_overlay $d > go_$d.log 2>&1 &
  sleep 0.4
  if grep -q "GADGET FIRED" go_$d.log 2>/dev/null; then
    echo "FOUND $d"
    exit 0
  fi
done
echo BATCH_DONE
