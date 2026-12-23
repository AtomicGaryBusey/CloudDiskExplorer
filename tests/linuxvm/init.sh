#!/bin/sh
# PID 1 of the throwaway VM: run the guest program from the job disk (/dev/vdb, a tar), write its results on /dev/vdc
# (a tar too), power off. The root file system is mounted read-only.
export PATH=/usr/local/bin:/usr/sbin:/usr/bin LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs -o size=2500m tmp /tmp; mount -t tmpfs run /run
echo 3 > /proc/sys/kernel/printk
mkdir -p /tmp/job /tmp/out /tmp/t /tmp/s; cd /tmp
tar -x -C /tmp/job -f /dev/vdb
python3 -I /tmp/job/guest.py /tmp/job/job.json /dev/vdc
echo "guest exit $?"
sync; echo o > /proc/sysrq-trigger; sleep 5
