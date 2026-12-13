#!/bin/bash
P=/home/kostas/captures/eval-04.pcap
suricata -r $P -k none -l home20 --set vars.address-groups.HOME_NET="[192.168.56.20]" --set vars.address-groups.EXTERNAL_NET="!\$HOME_NET" > home20/run.txt 2>&1; echo "home20 exit $?" >> status.txt
suricata -r $P -k none -l tuned -s /home/kostas/ptyxiaki/experiments/suricata/local.rules --set vars.address-groups.HOME_NET="[192.168.56.20]" --set vars.address-groups.EXTERNAL_NET="!\$HOME_NET" > tuned/run.txt 2>&1; echo "tuned exit $?" >> status.txt
