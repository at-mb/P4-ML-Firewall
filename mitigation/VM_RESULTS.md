# Mitigation test on BMv2

The mitigation code (`mitigation.patch` + `multiclass.patch`) was tested in the P4 tutorials VM on the real BMv2 switch, following `mitigation/VM_TEST.md`. It works: the attacker is detected, a drop rule is installed, and the switch drops its packets.

**Setup:** fresh p4ddle clone at `94d36a1` + `apply_patches.sh` + both patches (applied cleanly). The P4 program compiles, and the 10 unit tests pass. Versions: Python 3.10.14, TensorFlow 2.13.0, p4c 1.2.5.10, simple_switch 1.15.3.

Raw logs and CSVs are in `vm_results.tgz`.

## Change

**`mitigation/run_test.sh`:** the benign trace has 47 frames larger than the 1500-byte MTU. `tcpreplay` can't send them, so they showed up as about 3% benign loss in every mode, even with mitigation off. They are now filtered out before the test (one line after the two `editcap` lines):

```bash
for f in attack benign; do tcpdump -r "$OUT/$f.pcap" -w "$OUT/$f.tmp" 'less 1514' 2>/dev/null && mv "$OUT/$f.tmp" "$OUT/$f.pcap"; done
```

The filter runs before the test loop, so it applies to every mode. All results below were produced with it. With the fix, the `off` baseline loses nothing, as it should.

## Results

**Training:** accuracy 0.994, macro-F1 0.995 on the pipeline's test split. No benign/attack confusion; 5 DNS flows were labelled UDPLag.

**Live** (attack 100 pps, benign 50 pps, 60 s):

| Attack | Mode | Attack blocked | Benign lost | Rules | First rule |
|---|---|---|---|---|---|
| SYN flood | src | 97.1% | 11.8% | 8 | 1.8 s |
| | src5 | 97.7% | 5.0% | 2 | 1.5 s |
| | 5tuple | 0.0% | 0.8% | 2,154 | 1.4 s |
| UDPLag | src | 97.7% | 9.7% | 6 | 1.5 s |
| | src5 | 97.2% | 5.0% | 2 | 1.8 s |
| | 5tuple | 22.7% | 1.8% | 2,307 | 1.4 s |
| DNS* | src | 91.8% | 9.9% | 6 | 1.3 s |
| | src5 | 91.8% | 5.0% | 2 | 1.4 s |
| | 5tuple | 0.0% | 1.9% | 819 | 1.4 s |

`off` lost 0–1 packets in every run. \*The DNS test split is short, so that attack ran about 16 s. WebDDoS was not tested.

The drop counters in the P4 tables match the loss measured at h2 exactly (e.g. SYN flood `src5`: 4,186 attacker packets dropped = 4,286 sent − 100 received). So all loss comes from the installed rules.

## Findings

- **Source rules stop 92–98% of the attack** within about 1.5 s.
- **5-tuple rules don't work against floods:** each flow ends before its rule arrives, so thousands of rules match almost nothing.
- **Source rules also block benign hosts.** Plain `src` loses 9.7–11.8% of benign traffic (5–7 extra rules per run). In the DNS run these were public servers: 4.2.2.4, 8.8.8.8, 172.217.10.34 and 63.241.108.103. The other runs' hosts were not checked.
- **`src5` halves that loss, but always blocks 4.2.2.4** (a public DNS resolver), which accounts for all of its 5.0% loss (170 packets per run). Busy servers have many flows per round, so they still reach the 5-flow threshold.

## Limitations

Tested on the sample pcaps only (single attacker IP). Source rules can block important legitimate servers and don't work against spoofed addresses.

