from collections import defaultdict

port_scan_data = defaultdict(list)
syn_data = defaultdict(list)
ssh_data = defaultdict(list)

alerted = {
    "port_scan": {},
    "syn": {},
    "ssh": {}
}
