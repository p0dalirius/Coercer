#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File name          : list.py


def action_list(available_methods):
    header = ("Method", "Protocol", "Pipe", "Transport")
    rows = []
    for method_type in available_methods.keys():
        for category in sorted(available_methods[method_type].keys()):
            for method in sorted(available_methods[method_type][category].keys()):
                instance = available_methods[method_type][category][method]["class"]
                name = instance.function["name"]
                protocol = instance.protocol["shortname"]
                for access_method in instance.access.get("ncan_np", []):
                    rows.append((name, protocol, access_method["namedpipe"], "msrpc"))
                if instance.access.get("ncacn_ip_tcp"):
                    rows.append((name, protocol, "-", "dcerpc"))

    widths = [max(len(row[i]) for row in [header] + rows) for i in range(len(header))]
    line = "  ".join("%%-%ds" % w for w in widths)
    print(line % header)
    print(line % tuple("-" * w for w in widths))
    for row in rows:
        print(line % row)
