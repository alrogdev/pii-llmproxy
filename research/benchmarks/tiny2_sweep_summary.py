import json
import glob

rows = []
for p in sorted(glob.glob("/tmp/tiny2-work/sweep_*.json")):
    r = json.load(open(p))
    t = r["threshold"]["value"]
    b = r["threshold"]["val_best"]
    n = r["result"]["per_type"]["NAME"]
    a = r["result"]["per_type"]["ADDRESS"]
    o = r["result"]["overall"]
    rows.append({
        "cfg": p.split("/")[-1], "thr": t,
        "val_name_f1": b.get("val_name_f1"),
        "val_addr_f1": b.get("val_addr_f1"),
        "val_gold_dropped": b.get("val_gold_dropped"),
        "domain_name_f1": (n["before"]["f1"], n["after"]["f1"]),
        "domain_addr_f1": (a["before"]["f1"], a["after"]["f1"]),
        "domain_overall_f1": (o["before"]["f1"], o["after"]["f1"]),
        "domain_gold_dropped": r["result"]["dropped_gold_count"],
        "latency_p50": r["latency_per_span"]["p50_ms"],
    })
hdr = ("cfg thr val_NAME_f1 val_gold_drop | domain NAME before->after "
       "(gold_drop) | ADDRESS before->after | overall")
print(hdr)
for x in rows:
    print(x["cfg"], x["thr"], x["val_name_f1"], x["val_gold_dropped"], "|",
          x["domain_name_f1"], f"({x['domain_gold_dropped']})", "|",
          x["domain_addr_f1"], "|", x["domain_overall_f1"],
          "| p50", x["latency_p50"])
json.dump(rows, open("/tmp/tiny2-work/sweep_summary.json", "w"),
          ensure_ascii=False, indent=2)
