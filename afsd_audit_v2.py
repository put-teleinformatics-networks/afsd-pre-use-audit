#!/usr/bin/env python3
r"""
afsd_audit_v2.py - AFSD: powiazanie AirForceTrain/Test z AirForce_Dataset (bez etykiet) po frame.number,
zeby ustalic: jakie SSID niosa etykiete Evil_Twin, czy Train i Test sie pokrywaja (przeciek),
jak etykieta ma sie do bitu privacy i typu ramki, skad pochodza wiersze Train/Test w nagraniu.
Uruchomienie w katalogu z trzema plikami CSV:  py -3.10 afsd_audit_v2.py
Wynik: afsd_v2.json
"""
import json, pandas as pd
from ssid_aliases import redact_v2
# Nullable strings preserve missing SSIDs across pandas 2.x and 3.x.
# This reproduces the archived top-30 tables without treating a missing value as a network.
tr = pd.read_csv("AirForceTrain.csv", low_memory=False)
te = pd.read_csv("AirForceTest.csv", low_memory=False)
full = pd.read_csv("AirForce_Dataset.csv", low_memory=False,
                   usecols=["frame.number", "frame.time_epoch", "wlan.ssid", "wlan.fc.subtype",
                            "wlan.fixed.capabilities.privacy", "frame.len"])
R = {"rows": {"train": len(tr), "test": len(te), "full": len(full)}}
R["full_frame_number_unique"] = bool(full["frame.number"].is_unique)
R["train_test_frame_number_overlap"] = int(len(set(tr["frame.number"]) & set(te["frame.number"])))
R["train_test_identical_rows"] = int(len(pd.merge(tr.drop(columns=["Unnamed: 0"], errors="ignore"),
                                                   te.drop(columns=["Unnamed: 0"], errors="ignore"), how="inner")))
for name, d in (("train", tr), ("test", te)):
    m = d.merge(full[["frame.number", "frame.time_epoch", "wlan.ssid"]], on="frame.number", how="left", suffixes=("", "_full"))
    same_time = (m["frame.time_epoch"] - m["frame.time_epoch_full"]).abs() < 1e-3
    R[name] = {
        "matched_in_full": int(m["wlan.ssid"].notna().sum() + (m["wlan.ssid"].isna() & m["frame.time_epoch_full"].notna()).sum()),
        "time_consistent_with_full": int(same_time.sum()),
        "frame_number_range_per_label": {l: [int(g.min()), int(g.max())] for l, g in d.groupby("Label")["frame.number"]},
        "label_x_ssid": {str(k): v for k, v in m.groupby(["Label", m["wlan.ssid"].astype("string")]).size().sort_values(ascending=False).head(30).items()},
        "label_x_privacy": {str(k): int(v) for k, v in d.groupby(["Label", "wlan.fixed.capabilities.privacy"]).size().items()},
        "label_x_subtype": {str(k): int(v) for k, v in d.groupby(["Label", "wlan.fc.subtype"]).size().items()},
        "label_x_frame_len": {str(k): int(v) for k, v in d.groupby(["Label", "frame.len"]).size().items()},
        "label_x_capabilities": {str(k): int(v) for k, v in d.groupby(["Label", "wlan.fixed.capabilities"]).size().items()},
    }
R["full_ssid_top"] = full["wlan.ssid"].astype("string").value_counts().head(30).to_dict()
R["full_subtype"] = full["wlan.fc.subtype"].astype(str).value_counts().to_dict()
R["full_ssid_x_privacy_top"] = {str(k): int(v) for k, v in full.groupby([full["wlan.ssid"].astype("string"), "wlan.fixed.capabilities.privacy"]).size().sort_values(ascending=False).head(30).items()}
R["full_time_span_s"] = float(full["frame.time_epoch"].max() - full["frame.time_epoch"].min())
R = redact_v2(R)
with open("afsd_v2.json", "w", encoding="utf-8") as f:
    json.dump(R, f, indent=1, default=str, ensure_ascii=False)
print(json.dumps(R, default=str, ensure_ascii=False)[:1500]); print("Gotowe: afsd_v2.json")
