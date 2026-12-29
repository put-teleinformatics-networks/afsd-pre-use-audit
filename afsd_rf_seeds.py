# -*- coding: utf-8 -*-
"""
afsd_rf_seeds.py -- powtorzenie lasu losowego (Finding 6) na 10 ziarnach.
Wejscie: AirForce_Dataset.csv, AirForceTrain.csv, AirForceTest.csv (biezacy katalog)
Wyjscie: afsd_rf_seeds.json + tabela na konsoli
"""
import json
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SEEDS = list(range(10))
PRIV = "wlan.fixed.capabilities.privacy"
SUB = "wlan.fc.subtype"
from ssid_aliases import watch_roles, redact_rf


def load(path):
    return pd.read_csv(path, low_memory=False, encoding="utf-8",
                       encoding_errors="replace", dtype={"wlan.ssid": str})


def cap2int(x):
    if pd.isna(x):
        return np.nan
    s = str(x).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(float(s))
    except ValueError:
        return np.nan


print("Wczytywanie...")
full, tr, te = load("AirForce_Dataset.csv"), load("AirForceTrain.csv"), load("AirForceTest.csv")
full["cap"] = full["wlan.fixed.capabilities"].map(cap2int)
tr["src"], te["src"] = "train", "test"
lab = pd.concat([tr[["frame.number", "Label", "src"]], te[["frame.number", "Label", "src"]]])
full = full.merge(lab, on="frame.number", how="left")

U = full[full[PRIV].notna() & full[SUB].isin([5, 8])]
truth = (U["Label"] == "Evil_Twin")
Utr, Ute, Uben = U[U["src"] == "train"], U[U["src"] == "test"], U[U["Label"].isna()]
roles = watch_roles(Uben)
WATCH = list(roles)

feats_all = ["frame.len", "radiotap.channel.freq", "radiotap.datarate", "wlan.duration", SUB,
             "wlan_radio.duration", "wlan_radio.channel", "wlan_radio.data_rate",
             "wlan_radio.phy", PRIV, "wlan.fixed.capabilities.radio_measurement", "cap"]
shortcut = ["frame.len", "wlan_radio.duration", PRIV,
            "wlan.fixed.capabilities.radio_measurement", "cap"]
variants = {"V1_all_12_features": feats_all,
            "V2_without_5_separating_fields": [f for f in feats_all if f not in shortcut]}


def pr(pred, t):
    tp, fp, fn = (pred & t).sum(), (pred & ~t).sum(), (~pred & t).sum()
    return (tp / (tp + fp) if tp + fp else np.nan, tp / (tp + fn) if tp + fn else np.nan)


R = {"seeds": SEEDS, "n_estimators": 100, "variants": {}}
for name, fs in variants.items():
    rows = []
    for seed in SEEDS:
        m = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)
        m.fit(Utr[fs].fillna(-1), Utr["Label"] == "Evil_Twin")
        p_te = pd.Series(m.predict(Ute[fs].fillna(-1)), index=Ute.index).astype(bool)
        p_all = pd.Series(m.predict(U[fs].fillna(-1)), index=U.index).astype(bool)
        p_ben = p_all.loc[Uben.index]
        tp_, tr_ = pr(p_te, Ute["Label"] == "Evil_Twin")
        fp_, fr_ = pr(p_all, truth)
        row = {"seed": seed, "test_precision": tp_, "test_recall": tr_,
               "full_precision": fp_, "full_recall": fr_,
               "FPR_unlabelled": float(p_ben.mean())}
        for s in WATCH:
            g = p_ben[Uben["wlan.ssid"] == s]
            row["FPR " + s] = float(g.mean()) if len(g) else np.nan
        rows.append(row)
        print("  %s seed %d gotowe" % (name, seed))
    df = pd.DataFrame(rows).set_index("seed")
    summ = df.agg(["mean", "std", "min", "max"]).T
    R["variants"][name] = {"features": fs,
                           "per_seed": json.loads(df.reset_index().to_json(orient="records")),
                           "summary": json.loads(summ.to_json(orient="index"))}
    print("\n=== %s (10 ziaren) ===" % name)
    print(summ.rename(index=lambda k: "FPR " + roles[k[4:]] if k.startswith("FPR ") else k).round(4).to_string())
    print()

R = redact_rf(R, roles)
with open("afsd_rf_seeds.json", "w", encoding="utf-8") as f:
    json.dump(R, f, indent=1, ensure_ascii=False)
print("Gotowe: afsd_rf_seeds.json")
