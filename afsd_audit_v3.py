# -*- coding: utf-8 -*-
"""
afsd_audit_v3.py -- audyt uzupelniajacy AFSD (DOI 10.21227/be84-2h35)

Wejscie (w biezacym katalogu): AirForce_Dataset.csv, AirForceTrain.csv, AirForceTest.csv
Wyjscie: afsd_v3.json + skrot na konsoli

Zakres:
  A. kolumny, kolumna indeksu
  B. regula selekcji: czy Train+Test = wszystkie ramki trzech SSID
  C. szablon nadajnika: frame.len - len(SSID), Capability per (SSID, privacy, podtyp)
  D. reguly jednocechowe na pelnym nagraniu: precyzja, czulosc, decyzje na sieciach legalnych
  E. las losowy: Train -> Test oraz Train -> ruch spoza plikow z etykietami
  F. niejednoznacznosc wlan.fc.subtype (brak wlan.fc.type)
  G. struktura czasowa: zmiany etykiety, wspolwystepowanie sieci otwartej i szyfrowanej, kanaly
  H. podzial sieci EvilTwin miedzy Train i Test
"""
import json
import sys

import numpy as np
import pandas as pd

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from ssid_aliases import target_roles, redact_v3
PRIV = "wlan.fixed.capabilities.privacy"
SUB = "wlan.fc.subtype"
R = {}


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


def vc(df, cols, n=None):
    """value_counts -> slownik z kluczami tekstowymi"""
    if len(df) == 0:
        return {}
    s = df.groupby(cols, dropna=False).size().sort_values(ascending=False)
    if n:
        s = s.head(n)
    out = {}
    for k, v in s.items():
        k = k if isinstance(k, tuple) else (k,)
        out[" | ".join(str(i) for i in k)] = int(v)
    return out


def metrics(pred, truth):
    pred = pred.astype(bool)
    tp = int((pred & truth).sum())
    fp = int((pred & ~truth).sum())
    fn = int((~pred & truth).sum())
    tn = int((~pred & ~truth).sum())
    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": round(tp / (tp + fp), 5) if tp + fp else None,
        "recall": round(tp / (tp + fn), 5) if tp + fn else None,
        "FPR": round(fp / (fp + tn), 5) if fp + tn else None,
    }


print("Wczytywanie...")
full = load("AirForce_Dataset.csv")
tr = load("AirForceTrain.csv")
te = load("AirForceTest.csv")
for d in (full, tr, te):
    d["cap"] = d["wlan.fixed.capabilities"].map(cap2int)

# ---------------------------------------------------------------- A
idx_col = [c for c in tr.columns if c.startswith("Unnamed")]
R["A_columns"] = {
    "full": [c for c in full.columns if c != "cap"],
    "train": [c for c in tr.columns if c != "cap"],
    "train_index_column": idx_col,
    "train_index_equals_frame_number":
        bool((tr[idx_col[0]] == tr["frame.number"]).all()) if idx_col else None,
    "n_features_train_without_index_and_label":
        len([c for c in tr.columns if c not in idx_col + ["Label", "cap"]]),
}

# etykiety do pelnego nagrania
tr["src"], te["src"] = "train", "test"
lab = pd.concat([tr[["frame.number", "Label", "src"]], te[["frame.number", "Label", "src"]]])
full = full.merge(lab, on="frame.number", how="left")
roles = target_roles(full)
TARGETS = list(roles)
shared = next(k for k, v in roles.items() if v == "EvilTwin")
full["ssid_len"] = full["wlan.ssid"].map(
    lambda s: len(s.encode("utf-8")) if isinstance(s, str) else np.nan)
full["len_minus_ssid"] = full["frame.len"] - full["ssid_len"]
full["len_minus_rtap"] = full["frame.len"] - full["radiotap.length"]

# ---------------------------------------------------------------- B
labeled = set(full.loc[full["Label"].notna(), "frame.number"])
sel_all = set(full.loc[full["wlan.ssid"].isin(TARGETS), "frame.number"])
sel_priv = set(full.loc[full["wlan.ssid"].isin(TARGETS) & full[PRIV].notna(), "frame.number"])
R["B_selection_rule"] = {
    "labeled_frames": len(labeled),
    "frames_of_3_ssid": len(sel_all),
    "frames_of_3_ssid_with_privacy": len(sel_priv),
    "labeled_equals_3_ssid": labeled == sel_all,
    "labeled_equals_3_ssid_with_privacy": labeled == sel_priv,
    "labeled_not_in_3_ssid": len(labeled - sel_all),
    "3_ssid_not_labeled": len(sel_all - labeled),
    "ssid_x_file": vc(full[full["Label"].notna()], ["wlan.ssid", "src"]),
    "ssid_of_labeled_outside_targets":
        vc(full[full["Label"].notna() & ~full["wlan.ssid"].isin(TARGETS)], ["wlan.ssid"], 10),
}

# ---------------------------------------------------------------- C
tgt = full[full["wlan.ssid"].isin(TARGETS) & full[PRIV].notna()]
R["C_transmitter_template"] = {
    "ssid|privacy|subtype|cap|frame.len|len_minus_ssid":
        vc(tgt, ["wlan.ssid", PRIV, SUB, "cap", "frame.len", "len_minus_ssid"]),
    "radio_measurement_bit": vc(tgt, ["wlan.ssid", PRIV,
                                      "wlan.fixed.capabilities.radio_measurement"]),
    "phy_and_rate": vc(tgt, ["wlan.ssid", PRIV, "wlan_radio.phy", "radiotap.datarate"]),
}

# ---------------------------------------------------------------- D
# Uniwersum: te same typy ramek co w plikach z etykietami (podtyp 5 i 8 z polem Capability)
U = full[full[PRIV].notna() & full[SUB].isin([5, 8])].copy()
truth = (U["Label"] == "Evil_Twin")
L = U[U["Label"].notna()]
Lt = (L["Label"] == "Evil_Twin")
benign = U["Label"].isna()          # zalozenie: ruch spoza trzech SSID jest legalny

rules = {}
rules["privacy==0"] = (U[PRIV] == 0)


def threshold_rule(col):
    et, no = L.loc[Lt, col], L.loc[~Lt, col]
    if et.max() < no.min():
        t = (et.max() + no.min()) / 2
        return (U[col] < t), {"threshold": float(t), "attack_side": "below",
                              "ET_range": [float(et.min()), float(et.max())],
                              "Normal_range": [float(no.min()), float(no.max())]}
    if et.min() > no.max():
        t = (et.min() + no.max()) / 2
        return (U[col] > t), {"threshold": float(t), "attack_side": "above",
                              "ET_range": [float(et.min()), float(et.max())],
                              "Normal_range": [float(no.min()), float(no.max())]}
    return None, {"separable": False,
                  "ET_range": [float(et.min()), float(et.max())],
                  "Normal_range": [float(no.min()), float(no.max())]}


thr_info = {}
for col in ["frame.len", "wlan_radio.duration"]:
    pred, info = threshold_rule(col)
    thr_info[col] = info
    if pred is not None:
        rules[col + " (prog z Train+Test)"] = pred

# regula szablonu: stala (len - SSID) per podtyp oraz Capability klasy ataku
tmpl = {int(s): sorted(set(L.loc[Lt & (L[SUB] == s), "len_minus_ssid"].dropna().astype(int)))
        for s in (5, 8)}
caps_et = sorted(set(L.loc[Lt, "cap"].dropna().astype(int)))
pred_t = pd.Series(False, index=U.index)
for s, vals in tmpl.items():
    pred_t |= (U[SUB] == s) & U["len_minus_ssid"].isin(vals)
rules["szablon (len-SSID + Capability)"] = pred_t & U["cap"].isin(caps_et)

D = {"universe_rows": int(len(U)), "attack_rows": int(truth.sum()),
     "benign_rows_outside_labeled": int(benign.sum()),
     "thresholds": thr_info,
     "template_len_minus_ssid_per_subtype": {str(k): v for k, v in tmpl.items()},
     "template_capabilities_hex": [hex(c) for c in caps_et],
     "rules_on_full_capture": {}, "rules_on_labeled_only": {}}
for name, pred in rules.items():
    D["rules_on_full_capture"][name] = metrics(pred, truth)
    D["rules_on_labeled_only"][name] = metrics(pred[U["Label"].notna()], truth[U["Label"].notna()])
    D["rules_on_full_capture"][name]["FP_by_ssid_top10"] = vc(U[pred & ~truth], ["wlan.ssid"], 10)

# sieci otwarte spoza plikow z etykietami: decyzje kazdej reguly
open_benign = U[benign & (U[PRIV] == 0)]
tab = {}
for ssid, g in open_benign.groupby("wlan.ssid", dropna=False):
    row = {"n": int(len(g)),
           "frame.len_top": vc(g, ["frame.len"], 5),
           "cap_hex": {hex(int(k)): int(v) for k, v in g["cap"].value_counts().head(3).items()}}
    for name, pred in rules.items():
        row["flagged_by: " + name] = round(float(pred.loc[g.index].mean()), 4)
    tab[str(ssid)] = row
D["open_networks_outside_labeled_files"] = dict(
    sorted(tab.items(), key=lambda kv: -kv[1]["n"]))
D["n_open_ssid_outside_labeled_files"] = len(tab)

# niezgodnosc regul (niedookreslenie)
P = pd.DataFrame({k: v.astype(bool) for k, v in rules.items()})
disagree = P.nunique(axis=1) > 1
D["rule_disagreement"] = {
    "on_labeled_files": round(float(disagree[U["Label"].notna()].mean()), 5),
    "on_benign_outside": round(float(disagree[benign].mean()), 5),
    "on_open_benign_outside": round(float(disagree[open_benign.index].mean()), 5)
        if len(open_benign) else None,
}
R["D_rules"] = D

# ---------------------------------------------------------------- E
try:
    from sklearn.ensemble import RandomForestClassifier

    feats_all = ["frame.len", "radiotap.channel.freq", "radiotap.datarate", "wlan.duration",
                 SUB, "wlan_radio.duration", "wlan_radio.channel", "wlan_radio.data_rate",
                 "wlan_radio.phy", PRIV, "wlan.fixed.capabilities.radio_measurement", "cap"]
    shortcut = ["frame.len", "wlan_radio.duration", PRIV,
                "wlan.fixed.capabilities.radio_measurement", "cap"]
    variants = {"V1 wszystkie cechy bez czasu i numeru ramki": feats_all,
                "V2 bez privacy, Capability, frame.len, duration":
                    [f for f in feats_all if f not in shortcut]}
    Utr, Ute, Uben = U[U["src"] == "train"], U[U["src"] == "test"], U[benign]
    E = {}
    for name, fs in variants.items():
        m = RandomForestClassifier(n_estimators=100, random_state=0, n_jobs=-1)
        m.fit(Utr[fs].fillna(-1), Utr["Label"] == "Evil_Twin")
        p_te = m.predict(Ute[fs].fillna(-1))
        p_ben = pd.Series(m.predict(Uben[fs].fillna(-1)), index=Uben.index)
        p_all = pd.Series(m.predict(U[fs].fillna(-1)), index=U.index)
        fpr_ssid = (p_ben.groupby(Uben["wlan.ssid"]).agg(["mean", "size"])
                    .sort_values("size", ascending=False).head(12))
        E[name] = {
            "features": fs,
            "test_file": metrics(pd.Series(p_te, index=Ute.index), Ute["Label"] == "Evil_Twin"),
            "full_capture": metrics(p_all, truth),
            "FPR_on_benign_outside": round(float(p_ben.mean()), 5),
            "FPR_on_open_benign_outside":
                round(float(p_ben.loc[open_benign.index].mean()), 5) if len(open_benign) else None,
            "FPR_by_ssid_top12": {str(k): {"FPR": round(float(v["mean"]), 4), "n": int(v["size"])}
                                  for k, v in fpr_ssid.iterrows()},
            "importances": {f: round(float(i), 4) for f, i in
                            sorted(zip(fs, m.feature_importances_), key=lambda x: -x[1])},
        }
    R["E_random_forest"] = E
except ImportError:
    R["E_random_forest"] = "pominieto: brak scikit-learn (py -m pip install scikit-learn)"

# ---------------------------------------------------------------- F
F = {}
for s, g in full.groupby(SUB):
    F[str(int(s))] = {
        "n": int(len(g)),
        "share_with_ssid": round(float(g["wlan.ssid"].notna().mean()), 4),
        "share_with_capability": round(float(g[PRIV].notna().mean()), 4),
        "len_minus_radiotap_top6": vc(g, ["len_minus_rtap"], 6),
        "phy_top3": vc(g, ["wlan_radio.phy"], 3),
    }
R["F_subtype_ambiguity"] = F

# ---------------------------------------------------------------- G
G = {}
s = tr.sort_values("frame.number")
chg = (s["Label"] != s["Label"].shift())
run = chg.cumsum()
dur = s.groupby(run)["frame.time_epoch"].agg(lambda x: x.max() - x.min())
G["train_label_changes"] = {
    "changes": int(chg.sum() - 1), "transitions": int(len(s) - 1),
    "share": round(float((chg.sum() - 1) / (len(s) - 1)), 4),
    "run_duration_mean_s": round(float(dur.mean()), 3),
    "run_duration_max_s": round(float(dur.max()), 3),
}
pres = {}
tgt = full[full["wlan.ssid"].isin(TARGETS) & full[PRIV].notna()].copy()
tgt["bin"] = (tgt["frame.time_relative"] // 60).astype(int)
for ssid, g in tgt.groupby("wlan.ssid"):
    o = set(g.loc[g[PRIV] == 0, "bin"])
    e = set(g.loc[g[PRIV] == 1, "bin"])
    info = {"minutes_both": len(o & e), "minutes_only_open": len(o - e),
            "minutes_only_encrypted": len(e - o)}
    for pv, lbl in ((0, "open"), (1, "encrypted")):
        gg = g[g[PRIV] == pv]
        if len(gg):
            info[lbl] = {"n": int(len(gg)),
                         "t_first_s": round(float(gg["frame.time_relative"].min()), 1),
                         "t_last_s": round(float(gg["frame.time_relative"].max()), 1),
                         "channels": vc(gg, ["wlan_radio.channel"], 6)}
    pres[ssid] = info
G["open_vs_encrypted_presence"] = pres
G["capture_span_s"] = round(float(full["frame.time_relative"].max()), 1)
R["G_temporal"] = G

# ---------------------------------------------------------------- H
e = full[(full["wlan.ssid"] == shared) & full["Label"].notna()].sort_values("frame.number")
R["H_eviltwin_split"] = {
    "file_x_label": vc(e, ["src", "Label"]),
    "share_train": round(float((e["src"] == "train").mean()), 4),
    "adjacent_frames_in_different_files":
        round(float((e["src"] != e["src"].shift()).iloc[1:].mean()), 4) if len(e) > 1 else None,
    "expected_if_random_split":
        round(float(2 * (e["src"] == "train").mean() * (e["src"] == "test").mean()), 4),
}

# ---------------------------------------------------------------- zapis
R = redact_v3(R)
with open("afsd_v3.json", "w", encoding="utf-8") as f:
    json.dump(R, f, indent=1, ensure_ascii=False,
              default=lambda o: o.item() if hasattr(o, "item") else str(o))

print("\n=== SKROT ===")
print("B. Train+Test = wszystkie ramki 3 SSID:", R["B_selection_rule"]["labeled_equals_3_ssid"],
      "| z polem privacy:", R["B_selection_rule"]["labeled_equals_3_ssid_with_privacy"])
print("C. szablon (len-SSID) per podtyp:", D["template_len_minus_ssid_per_subtype"],
      "| Capability:", D["template_capabilities_hex"])
print("D. reguly na pelnym nagraniu (uniwersum %d ramek, atak %d):" % (len(U), truth.sum()))
for k, v in D["rules_on_full_capture"].items():
    print("   %-40s precyzja=%s czulosc=%s FP=%d" % (k, v["precision"], v["recall"], v["FP"]))
print("   niezgodnosc regul na sieciach otwartych spoza plikow:",
      D["rule_disagreement"]["on_open_benign_outside"])
if isinstance(R["E_random_forest"], dict):
    for k, v in R["E_random_forest"].items():
        print("E. %s: Test prec=%s rec=%s | FPR poza plikami=%s | FPR sieci otwarte=%s" % (
            k, v["test_file"]["precision"], v["test_file"]["recall"],
            v["FPR_on_benign_outside"], v["FPR_on_open_benign_outside"]))
else:
    print("E.", R["E_random_forest"])
print("H. EvilTwin: sasiednie ramki w roznych plikach = %s (losowo: %s)" % (
    R["H_eviltwin_split"]["adjacent_frames_in_different_files"],
    R["H_eviltwin_split"]["expected_if_random_split"]))
print("\nGotowe: afsd_v3.json")
