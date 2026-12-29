"""Role-based SSID pseudonyms. Calculations always use original SSID values.

Only result keys are pseudonymised. Other-NNN is local to one result file;
it is not a cross-file identifier. This does not anonymise the input dataset.
"""
import ast

PRIV = "wlan.fixed.capabilities.privacy"
SUB = "wlan.fc.subtype"
SSID = "wlan.ssid"
# Observed frame counts of the six previously monitored SSIDs.
# Order preserves the original RF reporting order.
WATCH_COUNTS = {
    "Guest-network": 83008,
    "IoT-light": 22411,
    "Network-printer": 3614,
    "Campus-1": 117898,
    "Campus-2": 84269,
    "Campus-3": 81090,
}
FULL_COUNTS = {
    "Guest-network": 83234,
    "IoT-light": 22411,
    "Network-printer": 3614,
    "Campus-1": 117898,
    "Campus-2": 90139,
    "Campus-3": 81584,
}


def roles_from_sets(train, test):
    train, test = set(train), set(test)
    a, b, shared = train - test, test - train, train & test
    if tuple(map(len, (a, b, shared))) != (1, 1, 1):
        raise ValueError("Expected one train-only, one test-only and one shared SSID")
    return {next(iter(a)): "SSID-A", next(iter(b)): "SSID-B",
            next(iter(shared)): "EvilTwin"}


def target_roles(full):
    labelled = full.loc[full["Label"].notna()]
    if labelled[SSID].isna().any():
        raise ValueError("A labelled record has no SSID in the joined capture")
    return roles_from_sets(labelled.loc[labelled["src"] == "train", SSID],
                           labelled.loc[labelled["src"] == "test", SSID])


def roles_by_count(counts, expected):
    result = {}
    for alias, count in expected.items():
        matches = [str(k) for k, v in counts.items() if v == count]
        if len(matches) != 1 or matches[0] in result:
            raise ValueError(f"{alias}: expected one SSID with {count} frames, found {len(matches)}")
        result[matches[0]] = alias
    return result


def watch_roles(unlabelled):
    return roles_by_count(unlabelled[SSID].value_counts().to_dict(), WATCH_COUNTS)


def complete_roles(names, roles):
    roles = dict(roles)
    for i, name in enumerate(sorted(set(names) - roles.keys()), 1):
        roles[name] = f"Other-{i:03d}"
    if len(set(roles.values())) != len(roles):
        raise ValueError("Non-unique pseudonyms")
    return roles


def redact_v2(r):
    # The original v2 format serialises (Label, SSID) and (SSID, Privacy) tuples.
    def parse(k):
        return ast.literal_eval(k)
    a = {parse(k)[1] for k in r["train"]["label_x_ssid"]}
    b = {parse(k)[1] for k in r["test"]["label_x_ssid"]}
    names = a | b | set(r["full_ssid_top"])
    names |= {parse(k)[0] for k in r["full_ssid_x_privacy_top"]}
    roles = roles_from_sets(a, b)
    roles.update(roles_by_count(r["full_ssid_top"], FULL_COUNTS))
    aliases = complete_roles(names, roles)
    for part in ("train", "test"):
        r[part]["label_x_ssid"] = {
            str((parse(k)[0], aliases[parse(k)[1]])): v
            for k, v in r[part]["label_x_ssid"].items()
        }
    r["full_ssid_top"] = {aliases[k]: v for k, v in r["full_ssid_top"].items()}
    r["full_ssid_x_privacy_top"] = {
        str((aliases[parse(k)[0]], parse(k)[1])): v
        for k, v in r["full_ssid_x_privacy_top"].items()
    }
    return r


def redact_v3(r):
    b = r["B_selection_rule"]
    roles = roles_from_sets(
        {k.rsplit(" | ", 1)[0] for k in b["ssid_x_file"] if k.endswith(" | train")},
        {k.rsplit(" | ", 1)[0] for k in b["ssid_x_file"] if k.endswith(" | test")})
    e = r["E_random_forest"]
    if not isinstance(e, dict) or not e:
        raise ValueError("RF results required for the release audit")
    roles.update(roles_by_count(
        {k: v["n"] for k, v in next(iter(e.values()))["FPR_by_ssid_top12"].items()},
        WATCH_COUNTS))
    # Each entry: (dictionary holding the SSID-bearing keys, number of suffix fields).
    tables = [(b["ssid_x_file"], 1), (b["ssid_of_labeled_outside_targets"], 0),
              (r["C_transmitter_template"]["ssid|privacy|subtype|cap|frame.len|len_minus_ssid"], 5),
              (r["C_transmitter_template"]["radio_measurement_bit"], 2),
              (r["C_transmitter_template"]["phy_and_rate"], 3),
              (r["D_rules"]["open_networks_outside_labeled_files"], 0),
              (r["G_temporal"]["open_vs_encrypted_presence"], 0)]
    tables += [(v["FP_by_ssid_top10"], 0)
               for v in r["D_rules"]["rules_on_full_capture"].values()]
    tables += [(v["FPR_by_ssid_top12"], 0) for v in e.values()]
    def parts(k, n):
        p = k.rsplit(" | ", n) if n else [k]
        if len(p) != n + 1:
            raise ValueError("Unexpected SSID result-key format")
        return p
    aliases = complete_roles({parts(k, n)[0] for table, n in tables for k in table}, roles)
    for table, n in tables:
        items = [(" | ".join([aliases[p[0]], *p[1:]]), v)
                 for k, v in table.items() for p in [parts(k, n)]]
        table.clear()
        table.update(items)
    return r


def redact_rf(r, roles):
    def convert(k):
        return "FPR " + roles[k[4:]] if k.startswith("FPR ") else k
    for v in r["variants"].values():
        v["per_seed"] = [{convert(k): x for k, x in row.items()} for row in v["per_seed"]]
        v["summary"] = {convert(k): x for k, x in v["summary"].items()}
    return r
