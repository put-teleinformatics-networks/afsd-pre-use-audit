import sys
import json
import copy
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ssid_aliases import (roles_from_sets, roles_by_count, complete_roles,
                          redact_v2, redact_v3, redact_rf, WATCH_COUNTS)
from run_all import compare

class ReleaseTests(unittest.TestCase):
    def test_roles(self):
        self.assertEqual(roles_from_sets({"private-a", "shared"}, {"private-b", "shared"}),
                         {"private-a":"SSID-A", "private-b":"SSID-B", "shared":"EvilTwin"})
        with self.assertRaises(ValueError):
            roles_from_sets({"a"}, {"b"})
    def test_unique_watch(self):
        self.assertEqual(roles_by_count({"private":10, "other":11},{"guest":10}),
                         {"private":"guest"})
        with self.assertRaises(ValueError):
            roles_by_count({"a":10,"b":10},{"guest":10})
        with self.assertRaises(ValueError):
            roles_by_count({"a":11},{"guest":10})
    def test_alias_uniqueness(self):
        self.assertEqual(complete_roles({"b","a","c"},{"c":"SSID-A"}),
                         {"c":"SSID-A","a":"Other-001","b":"Other-002"})
    def test_archived_reference_keys(self):
        results = Path(__file__).resolve().parents[1] / "results"
        # Confirm the reference outputs have stable, complete role-based keys.
        for name, redact in [("afsd_v2.json", redact_v2), ("afsd_v3.json", redact_v3),
                             ("afsd_rf_seeds.json", lambda r: redact_rf(r, {k:k for k in WATCH_COUNTS}))]:
            r = json.loads((results / name).read_text(encoding="utf-8"))
            self.assertEqual(redact(copy.deepcopy(r)), r)
    def test_missing_ssid_preserved(self):
        import pandas as pd
        s = pd.Series(["network", None]).astype("string")
        self.assertEqual(s.value_counts().to_dict(), {"network": 1})
        self.assertTrue(s.isna().iloc[1])
    def test_compare(self):
        self.assertFalse(list(compare({"a":[1,0.2,None]}, {"a":[1,0.2,None]})))
        for a,b in [(1,True), (1,2), ({"a":1},{}), ([1],[1,2]), (float("nan"),float("nan")), (0.25,0.250001)]:
            self.assertTrue(list(compare(a,b)))

if __name__ == "__main__":
    unittest.main()
