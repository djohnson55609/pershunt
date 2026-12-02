import unittest

from finding import Finding, Section


class FindingTests(unittest.TestCase):
    def test_defaults_are_independent(self):
        a = Finding(location="l", source="s", name="a")
        b = Finding(location="l", source="s", name="b")
        a.flags.append("x")
        self.assertIsNot(a.flags, b.flags)
        self.assertEqual(b.flags, [])

    def test_to_dict_round_trip(self):
        d = Finding(location="l", source="s", name="x").to_dict()
        self.assertEqual(d["name"], "x")
        self.assertEqual(d["flags"], [])
        self.assertIsNone(d["program"])


class SectionTests(unittest.TestCase):
    def test_section_to_dict_includes_findings(self):
        f = Finding(location="l", source="s", name="x")
        d = Section(key="k", title="T", explanation="E", findings=[f]).to_dict()
        self.assertEqual(d["key"], "k")
        self.assertEqual(d["skipped"], "")
        self.assertEqual(d["findings"][0]["name"], "x")


if __name__ == "__main__":
    unittest.main()
