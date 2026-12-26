import json
import unittest
import qrinspect

class ReviewRegression(unittest.TestCase):
    def test_recognized_secret_host_hidden_by_default(self):
        for value, marker in [
            ("https://token=FIXTURE_ONLY_123.example.test/","fixture_only_123"),
            ("https://ghp_FAKEFIXTURE0123456789ABCDEF.example.test/","fakefixture0123456789abcdef"),
            ("https://token%3DFIXTURE_ONLY_456.example.test/","fixture_only_456")]:
            with self.subTest(value=value):
                result=qrinspect.inspect(value)
                self.assertTrue(result.hidden);self.assertFalse(result.copy_allowed)
                data=result.as_dict()
                self.assertIsNone(data["payload"])
                self.assertNotIn(marker,json.dumps(data).lower())
    def test_unusual_root_host_not_auto_revealed(self):
        self.assertTrue(qrinspect.inspect("https://odd_name.example.test/").hidden)
        self.assertFalse(qrinspect.inspect("https://example.test/").hidden)
