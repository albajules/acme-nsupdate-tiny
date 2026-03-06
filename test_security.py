import unittest
from acme_nsupdate_tiny import sign

class TestAcmeNsupdateTinySecurity(unittest.TestCase):
    def test_nskey_newline_injection(self):
        # We attempt to run the sign function with an invalid nskey
        # It should raise a ValueError early before doing any openssl requests or network calls.
        malicious_nskey = "hmac-sha256:keyname secret\nupdate add malicious.com 300 A 1.2.3.4"
        with self.assertRaises(ValueError) as context:
            sign("dummy_keyfile", "dummy_csrfile", "dummy_url", nskey=malicious_nskey)

        self.assertIn("Security violation", str(context.exception))

if __name__ == '__main__':
    unittest.main()
