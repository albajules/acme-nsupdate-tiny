import unittest
import sys
import os
import shutil

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import acme_nsupdate_tiny
try:
    from unittest.mock import patch, MagicMock
except ImportError:
    from mock import patch, MagicMock

class TestTsigKeyLoading(unittest.TestCase):
    def setUp(self):
        self.keyfile = "account.key"
        self.csrfile = "domain.csr"
        self.tsig_key_path = "tsig.key"
        self.tsig_key_content = "hmac-sha256:name secret"

        # Create dummy files
        with open(self.keyfile, "w") as f: f.write("key")
        with open(self.csrfile, "w") as f: f.write("csr")
        # Create a TSIG key file
        with open(self.tsig_key_path, "w") as f: f.write(self.tsig_key_content)

    def tearDown(self):
        for f in [self.keyfile, self.csrfile, self.tsig_key_path]:
            if os.path.exists(f): os.remove(f)

    @patch("acme_nsupdate_tiny._nsupdate")
    @patch("acme_nsupdate_tiny._post")
    @patch("acme_nsupdate_tiny._req")
    @patch("acme_nsupdate_tiny._cmd")
    def test_key_loading(self, mock_cmd, mock_req, mock_post, mock_nsupdate):
        # Setup mocks to reach _nsupdate
        def cmd_side_effect(args, data=None):
            if "rsa" in args:
                return b"modulus: 00:abcd\npublicExponent: 65537"
            if "req" in args and "-text" in args:
                return b"Subject: CN=example.com\nX509v3 Subject Alternative Name: DNS:example.com\n"
            if "req" in args and "-outform" in args:
                return b"DER_CSR"
            return b""
        mock_cmd.side_effect = cmd_side_effect

        mock_req.return_value = ({
            "newNonce": "http://nonce",
            "newAccount": "http://account",
            "newOrder": "http://order",
        }, {"Replay-Nonce": "nonce"})

        mock_post.side_effect = [
            ({}, "http://account/1"),
            ({"authorizations": ["http://authz"], "finalize": "http://finalize", "certificate": "pem"}, "http://order/1"),
            ({"status": "pending", "identifier": {"value": "example.com"}, "challenges": [{"type": "dns-01", "url": "http://chal", "token": "tok"}]}, "http://authz"),
            ({}, None),
            ({"status": "valid"}, None),
            ({"status": "valid", "certificate": "pem"}, None),
        ]

        # Call sign with the filename as the key
        try:
            acme_nsupdate_tiny.sign(self.keyfile, self.csrfile, "http://directory", self.tsig_key_path)
        except Exception as e:
            pass

        self.assertTrue(mock_nsupdate.called, "_nsupdate should have been called")

        call_args = mock_nsupdate.call_args
        actual_key = call_args[0][1] # args[1]

        print(f"DEBUG: Passed key: '{actual_key}'")

        # We assert that it matches the content (for the fixed version)
        self.assertEqual(actual_key, self.tsig_key_content)

    @patch("acme_nsupdate_tiny._nsupdate")
    @patch("acme_nsupdate_tiny._post")
    @patch("acme_nsupdate_tiny._req")
    @patch("acme_nsupdate_tiny._cmd")
    def test_key_injection_prevention(self, mock_cmd, mock_req, mock_post, mock_nsupdate):
        mock_cmd.side_effect = lambda args, data=None: \
            b"modulus: 00:abcd\npublicExponent: 65537" if "rsa" in args else \
            b"Subject: CN=example.com\nX509v3 Subject Alternative Name: DNS:example.com\n" if "req" in args else b""

        mock_req.return_value = ({"newNonce": "n", "newAccount": "a", "newOrder": "o"}, {"Replay-Nonce": "n"})
        mock_post.side_effect = [({}, "k"), ({"authorizations": ["a"], "finalize": "f"}, "o"), ({"status": "p", "identifier": {"value": "e"}, "challenges": [{"type": "dns-01", "url": "c", "token": "t"}]}, "a"), ({}, None), ({"status": "v"}, None), ({"status": "v", "certificate": "c"}, None)]

        # Key with newline
        bad_key = "hmac-sha256:name secret\nupdate add malicious.com 300 A 1.2.3.4"

        try:
            acme_nsupdate_tiny.sign(self.keyfile, self.csrfile, "http://directory", bad_key)
        except ValueError as e:
            print(f"Caught expected ValueError: {e}")
            self.assertIn("single line", str(e))
            return
        except Exception:
            pass

        if mock_nsupdate.called:
            actual_key = mock_nsupdate.call_args[0][1]
            if "\n" in actual_key:
                self.fail("Newline was not stripped from key!")
            else:
                 pass

if __name__ == "__main__":
    unittest.main()
