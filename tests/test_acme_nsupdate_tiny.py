import unittest
import os
import tempfile
import sys
from unittest.mock import patch

# Add parent directory to path to import acme_nsupdate_tiny
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import acme_nsupdate_tiny

class TestAcmeNsupdateTiny(unittest.TestCase):
    def setUp(self):
        self.account_key = "account.key"
        self.csr = "domain.csr"
        self.tsig_key = "hmac-sha256:keyname secret"

    @patch('acme_nsupdate_tiny.sign')
    def test_key_direct(self, mock_sign):
        acme_nsupdate_tiny.main([
            "--account-key", self.account_key,
            "--csr", self.csr,
            "--tsig-key", self.tsig_key
        ])
        mock_sign.assert_called_with(self.account_key, self.csr, acme_nsupdate_tiny.STAGING, self.tsig_key, None)

    @patch('acme_nsupdate_tiny.sign')
    def test_key_file(self, mock_sign):
        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as f:
            f.write(self.tsig_key)
            key_file = f.name

        try:
            acme_nsupdate_tiny.main([
                "--account-key", self.account_key,
                "--csr", self.csr,
                "--tsig-key", key_file
            ])
            mock_sign.assert_called_with(self.account_key, self.csr, acme_nsupdate_tiny.STAGING, self.tsig_key, None)
        finally:
            if os.path.exists(key_file):
                os.remove(key_file)

    @patch('acme_nsupdate_tiny.sign')
    def test_key_newline(self, mock_sign):
        bad_key = "hmac-sha256:keyname secret\nupdate add evil.com"
        with self.assertRaises(ValueError) as cm:
            acme_nsupdate_tiny.main([
                "--account-key", self.account_key,
                "--csr", self.csr,
                "--tsig-key", bad_key
            ])
        self.assertEqual(str(cm.exception), "TSIG key must not contain newlines")

    @patch('acme_nsupdate_tiny.sign')
    def test_key_file_newline(self, mock_sign):
        bad_key = "hmac-sha256:keyname secret\nupdate add evil.com"
        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as f:
            f.write(bad_key)
            key_file = f.name

        try:
            with self.assertRaises(ValueError) as cm:
                acme_nsupdate_tiny.main([
                    "--account-key", self.account_key,
                    "--csr", self.csr,
                    "--tsig-key", key_file
                ])
            self.assertEqual(str(cm.exception), "TSIG key must not contain newlines")
        finally:
            if os.path.exists(key_file):
                os.remove(key_file)

if __name__ == '__main__':
    unittest.main()
