import unittest
import os
import tempfile
from unittest.mock import patch, MagicMock

import acme_nsupdate_tiny

class TestSecurityFixes(unittest.TestCase):
    @patch('acme_nsupdate_tiny._cmd')
    @patch('acme_nsupdate_tiny._req')
    def test_sign_with_nskey_file(self, mock_req, mock_cmd):
        # We just want to check that it reads the file correctly
        # and doesn't throw a ValueError on newlines if stripped,
        # but fails on _cmd naturally later, so we mock the first few calls.

        # Setup mock returns
        mock_cmd.return_value = b"mocked key out"
        mock_req.return_value = ({"newNonce": "url", "newAccount": "url", "newOrder": "url"}, {"Replay-Nonce": "mock"})

        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("hmac-sha256:keyname secret\n")
            filepath = f.name

        try:
            # Should read the file, strip the newline, and continue.
            # We expect an exception because _cmd mocks aren't fully set up for the rest of sign(),
            # but it shouldn't be the ValueError for newline in nskey.
            with self.assertRaises(Exception) as context:
                acme_nsupdate_tiny.sign("dummy_key", "dummy_csr", "dummy_url", nskey=filepath)

            # If ValueError was raised for newline, it would say "nskey contains newline characters"
            self.assertNotEqual(str(context.exception), "nskey contains newline characters")
        finally:
            os.remove(filepath)

    @patch('acme_nsupdate_tiny._cmd')
    @patch('acme_nsupdate_tiny._req')
    def test_sign_with_newline_in_nskey_string(self, mock_req, mock_cmd):
        with self.assertRaises(ValueError) as context:
            acme_nsupdate_tiny.sign("dummy_key", "dummy_csr", "dummy_url", nskey="hmac-sha256:keyname secret\n")
        self.assertEqual(str(context.exception), "nskey contains newline characters")

if __name__ == '__main__':
    unittest.main()
