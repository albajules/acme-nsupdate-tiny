import sys
import os
import unittest
from unittest.mock import MagicMock, patch, mock_open

# Append root dir to sys.path to import acme_nsupdate_tiny
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import acme_nsupdate_tiny

class TestSecurityFixes(unittest.TestCase):
    def setUp(self):
        # Prevent actual print
        self.patcher = patch('builtins.print')
        self.mock_print = self.patcher.start()

        # Mock sign function to avoid network and openssl calls
        self.patcher_sign = patch('acme_nsupdate_tiny.sign')
        self.mock_sign = self.patcher_sign.start()

        # Mock subprocess for _nsupdate calls in other tests
        self.patcher_popen = patch('acme_nsupdate_tiny.subprocess.Popen')
        self.mock_popen = self.patcher_popen.start()
        self.mock_popen.return_value.communicate.return_value = (b"", b"")
        self.mock_popen.return_value.returncode = 0

    def tearDown(self):
        self.patcher.stop()
        self.patcher_sign.stop()
        self.patcher_popen.stop()

    def test_newline_injection_rejection(self):
        """Test that _nsupdate rejects keys with newlines."""
        key_with_newline = "hmac-sha256:key\ncommand"

        # Test _nsupdate directly because main calls sign which we mocked
        with self.assertRaises(ValueError) as cm:
            acme_nsupdate_tiny._nsupdate("cmd", key_with_newline)

        self.assertEqual(str(cm.exception), "TSIG key must not contain newlines")

    def test_file_based_key_loading(self):
        """Test that key is loaded from file if it exists."""
        fake_key_content = "hmac-sha256:keyname secret"
        fake_key_file = "mykey.txt"

        # Mock os.path.exists to return True for our fake file
        # Mock open to return our fake content
        with patch('os.path.exists') as mock_exists, \
             patch('builtins.open', mock_open(read_data=fake_key_content)) as mock_file:

            mock_exists.side_effect = lambda p: p == fake_key_file

            args = ["--account-key", "account.key", "--csr", "domain.csr", "--tsig-key", fake_key_file]
            acme_nsupdate_tiny.main(args)

            # Verify sign was called with the content of the file (stripped)
            self.mock_sign.assert_called_with(
                "account.key",
                "domain.csr",
                "https://acme-staging-v02.api.letsencrypt.org/directory", # Default is staging
                fake_key_content, # Should be the content read from file
                None
            )

    def test_direct_key_usage(self):
        """Test that key string is used if it's not a file."""
        key_string = "hmac-sha256:keyname secret"

        with patch('os.path.exists') as mock_exists:
            mock_exists.return_value = False

            args = ["--account-key", "account.key", "--csr", "domain.csr", "--tsig-key", key_string]
            acme_nsupdate_tiny.main(args)

            self.mock_sign.assert_called_with(
                "account.key",
                "domain.csr",
                "https://acme-staging-v02.api.letsencrypt.org/directory",
                key_string,
                None
            )

if __name__ == '__main__':
    unittest.main()
