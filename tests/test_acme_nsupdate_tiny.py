import unittest
import sys
import os
import subprocess
from unittest.mock import patch, MagicMock

# Import the module under test
import acme_nsupdate_tiny

class TestAcmeNsupdateTiny(unittest.TestCase):

    @patch('acme_nsupdate_tiny.subprocess.Popen')
    def test_nsupdate_command_injection(self, mock_popen):
        """Test that _nsupdate prevents command injection via newlines in key."""
        # Setup mock
        process_mock = MagicMock()
        process_mock.communicate.return_value = (b"", b"")
        process_mock.returncode = 0
        mock_popen.return_value = process_mock

        # Malicious key
        malicious_key = "keyname secret\nupdate add evil.com 300 A 6.6.6.6"

        # Expect ValueError due to newline in key
        with self.assertRaises(ValueError) as cm:
            acme_nsupdate_tiny._nsupdate("cmd", malicious_key)
        self.assertEqual(str(cm.exception), "TSIG key must not contain newlines")

    def test_nsupdate_valid_key(self):
        """Test that _nsupdate works with a valid key."""
        with patch('acme_nsupdate_tiny.subprocess.Popen') as mock_popen:
            process_mock = MagicMock()
            process_mock.communicate.return_value = (b"", b"")
            process_mock.returncode = 0
            mock_popen.return_value = process_mock

            valid_key = "hmac-sha256:validkey secret"
            acme_nsupdate_tiny._nsupdate("cmd", valid_key)

            # Verify no error and correct input
            stdin_content = process_mock.communicate.call_args[0][0]
            self.assertIn(b"key hmac-sha256:validkey secret", stdin_content)

class TestCLI(unittest.TestCase):
    def test_tsig_key_file_loading_integration(self):
        """Test that the script can load TSIG key from a file via CLI."""
        # Create temp files
        key_content = "hmac-sha256:testkey secret"
        key_file = "temp_test_key.txt"
        with open(key_file, "w") as f: f.write(key_content + "\n") # with newline to test stripping

        with open("temp_account.key", "w") as f: f.write("dummy")
        with open("temp_domain.csr", "w") as f: f.write("dummy")

        try:
            if hasattr(acme_nsupdate_tiny, 'main'):
                # Test main() directly since it exists
                with patch('acme_nsupdate_tiny.sign') as mock_sign:
                    # Call main with args
                    test_argv = ["--account-key", "temp_account.key", "--csr", "temp_domain.csr", "--tsig-key", key_file]
                    acme_nsupdate_tiny.main(test_argv)

                    # Verify sign was called with the key content, not filename
                    args, _ = mock_sign.call_args
                    # args: (account_key, csr, directory, nskey, emails)
                    self.assertEqual(args[3], key_content) # key should be stripped content
            else:
                self.fail("main() function not found - refactoring required")

        finally:
            if os.path.exists(key_file): os.remove(key_file)
            if os.path.exists("temp_account.key"): os.remove("temp_account.key")
            if os.path.exists("temp_domain.csr"): os.remove("temp_domain.csr")

if __name__ == '__main__':
    unittest.main()
