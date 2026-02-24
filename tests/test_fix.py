import unittest
import sys
import os
import subprocess
from unittest.mock import patch, MagicMock

# Add parent directory to path to import acme_nsupdate_tiny
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import acme_nsupdate_tiny

class TestSecurity(unittest.TestCase):
    @patch('subprocess.Popen')
    def test_nsupdate_injection(self, mock_popen):
        # Setup mock process
        process_mock = MagicMock()
        process_mock.communicate.return_value = (b"", b"")
        process_mock.returncode = 0
        mock_popen.return_value = process_mock

        # Test with newline in key - demonstrating vulnerability fix
        key_with_injection = "keyname secret\nupdate add evil.com 300 A 1.2.3.4"
        cmd = "add example.com 300 TXT 'challenge'"

        # Call _nsupdate
        # It should now raise ValueError due to the newline check
        with self.assertRaisesRegex(ValueError, "TSIG key must not contain newlines"):
             acme_nsupdate_tiny._nsupdate(cmd, key_with_injection)

    @patch('subprocess.Popen')
    def test_nsupdate_safe_key(self, mock_popen):
        # Setup mock process
        process_mock = MagicMock()
        process_mock.communicate.return_value = (b"", b"")
        process_mock.returncode = 0
        mock_popen.return_value = process_mock

        key = "hmac-sha256:keyname secret"
        cmd = "add example.com 300 TXT 'challenge'"

        acme_nsupdate_tiny._nsupdate(cmd, key)

        args, _ = process_mock.communicate.call_args
        input_data = args[0].decode('utf-8')

        self.assertIn("key " + key, input_data)
        self.assertNotIn("\nupdate", input_data) # Should not have injection

if __name__ == '__main__':
    unittest.main()
