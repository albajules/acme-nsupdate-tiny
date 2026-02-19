import unittest
import sys
import os
import subprocess
import tempfile
from unittest.mock import MagicMock, patch

# Add parent directory to path to import the script
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import acme_nsupdate_tiny

class TestAcmeNsupdateTiny(unittest.TestCase):
    @patch('subprocess.Popen')
    def test_nsupdate_with_key_string(self, mock_popen):
        # Setup mock
        process_mock = MagicMock()
        process_mock.communicate.return_value = (b"", b"")
        process_mock.returncode = 0
        mock_popen.return_value = process_mock

        # Call _nsupdate
        key = "hmac-sha256:name secret"
        acme_nsupdate_tiny._nsupdate("add example.com 1 txt \"token\"", key)

        # Check stdin data
        input_data = process_mock.communicate.call_args[0][0]
        expected_start = b"key hmac-sha256:name secret\n"
        self.assertTrue(input_data.startswith(expected_start))

    @patch('subprocess.Popen')
    def test_nsupdate_command_injection(self, mock_popen):
         # This test demonstrates that injection is now prevented
        process_mock = MagicMock()
        process_mock.communicate.return_value = (b"", b"")
        process_mock.returncode = 0
        mock_popen.return_value = process_mock

        # Malicious key with newline
        key = "name secret\nupdate add malicious.com 300 A 1.2.3.4"

        # Expect ValueError
        with self.assertRaises(ValueError) as cm:
            acme_nsupdate_tiny._nsupdate("add example.com 1 txt \"token\"", key)
        self.assertIn("Key must not contain newlines", str(cm.exception))

    @patch('acme_nsupdate_tiny.sign')
    def test_main_loads_key_from_file(self, mock_sign):
        # Create a temp file with the key
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tf:
            tf.write("hmac-sha256:filekey secret")
            temp_path = tf.name

        try:
            # Call main with the file path
            argv = [
                "--account-key", "account.key",
                "--csr", "domain.csr",
                "--tsig-key", temp_path
            ]
            acme_nsupdate_tiny.main(argv)

            # Verify sign was called with the content of the file
            mock_sign.assert_called_once()
            args, _ = mock_sign.call_args
            # sign signature: sign(keyfile, csrfile, directory_url, nskey=None, emails=None)
            # nskey is the 4th argument (index 3)
            self.assertEqual(args[3], "hmac-sha256:filekey secret")

        finally:
            os.remove(temp_path)

    @patch('acme_nsupdate_tiny.sign')
    def test_main_uses_key_string_if_not_file(self, mock_sign):
        # Call main with a key string that is not a file
        key_string = "hmac-sha256:stringkey secret"
        argv = [
            "--account-key", "account.key",
            "--csr", "domain.csr",
            "--tsig-key", key_string
        ]
        acme_nsupdate_tiny.main(argv)

        # Verify sign was called with the key string
        mock_sign.assert_called_once()
        args, _ = mock_sign.call_args
        self.assertEqual(args[3], key_string)

if __name__ == "__main__":
    unittest.main()
