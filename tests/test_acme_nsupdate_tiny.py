import unittest
import os
import tempfile
from unittest.mock import patch, MagicMock
import acme_nsupdate_tiny

class TestAcmeNsupdateTiny(unittest.TestCase):
    def test_nsupdate_injection(self):
        """Test that _nsupdate raises ValueError if key contains newline."""
        key = "hmac-sha256:key secret\nupdate add malicious.com 300 IN A 1.2.3.4"
        cmd = "add _acme-challenge.example.com. 1 txt \"token\""

        with patch('subprocess.Popen') as mock_popen:
            process_mock = MagicMock()
            process_mock.communicate.return_value = (b"", b"")
            process_mock.returncode = 0
            mock_popen.return_value = process_mock

            try:
                acme_nsupdate_tiny._nsupdate(cmd, key)
            except ValueError as e:
                self.assertIn("newline", str(e))
                return

            # If no exception, verify that injection happened (confirming vulnerability)
            # This helps confirm we are testing the right thing before the fix.
            input_data = process_mock.communicate.call_args[0][0].decode('utf-8')
            if "\nupdate add" in input_data:
                self.fail("Command injection vulnerability present! (Expected failure before fix)")

    def test_key_file_loading(self):
        """Test that main reads key from file if path provided."""
        if not hasattr(acme_nsupdate_tiny, 'main'):
            self.skipTest("main() not implemented yet")

        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tf:
            tf.write("hmac-sha256:filekey secret")
            tf.close()
            try:
                # Mock logging to avoid clutter
                with patch('acme_nsupdate_tiny.sign') as mock_sign, \
                     patch('logging.basicConfig'):
                    mock_sign.return_value = "certificate"
                    acme_nsupdate_tiny.main([
                        "--account-key", "account.key",
                        "--csr", "domain.csr",
                        "--tsig-key", tf.name
                    ])
                    # Check that sign was called with the CONTENT of the file
                    # sign signature: sign(keyfile, csrfile, directory_url, nskey=None, emails=None)
                    # args[3] is nskey
                    args, _ = mock_sign.call_args
                    self.assertEqual(args[3], "hmac-sha256:filekey secret")
            finally:
                os.unlink(tf.name)

    def test_key_string_loading(self):
        """Test that main uses string key directly if not a file."""
        if not hasattr(acme_nsupdate_tiny, 'main'):
            self.skipTest("main() not implemented yet")

        key = "hmac-sha256:stringkey secret"
        with patch('acme_nsupdate_tiny.sign') as mock_sign, \
             patch('logging.basicConfig'):
            mock_sign.return_value = "certificate"
            acme_nsupdate_tiny.main([
                "--account-key", "account.key",
                "--csr", "domain.csr",
                "--tsig-key", key
            ])
            args, _ = mock_sign.call_args
            self.assertEqual(args[3], key)

if __name__ == '__main__':
    unittest.main()
