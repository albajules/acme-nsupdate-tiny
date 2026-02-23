import sys
import os
import unittest
import tempfile
try:
    from unittest.mock import patch, MagicMock
except ImportError:
    try:
        from mock import patch, MagicMock
    except ImportError:
        pass

# Add repo root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import acme_nsupdate_tiny

class TestFix(unittest.TestCase):
    @patch('acme_nsupdate_tiny.subprocess.Popen')
    def test_injection_prevention(self, mock_popen):
        # Setup mock
        process_mock = MagicMock()
        process_mock.communicate.return_value = (b"", b"")
        process_mock.returncode = 0
        mock_popen.return_value = process_mock

        # Malicious key with newline
        malicious_key = "keyname secret\nupdate add evil.com 300 A 1.2.3.4"
        cmd = "add _acme-challenge.example.com. 1 txt \"record\""

        # Verify ValueError is raised
        with self.assertRaises(ValueError) as cm:
            acme_nsupdate_tiny._nsupdate(cmd, malicious_key)
        self.assertIn("TSIG key must not contain newlines", str(cm.exception))

    @patch('acme_nsupdate_tiny.sign')
    def test_key_file_loading(self, mock_sign):
        # Create a temp file with the key
        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as tf:
            tf.write("hmac-sha256:keyname secret")
            tf_name = tf.name

        try:
            # Arguments
            test_argv = [
                "--account-key", "account.key",
                "--csr", "domain.csr",
                "--tsig-key", tf_name
            ]

            # Run main
            acme_nsupdate_tiny.main(test_argv)

            # Verify sign was called with the content of the file
            mock_sign.assert_called_once()
            args, _ = mock_sign.call_args
            # sign signature: sign(keyfile, csrfile, directory_url, nskey=None, emails=None)
            # nskey is the 4th argument (index 3)
            self.assertEqual(args[3], "hmac-sha256:keyname secret")

        finally:
            if os.path.exists(tf_name):
                os.remove(tf_name)

    @patch('acme_nsupdate_tiny.sign')
    def test_key_direct_loading(self, mock_sign):
        # Test backward compatibility (passing string directly)
        key_str = "hmac-sha256:keyname secret"

        test_argv = [
            "--account-key", "account.key",
            "--csr", "domain.csr",
            "--tsig-key", key_str
        ]

        acme_nsupdate_tiny.main(test_argv)

        mock_sign.assert_called_once()
        args, _ = mock_sign.call_args
        self.assertEqual(args[3], key_str)

if __name__ == '__main__':
    unittest.main()
