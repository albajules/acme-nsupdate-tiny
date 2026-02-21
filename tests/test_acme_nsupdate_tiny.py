import unittest
from unittest.mock import patch, MagicMock
import sys
import os
import tempfile

# Add parent directory to path to import acme_nsupdate_tiny
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import acme_nsupdate_tiny

class TestSecurityFixes(unittest.TestCase):
    @patch('acme_nsupdate_tiny.sign')
    def test_newline_injection_rejection(self, mock_sign):
        """Test that keys with newlines are rejected."""
        test_args = ['--account-key', 'account.key', '--csr', 'domain.csr', '--tsig-key', 'key\ncmd']

        # Check if main exists (it will after refactoring)
        if hasattr(acme_nsupdate_tiny, 'main'):
            with self.assertRaises(ValueError) as cm:
                acme_nsupdate_tiny.main(test_args)
            self.assertIn("TSIG key must not contain newlines", str(cm.exception))
        else:
            self.fail("acme_nsupdate_tiny.main not found")

    @patch('acme_nsupdate_tiny.sign')
    def test_file_key_loading(self, mock_sign):
        """Test that keys are loaded from file."""
        if not hasattr(acme_nsupdate_tiny, 'main'):
            self.fail("acme_nsupdate_tiny.main not found")

        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as tmp:
            tmp.write("hmac-sha256:key secret")
            tmp.flush()
            tmp_path = tmp.name

        try:
            test_args = ['--account-key', 'account.key', '--csr', 'domain.csr', '--tsig-key', tmp_path]
            acme_nsupdate_tiny.main(test_args)

            # Check if sign was called with the content of the file
            mock_sign.assert_called_once()
            args, _ = mock_sign.call_args
            # sign(keyfile, csrfile, directory_url, nskey, emails)
            # nskey is 4th argument (index 3)
            self.assertEqual(args[3], "hmac-sha256:key secret")
        finally:
            os.remove(tmp_path)

if __name__ == '__main__':
    unittest.main()
