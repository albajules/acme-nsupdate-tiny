import unittest
import os
import sys
from unittest.mock import patch, mock_open
import acme_nsupdate_tiny

class TestAcmeNsupdateTiny(unittest.TestCase):
    def test_tsig_key_direct(self):
        """Test passing TSIG key directly"""
        with patch('acme_nsupdate_tiny.sign') as mock_sign:
            acme_nsupdate_tiny.main(['--account-key', 'acc.key', '--csr', 'domain.csr', '--tsig-key', 'hmac-sha256:key secret'])
            mock_sign.assert_called_with('acc.key', 'domain.csr', 'https://acme-staging-v02.api.letsencrypt.org/directory', 'hmac-sha256:key secret', None)

    def test_tsig_key_file(self):
        """Test passing TSIG key as file"""
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp.write('hmac-sha256:filekey secret')
            tmp_path = tmp.name
        try:
            with patch('acme_nsupdate_tiny.sign') as mock_sign:
                acme_nsupdate_tiny.main(['--account-key', 'acc.key', '--csr', 'domain.csr', '--tsig-key', tmp_path])
                mock_sign.assert_called_with('acc.key', 'domain.csr', 'https://acme-staging-v02.api.letsencrypt.org/directory', 'hmac-sha256:filekey secret', None)
        finally:
            os.remove(tmp_path)

    def test_tsig_key_newline_error(self):
        """Test TSIG key with newline raises ValueError"""
        with patch('acme_nsupdate_tiny.sign') as mock_sign:
            with self.assertRaisesRegex(ValueError, "TSIG key must not contain newlines"):
                acme_nsupdate_tiny.main(['--account-key', 'acc.key', '--csr', 'domain.csr', '--tsig-key', 'key\nsecret'])

    def test_tsig_key_file_newline_error(self):
        """Test TSIG key file with newline raises ValueError"""
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
            tmp.write('key\nsecret')
            tmp_path = tmp.name
        try:
            with patch('acme_nsupdate_tiny.sign') as mock_sign:
                with self.assertRaisesRegex(ValueError, "TSIG key must not contain newlines"):
                    acme_nsupdate_tiny.main(['--account-key', 'acc.key', '--csr', 'domain.csr', '--tsig-key', tmp_path])
        finally:
            os.remove(tmp_path)

if __name__ == '__main__':
    unittest.main()
