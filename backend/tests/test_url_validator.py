
import socket
import unittest
from unittest.mock import patch

from app.scanner.url_validator import validate_url


# ============================================================
# MOCK DNS RESPONSES
# ============================================================

def fake_public_dns(host, port, **kwargs):
    """Return a simulated public IP address."""
    return [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("93.184.215.14", port),
        )
    ]


def fake_private_dns(host, port, **kwargs):
    """Return a simulated private/loopback IP address."""
    return [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("127.0.0.1", port),
        )
    ]


def fake_mixed_dns(host, port, **kwargs):
    """Return both public and private IP addresses."""
    return [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("93.184.215.14", port),
        ),
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("127.0.0.1", port),
        ),
    ]


# ============================================================
# URL VALIDATOR SECURITY TESTS
# ============================================================

class TestURLValidator(unittest.TestCase):

    # --------------------------------------------------------
    # TEST 1: Public HTTPS URL
    # --------------------------------------------------------

    @patch(
        "app.scanner.url_validator.socket.getaddrinfo",
        side_effect=fake_public_dns,
    )
    def test_public_https(self, mock_dns):
        result = validate_url(
            "https://example.com/"
        )

        self.assertEqual(
            result,
            "https://example.com/",
        )

    # --------------------------------------------------------
    # TEST 2: Missing URL Scheme
    # --------------------------------------------------------

    @patch(
        "app.scanner.url_validator.socket.getaddrinfo",
        side_effect=fake_public_dns,
    )
    def test_missing_scheme(self, mock_dns):
        result = validate_url(
            "example.com"
        )

        self.assertEqual(
            result,
            "https://example.com",
        )

    # --------------------------------------------------------
    # TEST 3: Block Localhost
    # --------------------------------------------------------

    def test_localhost_blocked(self):
        with self.assertRaises(ValueError):
            validate_url(
                "http://localhost"
            )

    # --------------------------------------------------------
    # TEST 4: Block Private IP
    # --------------------------------------------------------

    @patch(
        "app.scanner.url_validator.socket.getaddrinfo",
        side_effect=fake_private_dns,
    )
    def test_private_ip_blocked(self, mock_dns):
        with self.assertRaises(ValueError):
            validate_url(
                "http://127.0.0.1"
            )

    # --------------------------------------------------------
    # TEST 5: Block Invalid Schemes
    # --------------------------------------------------------

    def test_invalid_scheme(self):
        with self.assertRaises(ValueError):
            validate_url(
                "file:///etc/passwd"
            )

    # --------------------------------------------------------
    # TEST 6: Block URL Credentials
    # --------------------------------------------------------

    def test_credentials_blocked(self):
        with self.assertRaises(ValueError):
            validate_url(
                "https://user:pass@example.com"
            )

    # --------------------------------------------------------
    # TEST 7: Block Nonstandard Ports
    # --------------------------------------------------------

    def test_nonstandard_port_blocked(self):
        with self.assertRaises(ValueError):
            validate_url(
                "https://example.com:8080"
            )

    # --------------------------------------------------------
    # TEST 8: DNS Resolution Failure
    # --------------------------------------------------------

    @patch(
        "app.scanner.url_validator.socket.getaddrinfo"
    )
    def test_dns_failure(self, mock_dns):
        mock_dns.side_effect = socket.gaierror()

        with self.assertRaises(ValueError):
            validate_url(
                "https://example.com"
            )

    # --------------------------------------------------------
    # TEST 9: Mixed Public and Private DNS
    # --------------------------------------------------------

    @patch(
        "app.scanner.url_validator.socket.getaddrinfo",
        side_effect=fake_mixed_dns,
    )
    def test_mixed_public_private_dns_blocked(
        self,
        mock_dns,
    ):
        """
        Reject the hostname if any resolved address
        is private or non-public.
        """

        with self.assertRaises(ValueError):
            validate_url(
                "https://example.com"
            )

    # --------------------------------------------------------
    # TEST 10: Empty DNS Response
    # --------------------------------------------------------

    @patch(
        "app.scanner.url_validator.socket.getaddrinfo",
        return_value=[],
    )
    def test_empty_dns_response_blocked(
        self,
        mock_dns,
    ):
        """
        Reject a hostname when DNS returns
        no usable IP addresses.
        """

        with self.assertRaises(ValueError):
            validate_url(
                "https://example.com"
            )


# ============================================================
# RUN TESTS
# ============================================================

if __name__ == "__main__":
    unittest.main()
