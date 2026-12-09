
import unittest

from app.services.network_scanning import (
    parse_nmap_xml,
    run_nmap_scan
)


SAMPLE_XML = """
<nmaprun>
    <host>
        <address addr="2001:db8::1" addrtype="ipv6"/>
        <address addr="192.0.2.10" addrtype="ipv4"/>

        <hostnames>
            <hostname name="web.example.test" type="user"/>
            <hostname name="api.example.test" type="user"/>
        </hostnames>

        <ports>
            <port protocol="tcp" portid="80">
                <state state="open"/>
                <service name="http" product="nginx"
                         version="1.24.0" method="probed" conf="10">
                    <cpe>cpe:/a:nginx:nginx:1.24.0</cpe>
                </service>
            </port>

            <port protocol="tcp" portid="443">
                <state state="open"/>
                <service name="https" product="nginx"
                         version="1.24.0" method="probed"/>
            </port>
        </ports>
    </host>

    <host>
        <address addr="192.0.2.20" addrtype="ipv4"/>

        <hostnames>
            <hostname name="mail.example.test" type="user"/>
        </hostnames>

        <ports>
            <port protocol="tcp" portid="25">
                <state state="open"/>
                <service name="smtp"/>
            </port>
        </ports>
    </host>
</nmaprun>
"""


class TestNmapParser(unittest.TestCase):

    def test_multiple_hosts(self):
        results = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(len(results), 2)

    def test_ipv4_preference(self):
        results = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(
            results[0]["ip_address"],
            "192.0.2.10"
        )

    def test_multiple_hostnames(self):
        results = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(
            len(results[0]["hostnames"]),
            2
        )

    def test_multiple_ports(self):
        results = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(
            len(results[0]["ports"]),
            2
        )

    def test_service_version(self):
        results = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(
            results[0]["ports"][0]["version"],
            "1.24.0"
        )

    def test_cpe_extraction(self):
        results = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(
            results[0]["ports"][0]["cpe"],
            ["cpe:/a:nginx:nginx:1.24.0"]
        )

    def test_confidence_extraction(self):
        results = parse_nmap_xml(SAMPLE_XML)
        self.assertEqual(
            results[0]["ports"][0]["confidence"],
            "10"
        )

    def test_invalid_xml(self):
        with self.assertRaises(ValueError):
            parse_nmap_xml("<nmaprun><host></nmaprun>")

    def test_invalid_xml_root(self):
        with self.assertRaises(ValueError):
            parse_nmap_xml("<invalid></invalid>")


class TestNmapValidation(unittest.TestCase):

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            run_nmap_scan("127.0.0.1", 70000)

    def test_zero_port(self):
        with self.assertRaises(ValueError):
            run_nmap_scan("127.0.0.1", 0)

    def test_non_integer_port(self):
        with self.assertRaises(ValueError):
            run_nmap_scan("127.0.0.1", "8080")

    def test_external_target_rejected(self):
        with self.assertRaises(ValueError):
            run_nmap_scan("example.com", 8080)


if __name__ == "__main__":
    unittest.main(verbosity=2)
