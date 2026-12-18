import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from thertix_agent import parsers  # noqa: E402

NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    192.168.1.20:52444     142.250.200.14:443     ESTABLISHED     4321
  TCP    192.168.1.20:52445     203.0.113.44:4444      ESTABLISHED     4455
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1024
  UDP    0.0.0.0:5353           *:*                                    2200
"""

CIM_JSON = """[{"ProcessId":4011,"Name":"svchost.exe","CommandLine":"svchost.exe -k netsvcs",
"ParentProcessId":900,"ExecutablePath":"C:\\\\Windows\\\\System32\\\\svchost.exe"}]"""


class ParserTests(unittest.TestCase):
    def test_netstat_rows(self):
        rows = parsers.parse_netstat(NETSTAT, {4321: "chrome.exe"}, {4321: r"C:\Program Files\chrome.exe"})
        self.assertEqual(len(rows), 4)
        established = [r for r in rows if r.state == "ESTABLISHED"]
        self.assertEqual(len(established), 2)
        self.assertEqual(established[0].remote_host, "142.250.200.14")
        self.assertEqual(established[0].remote_port, 443)
        self.assertEqual(established[0].process_name, "chrome.exe")
        self.assertEqual(established[1].remote_port, 4444)
        udp = [r for r in rows if r.proto == "UDP"][0]
        self.assertEqual(udp.pid, 2200)

    def test_cim_single_object(self):
        rows = parsers.parse_cim_processes(CIM_JSON.replace("[", "").replace("]", ""))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["pid"], 4011)

    def test_cim_list(self):
        rows = parsers.parse_cim_processes(CIM_JSON)
        self.assertEqual(rows[0]["exe_path"], r"C:\Windows\System32\svchost.exe")


if __name__ == "__main__":
    unittest.main()
