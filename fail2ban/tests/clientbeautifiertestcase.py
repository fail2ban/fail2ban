# emacs: -*- mode: python; py-indent-offset: 4; indent-tabs-mode: t -*-
# vi: set ft=python sts=4 ts=4 sw=4 noet :

# This file is part of Fail2Ban.
#
# Fail2Ban is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# Fail2Ban is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with Fail2Ban; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

__author__ = "Alexander Koeppe"
__copyright__ = "Copyright (c) 2016 Cyril Jaquier, 2011-2013 Yaroslav Halchenko"
__license__ = "GPL"

import json
import unittest

from ..client.beautifier import Beautifier, JsonBeautifier
from ..version import version
from ..server.ipdns import IPAddr, FileIPAddrSet
from ..exceptions import UnknownJailException, DuplicateJailException

class BeautifierTest(unittest.TestCase):

	def setUp(self):
		""" Call before every test case """
		super(BeautifierTest, self).setUp()
		self.b = Beautifier()
		self.b.encUtf = 0; ## we prefer ascii in test suite (see #3750)

	def tearDown(self):
		""" Call after every test case """
		super(BeautifierTest, self).tearDown()

	def testGetInputCmd(self):
		cmd = ["test"]
		self.b.setInputCmd(cmd)
		self.assertEqual(self.b.getInputCmd(), cmd)

	def testPing(self):
		self.b.setInputCmd(["ping"])
		self.assertEqual(self.b.beautify("pong"), "Server replied: pong")
	
	def testVersion(self):
		self.b.setInputCmd(["version"])
		self.assertEqual(self.b.beautify(version), version)

	def testAddJail(self):
		self.b.setInputCmd(["add"])
		self.assertEqual(self.b.beautify("ssh"), "Added jail ssh")

	def testStartJail(self):
		self.b.setInputCmd(["start"])
		self.assertEqual(self.b.beautify(None), "Jail started")

	def testStopJail(self):
		self.b.setInputCmd(["stop", "ssh"])
		self.assertEqual(self.b.beautify(None), "Jail stopped")

	def testShutdown(self):
		self.b.setInputCmd(["stop"])
		self.assertEqual(self.b.beautify(None), "Shutdown successful")

	def testStatus(self):
		self.b.setInputCmd(["status"])
		response = (("Number of jails", 2), ("Jail list", ", ".join(["ssh", "exim4"])))
		output = "Status\n|- Number of jails:\t2\n`- Jail list:\tssh, exim4"
		self.assertEqual(self.b.beautify(response), output)

		self.b.setInputCmd(["status", "ssh"])
		response = (
					("Filter", [
							("Currently failed", 0),
							("Total failed", 0),
							("File list", "/var/log/auth.log")
						]
					),
					("Actions", [
							("Currently banned", 3),
							("Total banned", 3),
							("Banned IP list", [
									IPAddr("192.168.0.1"),
									IPAddr("::ffff:10.2.2.1"),
									IPAddr("2001:db8::1")
								]
							)
						]
					)
				)
		output = "Status for the jail: ssh\n"
		output += "|- Filter\n"
		output += "|  |- Currently failed:	0\n"
		output += "|  |- Total failed:	0\n"
		output += "|  `- File list:	/var/log/auth.log\n"
		output += "`- Actions\n"
		output += "   |- Currently banned:	3\n"
		output += "   |- Total banned:	3\n"
		output += "   `- Banned IP list:	192.168.0.1 10.2.2.1 2001:db8::1"
		self.assertEqual(self.b.beautify(response), output)

		self.b.setInputCmd(["status", "--all"])
		response = (("Number of jails", 2), ("Jail list", ", ".join(["ssh", "exim4"])), {
			"ssh": (
				("Filter", [
						("Currently failed", 0),
						("Total failed", 0),
						("File list", "/var/log/auth.log")
					]
				),
				("Actions", [
						("Currently banned", 3),
						("Total banned", 3),
						("Banned IP list", [
								IPAddr("192.168.0.1"),
								IPAddr("::ffff:10.2.2.1"),
								IPAddr("2001:db8::1")
							]
						)
					]
				)
			),
			"exim4": (
				("Filter", [
						("Currently failed", 3),
						("Total failed", 6),
						("File list", "/var/log/exim4/mainlog")
					]
				),
				("Actions", [
						("Currently banned", 0),
						("Total banned", 0),
						("Banned IP list", []
						)
					]
				)
			)
		})
		output = (
		         "Status\n"
		       + "|- Number of jails:\t2\n"
		       + "|- Jail list:\tssh, exim4\n"
		       + "`- Status for the jails:\n"
		       + "   |- Jail: ssh\n"
		       + "   |  |- Filter\n"
		       + "   |  |  |- Currently failed:	0\n"
		       + "   |  |  |- Total failed:	0\n"
		       + "   |  |  `- File list:	/var/log/auth.log\n"
		       + "   |  `- Actions\n"
		       + "   |     |- Currently banned:	3\n"
		       + "   |     |- Total banned:	3\n"
		       + "   |     `- Banned IP list:	192.168.0.1 10.2.2.1 2001:db8::1\n"
		       + "   `- Jail: exim4\n"
		       + "      |- Filter\n"
		       + "      |  |- Currently failed:	3\n"
		       + "      |  |- Total failed:	6\n"
		       + "      |  `- File list:	/var/log/exim4/mainlog\n"
		       + "      `- Actions\n"
		       + "         |- Currently banned:	0\n"
		       + "         |- Total banned:	0\n"
		       + "         `- Banned IP list:	"
		)
		self.assertEqual(self.b.beautify(response), output)

	def testStatusStats(self):
		self.b.setInputCmd(["stats"])
		## no jails:
		self.assertEqual(self.b.beautify({}), "No jails found.")
		## 3 jails:
		response = {
			"ssh": ["systemd", (3, 6), (12, 24)],
			"exim4": ["pyinotify", (6, 12), (20, 20)],
			"jail-with-long-name": ["polling", (0, 0), (0, 0)]
		}
		output = (""
			+ "                     |           | Filter    | Actions  \n"
			+ " Jail                | Backend   |-----------x-----------\n"
			+ "                     |           | cur | tot | cur | tot\n"
			+ "---------------------x-----------x-----------x-----------\n"
			+ " ssh                 | systemd   |   3 |   6 |  12 |  24\n"
			+ " exim4               | pyinotify |   6 |  12 |  20 |  20\n"
			+ " jail-with-long-name | polling   |   0 |   0 |   0 |   0\n"
			+ "---------------------------------------------------------"
		)
		response = self.b.beautify(response)
		self.assertEqual(response, output)
			

	def testStatusStatsAliases(self):
		for response in ({}, {"ssh": ["polling", (3, 6), (12, 24)]}):
			self.b.setInputCmd(["stats"])
			expected = self.b.beautify(response)
			for command in ("statistics", "statistic"):
				with self.subTest(command=command, response=response):
					self.b.setInputCmd([command])
					self.assertEqual(self.b.beautify(response), expected)


	def testFlushLogs(self):
		self.b.setInputCmd(["flushlogs"])
		self.assertEqual(self.b.beautify("rolled over"), "logs: rolled over")
	
	def testSyslogSocket(self):
		self.b.setInputCmd(["get", "syslogsocket"])
		output = "Current syslog socket is:\n`- auto"
		self.assertEqual(self.b.beautify("auto"), output)

	def testLogTarget(self):
		self.b.setInputCmd(["get", "logtarget"])
		output = "Current logging target is:\n`- /var/log/fail2ban.log"
		self.assertEqual(self.b.beautify("/var/log/fail2ban.log"), output)

	def testLogLevel(self):
		self.b.setInputCmd(["get", "loglevel"])
		output = "Current logging level is 'INFO'"
		self.assertEqual(self.b.beautify("INFO"), output)

	def testDbFile(self):
		self.b.setInputCmd(["get", "dbfile"])
		response = "/var/lib/fail2ban/fail2ban.sqlite3"
		output = "Current database file is:\n`- " + response
		self.assertEqual(self.b.beautify(response), output)
		self.assertEqual(self.b.beautify(None), "Database currently disabled")

	def testDbPurgeAge(self):
		self.b.setInputCmd(["get", "dbpurgeage"])
		output = "Current database purge age is:\n`- 86400seconds"
		self.assertEqual(self.b.beautify(86400), output)
		self.assertEqual(self.b.beautify(None), "Database currently disabled")

	def testLogPath(self):
		self.b.setInputCmd(["get", "sshd", "logpath"])
		response = []
		output = "No file is currently monitored"
		self.assertEqual(self.b.beautify(response), output)
		response = ["/var/log/auth.log"]
		output = "Current monitored log file(s):\n`- /var/log/auth.log"
		self.assertEqual(self.b.beautify(response), output)

		self.b.setInputCmd(["set", "sshd", "addlogpath", "/var/log/messages"])
		response = ["/var/log/messages", "/var/log/auth.log"]
		outputadd = "Current monitored log file(s):\n"
		outputadd += "|- /var/log/messages\n`- /var/log/auth.log"
		self.assertEqual(self.b.beautify(response), outputadd)

		self.b.setInputCmd(["set", "sshd", "dellogpath", "/var/log/messages"])
		response = ["/var/log/auth.log"]
		self.assertEqual(self.b.beautify(response), output)

	def testLogEncoding(self):
		self.b.setInputCmd(["get", "sshd", "logencoding"])
		output = "Current log encoding is set to:\nUTF-8"
		self.assertEqual(self.b.beautify("UTF-8"), output)

	def testJournalMatch(self):
		self.b.setInputCmd(["get", "sshd", "journalmatch"])
		self.assertEqual(self.b.beautify([]), "No journal match filter set")

		self.b.setInputCmd(["set", "sshd", "addjournalmatch"])
		response = [["_SYSTEMD_UNIT", "sshd.service"]]
		output = "Current match filter:\n"
		output += "_SYSTEMD_UNIT sshd.service"
		self.assertEqual(self.b.beautify(response), output)
		
		response.append(["_COMM", "sshd"])
		output += " + _COMM sshd"
		self.assertEqual(self.b.beautify(response), output)

		self.b.setInputCmd(["set", "sshd", "deljournalmatch"])
		response.remove(response[1])
		self.assertEqual(self.b.beautify(response), output.split(" + ")[0])

	def testDatePattern(self):
		self.b.setInputCmd(["get", "sshd", "datepattern"])
		output = "Current date pattern set to: "
		response = (None, "Default Detectors")
		self.assertEqual(self.b.beautify(None), 
				output + "Not set/required")
		self.assertEqual(self.b.beautify(response), 
				output + "Default Detectors")
		self.assertEqual(self.b.beautify(("test", "test")), 
				output + "test (test)")

	def testIgnoreIP(self):
		self.b.setInputCmd(["get", "sshd", "ignoreip"])
		output = "No IP address/network is ignored"
		self.assertEqual(self.b.beautify([]), output)

		self.b.setInputCmd(["set", "sshd", "addignoreip"])
		response = [
			IPAddr("127.0.0.0", 8), 
			IPAddr("::1"), 
			IPAddr("2001:db8::", 32), 
			IPAddr("::ffff:10.0.2.1")
		]
		output = "These IP addresses/networks are ignored:\n"
		output += "|- 127.0.0.0/8\n"
		output += "|- ::1\n"
		output += "|- 2001:db8::/32\n"
		output += "`- 10.0.2.1"
		self.assertEqual(self.b.beautify(response), output)

	def testIgnoreIPFile(self):
		self.b.setInputCmd(["set", "sshd", "addignoreip"])
		response = [FileIPAddrSet("/test/file-ipaddr-set")]
		output = ("These IP addresses/networks are ignored:\n"
			"`- file://test/file-ipaddr-set")
		self.assertEqual(self.b.beautify(response), output)

	def testFailRegex(self):
		self.b.setInputCmd(["get", "sshd", "failregex"])
		output = "No regular expression is defined"
		self.assertEqual(self.b.beautify([]), output)
		
		output = "The following regular expression are defined:\n"
		output += "|- [0]: ^$\n`- [1]: .*"
		self.assertEqual(self.b.beautify(["^$", ".*"]), output)

	def testActions(self):
		self.b.setInputCmd(["get", "sshd", "actions"])
		output = "No actions for jail sshd"
		self.assertEqual(self.b.beautify([]), output)
		
		output = "The jail sshd has the following actions:\n"
		output += "iptables-multiport"
		self.assertEqual(self.b.beautify(["iptables-multiport"]), output)

	def testActionProperties(self):
		self.b.setInputCmd(["get", "sshd", "actionproperties", "iptables"])
		output = "No properties for jail sshd action iptables"
		self.assertEqual(self.b.beautify([]), output)

		output = "The jail sshd action iptables has the following properties:"
		output += "\nactionban, actionunban"
		response = ("actionban", "actionunban")
		self.assertEqual(self.b.beautify(response), output)

	def testActionMethods(self):
		self.b.setInputCmd(["get", "sshd", "actionmethods", "iptables"])
		output = "No methods for jail sshd action iptables"
		self.assertEqual(self.b.beautify([]), output)

		output = "The jail sshd action iptables has the following methods:\n"
		output += "ban, unban"
		self.assertEqual(self.b.beautify(["ban", "unban"]), output)
	
#	def testException(self):
#		self.b.setInputCmd(["get", "sshd", "logpath"])
#		self.assertRaises(self.b.beautify(1), TypeError)

	def testBeautifyError(self):
		response = UnknownJailException("sshd")
		output = "Sorry but the jail 'sshd' does not exist"
		self.assertEqual(self.b.beautifyError(response), output)

		response = DuplicateJailException("sshd")
		output = "The jail 'sshd' already exists"
		self.assertEqual(self.b.beautifyError(response), output)

		output = "Sorry but the command is invalid"
		self.assertEqual(self.b.beautifyError(IndexError()), output)


class JsonBeautifierTest(unittest.TestCase):

	def setUp(self):
		""" Call before every test case """
		super(JsonBeautifierTest, self).setUp()
		self.b = JsonBeautifier()

	def _json(self, cmd, response):
		self.b.setInputCmd(cmd)
		ret = self.b.beautify(response)
		self.assertNotIn("\n", ret)
		return json.loads(ret)

	def testSimple(self):
		self.assertEqual(self._json(["ping"], "pong"), "pong")
		self.assertEqual(self._json(["stop"], None), None)
		self.assertEqual(self._json(["get", "dbpurgeage"], 86400), 86400)
		self.assertEqual(self._json(["get", "sshd", "ignoreself"], True), True)
		self.assertEqual(self._json(["get", "sshd", "datepattern"], (None, "Default Detectors")),
			[None, "Default Detectors"])
		regex = [r'^"user\s+\S+" <HOST>$', "\u00e4\udcff\n.*"]
		self.assertEqual(self._json(["get", "sshd", "failregex"], regex), regex)

	def testIPs(self):
		ips = [IPAddr("192.0.2.1"), IPAddr("2001:db8::", 32), ("192.0.2.2", "user")]
		exp = ["192.0.2.1", "2001:db8::/32", ["192.0.2.2", "user"]]
		self.assertEqual(self._json(["banned"], [{"ssh": ips}, {"exim4": []}]),
			[{"ssh": exp}, {"exim4": []}])
		self.assertEqual(self._json(["get", "ssh", "banip"], ips), exp)
		self.assertEqual(self._json(["get", "ssh", "ignoreip"], set(ips[:1])), exp[:1])
		self.assertEqual(self._json(["get", "ssh", "ignoreip"], [FileIPAddrSet("/test/file-ipaddr-set"), ips[0]]),
			["file://test/file-ipaddr-set", "192.0.2.1"])

	def testBanIPWithTime(self):
		cmd = ["get", "ssh", "banip", "--with-time"]
		self.assertEqual(self._json(cmd, []), [])
		self.assertEqual(self._json(cmd, [
				"192.0.2.1 \t2026-12-31 23:59:00 + 300 = 2027-01-01 00:04:00",
				"2001:db8::1 \t2026-12-31 23:59:00 + -1 = 9999-12-31 23:59:59",
				"something unexpected"
			]), [
				{"ip": "192.0.2.1", "time": "2026-12-31 23:59:00", "bantime": 300, "end": "2027-01-01 00:04:00"},
				{"ip": "2001:db8::1", "time": "2026-12-31 23:59:00", "bantime": -1, "end": "9999-12-31 23:59:59"},
				"something unexpected"
			])

	def testStatus(self):
		self.assertEqual(self._json(["status"], [("Number of jail", 0), ("Jail list", "")]),
			{"Number of jail": 0, "Jail list": []})
		srv = [("Number of jail", 2), ("Jail list", "exim4, ssh")]
		srvExp = {"Number of jail": 2, "Jail list": ["exim4", "ssh"]}
		self.assertEqual(self._json(["status"], srv), srvExp)
		jail = [
			("Filter", [("Currently failed", 1), ("Total failed", 6), ("File list", ["/var/log/auth.log"])]),
			("Actions", [("Currently banned", 1), ("Total banned", 3), ("Banned IP list", [IPAddr("192.0.2.1")])])
		]
		jailExp = {
			"Filter": {"Currently failed": 1, "Total failed": 6, "File list": ["/var/log/auth.log"]},
			"Actions": {"Currently banned": 1, "Total banned": 3, "Banned IP list": ["192.0.2.1"]}
		}
		self.assertEqual(self._json(["status", "ssh"], jail), jailExp)
		srvExp["Status for the jails"] = {"exim4": jailExp, "ssh": jailExp}
		self.assertEqual(self._json(["status", "--all"], srv + [{"exim4": jail, "ssh": jail}]), srvExp)

	def testStatusStats(self):
		jail = ["systemd", (3, 6), (12, 24)]
		exp = {
			"Backend": "systemd",
			"Filter": {"Currently failed": 3, "Total failed": 6},
			"Actions": {"Currently banned": 12, "Total banned": 24}
		}
		self.assertEqual(self._json(["status", "ssh", "stats"], jail), exp)
		for cmd in (["stats"], ["statistic"], ["statistics"], ["status", "--all", "stats"]):
			self.assertEqual(self._json(cmd, {}), {})
			self.assertEqual(self._json(cmd, {"ssh": jail}), {"ssh": exp})

	def testError(self):
		for err, msg in (
			(UnknownJailException("sshd"), "Sorry but the jail 'sshd' does not exist"),
			(IndexError(), "Sorry but the command is invalid"),
			(Exception('Invalid "command"'), 'Invalid "command"'),
		):
			self.assertEqual(json.loads(self.b.beautifyError(err)), {"error": msg})
