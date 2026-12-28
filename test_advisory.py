"""One historical offline fixture, not a general Cisco release comparator.
https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z
Only modeled states: off, on, modules-none and missing, per transport.
"""

import unittest


def review(product="IOS XE", release="17.9.3", http="off", https="on", patches=()):
    if product != "IOS XE" or patches != ():
        return "review"
    if release == "17.9.4a":
        return "listed-fixed"
    if release != "17.9.3":
        return "review"
    states = (http, https)
    if "on" in states:
        return "review-candidate-17.9.4a"
    if all(x in ("off", "modules-none") for x in states):
        return "inactive-or-mitigated"
    return "review"


class Advisory(unittest.TestCase):
    def test_https(self):
        self.assertEqual(review(), "review-candidate-17.9.4a")

    def test_disabled(self):
        self.assertEqual(review(https="off"), "inactive-or-mitigated")

    def test_http_only(self):
        self.assertEqual(
            review(http="on", https="modules-none"), "review-candidate-17.9.4a"
        )

    def test_modules(self):
        self.assertEqual(review(https="modules-none"), "inactive-or-mitigated")

    def test_hidden(self):
        self.assertEqual(review(https=None), "review")

    def test_smu(self):
        self.assertEqual(review(patches=("unknown",)), "review")

    def test_release(self):
        self.assertEqual(review(release="17.9.4a"), "listed-fixed")

    def test_other(self):
        self.assertEqual(review(product="NX-OS"), "review")

    def test_branch(self):
        self.assertEqual(review(release="17.12.1"), "review")
