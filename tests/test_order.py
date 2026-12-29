# -*- coding: utf-8 -*-
"""
In a list where only some have an order, those without one come first. A high order marks a fallback.

Run with: python3 tests/test_order.py
"""

import os
import sys
import unittest

# appended, not inserted: the project must not hide modules python itself needs
sys.path.append(os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from environment import Configuration
except ImportError as e:
    raise unittest.SkipTest('environment can not be loaded here: {}'.format(e))

class Order(unittest.TestCase):
    def test_a_fallback_from_another_module_stays_last(self):
        element = Configuration.sort_element(Configuration.__new__(Configuration), [
            { 'name': 'fallback', 'order': 1000 }, { 'name': 'a' }, { 'name': 'b' }, { 'name': 'first', 'order': -1 } ])
        self.assertEqual([ e['name'] for e in element ], ['first', 'a', 'b', 'fallback'])

if __name__ == '__main__':
    unittest.main()
