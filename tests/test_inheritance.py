# -*- coding: utf-8 -*-
"""
A configuration node can extend another and declare only what is different.

Run with: python3 tests/test_inheritance.py
"""

import os
import sys
import types
import unittest

# appended, not inserted: queue.py in the project hides the module python itself needs
sys.path.append(os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from environment import Configuration
except ImportError as e:
    raise unittest.SkipTest('environment can not be loaded here: {}'.format(e))

from error import ConfigurationError

def extend(**section):
    configuration = Configuration.__new__(Configuration)
    configuration.apply_inheritance('namespace', section)
    return section

class Inheritance(unittest.TestCase):
    def test_dictionaries_merge(self):
        s = extend(
            person={'element': {'name': {'tmdb': 'name'}, 'id': None}},
            credit={'extend': 'person', 'element': {'name': {'itunes': 'artist'}, 'role': None}})
        self.assertEqual(s['credit'], {'element': {'name': {'tmdb': 'name', 'itunes': 'artist'}, 'id': None, 'role': None}})

    def test_a_declared_list_replaces_and_a_missing_one_is_inherited(self):
        s = extend(
            person={'similarity': [['id']], 'rule': ['uri']},
            credit={'extend': 'person', 'similarity': [['id', 'role']]})
        self.assertEqual(s['credit'], {'similarity': [['id', 'role']], 'rule': ['uri']})

    def test_the_parent_is_not_changed(self):
        s = extend(person={'element': {'id': None}}, credit={'extend': 'person', 'element': {'role': None}})
        self.assertEqual(s['person'], {'element': {'id': None}})

    def test_a_parent_can_have_a_parent_in_any_order(self):
        s = extend(c={'extend': 'b', 'z': 3}, b={'extend': 'a', 'y': 2}, a={'x': 1})
        self.assertEqual(s['c'], {'x': 1, 'y': 2, 'z': 3})

    def test_an_undefined_parent_is_an_error(self):
        with self.assertRaises(ConfigurationError): extend(credit={'extend': 'person'})

    def test_a_loop_is_an_error(self):
        with self.assertRaises(ConfigurationError): extend(a={'extend': 'b'}, b={'extend': 'a'})

if __name__ == '__main__':
    unittest.main()
