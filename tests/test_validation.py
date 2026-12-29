# -*- coding: utf-8 -*-
"""
Mistakes in the configuration are reported when it loads.

Run with: python3 tests/test_validation.py
"""

import os
import sys
import copy
import logging
import unittest

# appended, not inserted: the project must not hide modules python itself needs
sys.path.append(os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from environment import Configuration
except ImportError as e:
    raise unittest.SkipTest('environment can not be loaded here: {}'.format(e))

STATE = {
    'archetype': {},
    'enumeration': {},
    'rule': {
        'rule/name': {'provide': ['full name'], 'branch': [
            {'requires': ['first', 'last'], 'apply': [{'property': 'full name', 'format': '{first} {last}'}]}]},
        'rule/off': None
    },
    'namespace': {
        'ns/service/genealogy': {'element': {'id': None}, 'rule': [], 'similarity': [], 'normalize': []},
        'ns/person': {
            'element': {'first': {}, 'last': {}, 'full name': {}},
            'rule': ['rule/name', 'rule/off', 'rule/system/default/language'], 'similarity': [['first']], 'normalize': []}
    },
    'table': {'person': {'namespace': 'ns/person'}},
    'service': {'home': {'branch': {'home/person': {'table': 'person', 'resolvable': [{'format': '/h/person/{id}'}]}}}}
}

class Validation(unittest.TestCase):
    def report(self, change=None):
        configuration = Configuration.__new__(Configuration)
        configuration.log = logging.getLogger('test')
        configuration.node = {'state': copy.deepcopy(STATE)}
        if change: change(configuration.state)
        with self.assertLogs('test', 'WARNING') as log:
            configuration.log.warning('end')
            configuration.validate_reference()
        return [r.getMessage() for r in log.records][1:]

    def test_a_correct_configuration_is_quiet(self):
        self.assertEqual(self.report(), [])

    def test_a_misspelled_concept_in_a_format(self):
        def change(s): s['rule']['rule/name']['branch'][0]['apply'][0]['format'] = '{frist} {last}'
        self.assertEqual(self.report(change), ['rule/name branch 1 uses frist without requiring it'])

    def test_an_index_in_a_format_is_not_a_mistake(self):
        def change(s): s['rule']['rule/name']['branch'][0]['apply'][0]['format'] = '{first[0]} {last}'
        self.assertEqual(self.report(change), [])

    def test_a_missing_rule(self):
        def change(s): s['namespace']['ns/person']['rule'].append('rule/nmae')
        self.assertEqual(self.report(change), ['ns/person refers to undefined rule rule/nmae'])

    def test_a_missing_namespace(self):
        def change(s): s['table']['person']['namespace'] = 'ns/persn'
        self.assertEqual(self.report(change), ['table person refers to undefined namespace ns/persn'])

    def test_an_address_the_genealogy_can_not_hold(self):
        def change(s): s['service']['home']['branch']['home/person']['resolvable'][0]['format'] = '/h/person/{uuid}'
        self.assertEqual(self.report(change), ['home/person uses concept uuid that ns/service/genealogy does not declare'])

if __name__ == '__main__':
    unittest.main()
