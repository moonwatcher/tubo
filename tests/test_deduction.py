# -*- coding: utf-8 -*-
"""
What an ontology promises: store only what you know, and anything that follows
from it can always be read and never has to be maintained.

Run with: python3 tests/test_deduction.py
"""

import os
import re
import sys
import unittest

# appended, not inserted: queue.py in the project hides the module python itself needs
sys.path.append(os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontology import Ontology, PrototypeSpace, Rule

class World(object):
    """The part of the environment an ontology needs, with a vocabulary of plain strings."""
    def __init__(self, rules):
        self.rule = {}
        concepts = set()
        for key, node in rules.items():
            for branch in node['branch']:
                concepts.update(branch.get('requires', []))
                concepts.update(branch.get('equal', {}))
                for term in branch.get('decode', []):
                    term['flags'] = re.UNICODE
            concepts.update(node['provide'])
            node['key'] = key
            self.rule[key] = Rule(self, node)

        prototype = {'type': 'string', 'plural': False, 'decode': True, 'simplify': False}
        self.namespace = {
            'test': PrototypeSpace(self, {
                'key': 'test',
                'element': dict((c, dict(prototype, key=c, keyword=c.replace(' ', '_'))) for c in concepts),
                'rule': list(rules),
                'synonym': ['keyword'],
                'normalize': [],
                'similarity': [],
            })
        }

    def make(self, **known):
        return Ontology(self, 'test', dict((k.replace('_', ' '), v) for k, v in known.items()))

def join(target, *parts):
    return {
        'requires': list(parts),
        'apply': [{'property': target, 'format': ' '.join('{' + p + '}' for p in parts)}],
    }

def full_name():
    return World({'full name': {'provide': ['full name'], 'branch': [
        join('full name', 'first name', 'middle name', 'last name'),
        join('full name', 'first name', 'last name'),
    ]}})

class FullName(unittest.TestCase):
    def test_deduced_and_not_stored(self):
        o = full_name().make(first_name='Ada', last_name='Lovelace')
        self.assertEqual(o['full name'], 'Ada Lovelace')
        self.assertNotIn('full name', o.kernel)

    def test_follows_a_changed_part(self):
        o = full_name().make(first_name='Ada', last_name='Byron')
        self.assertEqual(o['full name'], 'Ada Byron')
        o['last name'] = 'Lovelace'
        self.assertEqual(o['full name'], 'Ada Lovelace')

    def test_follows_a_part_added_after_reading(self):
        o = full_name().make(first_name='Ada', last_name='Lovelace')
        self.assertEqual(o['full name'], 'Ada Lovelace')
        o['middle name'] = 'King'
        self.assertEqual(o['full name'], 'Ada King Lovelace')

    def test_follows_a_part_removed(self):
        o = full_name().make(first_name='Ada', middle_name='King', last_name='Lovelace')
        self.assertEqual(o['full name'], 'Ada King Lovelace')
        del o['middle name']
        self.assertEqual(o['full name'], 'Ada Lovelace')

    def test_a_missing_part_can_arrive_later(self):
        o = full_name().make(first_name='Ada')
        self.assertIsNone(o['full name'])
        o['last name'] = 'Lovelace'
        self.assertEqual(o['full name'], 'Ada Lovelace')

    def test_reading_does_not_change_the_answer(self):
        early = full_name().make(first_name='Ada')
        late = full_name().make(first_name='Ada')
        for name, value in (('last name', 'Lovelace'), ('middle name', 'King')):
            early['full name']
            early[name] = value
            late[name] = value
        self.assertEqual(early['full name'], late['full name'])

    def test_what_was_set_wins(self):
        o = full_name().make(first_name='Ada', last_name='Byron', full_name='Countess of Lovelace')
        o['last name'] = 'Lovelace'
        self.assertEqual(o['full name'], 'Countess of Lovelace')

class Chain(unittest.TestCase):
    def world(self):
        # the middle name is itself deduced
        return World({
            'full name': {'provide': ['full name'], 'branch': [
                join('full name', 'first name', 'middle name', 'last name'),
                join('full name', 'first name', 'last name'),
            ]},
            'middle name': {'provide': ['middle name'], 'branch': [
                {'requires': ['maiden name'], 'apply': [{'property': 'middle name', 'reference': 'maiden name'}]},
            ]},
        })

    def test_follows_a_missing_part_that_can_now_be_deduced(self):
        o = self.world().make(first_name='Ada', last_name='Lovelace')
        self.assertEqual(o['full name'], 'Ada Lovelace')
        o['maiden name'] = 'Byron'
        self.assertEqual(o['full name'], 'Ada Byron Lovelace')

    def test_follows_through_a_deduced_part(self):
        o = self.world().make(first_name='Ada', maiden_name='Byron', last_name='Lovelace')
        self.assertEqual(o['full name'], 'Ada Byron Lovelace')
        o['maiden name'] = 'Milbanke'
        self.assertEqual(o['full name'], 'Ada Milbanke Lovelace')
        del o['maiden name']
        self.assertEqual(o['full name'], 'Ada Lovelace')

class Known(unittest.TestCase):
    def world(self):
        # one rule that provides two concepts from one
        return World({'initials': {'provide': ['short name', 'long name'], 'branch': [
            {'requires': ['name'], 'apply': [
                {'property': 'short name', 'reference': 'name'},
                {'property': 'long name', 'reference': 'name'},
            ]},
        ]}})

    def test_a_known_value_survives_when_its_sibling_is_deduced_again(self):
        o = self.world().make(name='Ada', short_name='A')
        self.assertEqual(o['long name'], 'Ada')
        o['name'] = 'Augusta'
        self.assertEqual(o['long name'], 'Augusta')
        self.assertEqual(o['short name'], 'A')

    def test_a_decoded_value_does_not_hide_a_known_one(self):
        world = World({'parse': {'provide': ['title', 'year'], 'branch': [
            {'requires': ['file name'], 'decode': [
                {'property': 'file name', 'expression': '^(?P<title>.+) (?P<year>[0-9]{4})$'}]},
        ]}})
        o = world.make(file_name='unforgivn 1992', title='Unforgiven')
        self.assertEqual(o['year'], '1992')
        self.assertEqual(o['title'], 'Unforgiven')

class Conditions(unittest.TestCase):
    def world(self):
        return World({'greeting': {'provide': ['greeting'], 'branch': [
            {'requires': ['name'], 'equal': {'kind': 'royal'}, 'apply': [{'property': 'greeting', 'format': 'Your Majesty {name}'}]},
            {'requires': ['name'], 'apply': [{'property': 'greeting', 'format': 'Dear {name}'}]},
        ]}})

    def test_follows_a_tested_value(self):
        o = self.world().make(name='Ada')
        self.assertEqual(o['greeting'], 'Dear Ada')
        o['kind'] = 'royal'
        self.assertEqual(o['greeting'], 'Your Majesty Ada')
        o['kind'] = 'common'
        self.assertEqual(o['greeting'], 'Dear Ada')

class Circle(unittest.TestCase):
    # a short and a long text, each standing in for the other
    def make(self, **known):
        return World({
            'short': { 'provide': ['short'], 'branch': [ join('short', 'long') ] },
            'long': { 'provide': ['long'], 'branch': [ join('long', 'short') ] },
        }).make(**known)

    def test_either_one_provides_the_other(self):
        self.assertEqual(self.make(short='a')['long'], 'a')
        self.assertEqual(self.make(long='a')['short'], 'a')

    def test_both_missing(self):
        o = self.make()
        self.assertIsNone(o['short'])
        self.assertNotIn('long', o)

    def test_one_that_comes_later(self):
        o = self.make()
        self.assertIsNone(o['short'])
        o['long'] = 'a'
        self.assertEqual(o['short'], 'a')

if __name__ == '__main__':
    unittest.main()
