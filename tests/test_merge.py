# -*- coding: utf-8 -*-
"""
Laying one ontology over another. A namespace says when two members of a list
are the same thing, the way an equal method does for an object.

Run with: python3 tests/test_merge.py
"""

import os
import sys
import unittest

# appended, not inserted: queue.py in the project hides the module python itself needs
sys.path.append(os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ontology import Ontology, PrototypeSpace

class World(object):
    def __init__(self, similarity):
        self.rule = {}
        def concept(key, **node):
            return dict({'key': key, 'keyword': key, 'type': 'string', 'plural': False, 'decode': True, 'simplify': False}, **node)
        def space(key, similarity, *element):
            return PrototypeSpace(self, {
                'key': key, 'rule': [], 'synonym': ['keyword'], 'normalize': [],
                'similarity': similarity, 'element': dict((e['key'], e) for e in element)
            })
        self.namespace = {
            'person': space('person', similarity, concept('id'), concept('uuid'), concept('job'), concept('character'), concept('name')),
            'movie': space('movie', [],
                concept('title'),
                concept('tags', plural=True),
                concept('people', plural=True, type='object', namespace='person')),
        }

    def merge(self, concept, left, right):
        o = Ontology(self, 'movie', {concept: left})
        o.overlay(Ontology(self, 'movie', {concept: right}))
        return o[concept]

class Merge(unittest.TestCase):
    credit = [['id', 'job', 'character']]

    def test_plain_values_are_not_repeated(self):
        self.assertEqual(World([]).merge('tags', ['a', 'b'], ['b', 'c']), ['a', 'b', 'c'])

    def test_the_same_thing_is_merged(self):
        people = World([['id']]).merge('people', [{'id': '1', 'name': 'Clnt'}], [{'id': '1', 'name': 'Clint'}])
        self.assertEqual(people, [{'id': '1', 'name': 'Clint'}])

    def test_every_role_is_kept(self):
        roles = [{'id': '1', 'job': 'Actor', 'character': 'Bill'}, {'id': '1', 'job': 'Actor', 'character': 'Ghost'}, {'id': '1', 'job': 'Director'}]
        self.assertEqual(World(self.credit).merge('people', [], [dict(r) for r in roles]), roles)

    def test_missing_from_both_is_equal(self):
        people = World(self.credit).merge('people', [{'id': '1', 'job': 'Director'}], [{'id': '1', 'job': 'Director', 'name': 'Clint'}])
        self.assertEqual(people, [{'id': '1', 'job': 'Director', 'name': 'Clint'}])

    def test_missing_every_key_is_not_a_match(self):
        self.assertEqual(len(World([['id'], ['uuid']]).merge('people', [{'name': 'Ann'}], [{'name': 'Bob'}])), 2)

    def test_an_alternative_that_is_missing_is_ignored(self):
        self.assertEqual(len(World([['id'], ['uuid']]).merge('people', [{'id': '1'}], [{'id': '2'}])), 2)

if __name__ == '__main__':
    unittest.main()
