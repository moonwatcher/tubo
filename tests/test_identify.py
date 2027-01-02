# -*- coding: utf-8 -*-

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from module.identify.name import is_sample, read
from module.identify.judge import judge_movie, judge_season

class Known(object):
    # stands in for TMDb
    def __init__(self, movie=(), show=(), season=None, other=None):
        self.movie, self.show, self.episode, self.other = movie, show, season or {}, other or {}
    def movies(self, title, year): return [ dict(zip(('id', 'title', 'original title', 'year', 'runtime'), m)) for m in self.movie ]
    def other_titles(self, number): return self.other.get(number, [])
    def shows(self, title, year): return [ dict(zip(('id', 'title', 'original title', 'year', 'seasons'), s)) for s in self.show ]
    def season(self, show, number): return [ { 'number': i + 1, 'title': t, 'runtime': r } for i, (t, r) in enumerate(self.episode[show]) ]

def file(path, minutes): return { 'path': path, 'minutes': minutes, 'read': read(path) }

class NameTest(unittest.TestCase):
    def test_movie(self):
        for path, title, year in (
            ('Bridesmaids.2011.Unrated.1080p.BluRay.DDP.5.1.H.265-EDGE2020.mkv', 'Bridesmaids', 2011),
            ("Charlotte's Web (1973) (1080p Webrip x265 10bit).mkv", "Charlotte's Web", 1973),
            ('Blade.Runner.2049.2017.2160p.mkv', 'Blade Runner 2049', 2017),
            ('1917.2019.1080p.mkv', '1917', 2019),
            ('The.Gruffalos.Child.2011.720p/tgc720-son.mkv', 'The Gruffalos Child', 2011)):
            self.assertEqual((read(path)['title'], read(path)['year']), (title, year))

    def test_episode(self):
        r = read('Shogun.2024.S01E02.Servants.of.Two.Masters.1080p.WEB.mkv')
        self.assertEqual([ r[k] for k in ('title', 'year', 'season', 'episode', 'episode title', 'several') ], [ 'Shogun', 2024, 1, 2, 'Servants of Two Masters', False ])
        self.assertTrue(read('Bubble.Guppies.S03E01E02.1080p.mkv')['several'])

    def test_sample(self):
        self.assertTrue(is_sample('A/Sample/a.mkv'))
        self.assertTrue(is_sample('a-sample.mkv'))
        self.assertFalse(is_sample('The.Sampler.2001.mkv'))

class JudgeTest(unittest.TestCase):
    def test_movie(self):
        known = Known(movie=[ (1, 'Dragon', None, 2010, 98), (2, 'Dragon', None, 2025, 125) ])
        self.assertEqual(judge_movie(file('Dragon.2025.mkv', 124), known).identity['Dragon.2025.mkv']['id'], 2)
        # the right year and the wrong length is a question
        verdict = judge_movie(file('Dragon.2025.mkv', 98), known)
        self.assertEqual((verdict.identity, [ c['id'] for c in verdict.candidate ]), ({}, [ 2 ]))
        self.assertIsNotNone(verdict.issue)

    def test_movie_by_another_name(self):
        known = Known(movie=[ (1, 'Ponyo', None, 2008, 101) ], other={ 1: [ 'Ponyo on the Cliff' ] })
        self.assertTrue(judge_movie(file('Ponyo.on.the.Cliff.2008.mkv', 101), known).identity)

    def test_order(self):
        known = Known(show=[ (1, 'Umi', None, 2010, [ 3 ]) ], season={ 1: [ ('One Bear', 23), ('Two Bears (1)', 23), ('Two Bears (2)', 23), ('Star Light', 23), ('The House', 23) ] })
        def season(*entry): return judge_season([ file(p + '.mkv', m) for p, m in entry ], known)

        # another order that accounts for every file is believed
        self.assertEqual(sorted(i['episode'] for i in season(('Umi.S03E01.One.Bear', 23), ('Umi.S03E02.Star.Light', 23), ('Umi.S03E04.The.House', 23)).identity.values()), [ 1, 4, 5 ])

        # one that leaves something out is not, and only the file that is sure by itself is settled
        verdict = season(('Umi.S03E01.One.Bear', 23), ('Umi.S03E02.Two.Bears', 46), ('Umi.S03E03.Star.Light', 23))
        self.assertEqual([ i['episode'] for i in verdict.identity.values() ], [ 1 ])
        self.assertEqual(len(verdict.detail), 2)

        # half of a story by its own number and length
        self.assertEqual([ i['episode'] for i in season(('Umi.S03E02.Two.Bears', 23)).identity.values() ], [ 2 ])

    def test_without_titles_the_whole_season_has_to_fit(self):
        known = Known(show=[ (1, 'Mini', None, 2024, [ 1 ]) ], season={ 1: [ (None, 2), (None, 3), (None, 4) ] })
        self.assertEqual(len(judge_season([ file('Mini.S01E0{}.mkv'.format(i + 1), m) for i, m in enumerate((2, 3, 4)) ], known).identity), 3)
        self.assertEqual(judge_season([ file('Mini.S01E0{}.mkv'.format(i + 1), m) for i, m in enumerate((2, 3, 1)) ], known).identity, {})

class ProcessTest(unittest.TestCase):
    def test_only_what_was_started_here_is_cleaned_up(self):
        # the rest of a command line is in the same group, like the less in tubo | less
        import subprocess
        script = 'import os, subprocess, sys; sys.path.insert(0, {!r}); from jobqueue import ProcessTable; ' \
            'own = subprocess.Popen(["sleep", "5"]); found = [ p["pid"] for p in ProcessTable(os.getpid(), os.getpgid(0)).collect() ]; ' \
            'print(own.pid in found, int(sys.argv[1]) in found); own.kill()'.format(sys.path[0])
        beside = subprocess.Popen([ 'sleep', '5' ])
        try: output = subprocess.run([ sys.executable, '-c', script, str(beside.pid) ], stdout=subprocess.PIPE).stdout.decode().split()
        finally:
            beside.kill()
            beside.wait()
        self.assertEqual(output, [ 'True', 'False' ])

if __name__ == '__main__':
    unittest.main()
