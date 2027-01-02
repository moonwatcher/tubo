# -*- coding: utf-8 -*-
"""
Which files take part in an action, and in what order they are preferred.

Run with: python3 tests/test_material.py
"""

import collections
import json
import logging
import os
import sys
import tempfile
import threading
import types
import unittest
import unittest.mock

# appended, not inserted: the project must not hide modules python itself needs
sys.path.append(os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from environment import Environment
    from ontology import Ontology
    from module.multimedia.material import AudioVideo, IncomingMP4, fit
    from module.multimedia.queue.container import ContainerTask, Pivot, Transform
except ImportError as e:
    raise unittest.SkipTest('environment can not be loaded here: {}'.format(e))

logging.disable(logging.CRITICAL)
home = tempfile.TemporaryDirectory()
with open(os.path.join(home.name, 'setting.json'), 'w') as f:
    json.dump({ 'system': { 'host': 'test', 'repository': 'test', 'language': 'en' }, 'repository': { 'test': { 'mongodb': { 'host': 'localhost', 'database': 'none' } } } }, f)
before = os.environ.get('TUBO_HOME')
os.environ['TUBO_HOME'] = home.name
env = Environment()
env.ignite({ 'action': 'get' })
if before is None: del os.environ['TUBO_HOME']
else: os.environ['TUBO_HOME'] = before
logging.disable(logging.NOTSET)

class Resource(object):
    def __init__(self, uri, location, stream):
        self.env = env
        self.uri = uri
        self.location = Ontology(env, 'ns/service/genealogy', location)
        self.stream = [ Ontology(env, env.enumeration['stream kind'].find(s['stream kind']).node['namespace'], s) for s in stream ]

def transform(setting, *resource):
    result = Transform(resource[0], None)
    result.pivot = [ Pivot(r) for r in resource ]
    result.choose(setting)
    return [ (p.resource.uri, s['language'], s['stream kind']) for p in result.pivot for s in p.stream ]

ENGLISH = Resource('en', { 'kind': 'srt', 'profile': 'clean', 'language': 'en' }, [ { 'stream kind': 'caption', 'language': 'en' } ])
HEBREW = Resource('he', { 'kind': 'srt', 'profile': 'clean', 'language': 'he' }, [ { 'stream kind': 'caption', 'language': 'he' } ])
TRACK = [ { 'mode': 'choose', 'branch': [ { 'stream kind': 'caption' } ] } ]
BRANCH = [ { 'kind': 'srt', 'language': 'en' }, { 'kind': 'srt', 'language': 'he' } ]

class Material(unittest.TestCase):
    def test_choose_takes_the_first_preferred(self):
        self.assertEqual(transform({ 'mode': 'choose', 'branch': BRANCH, 'track': TRACK }, HEBREW, ENGLISH), [ ('en', 'en', 'caption') ])
        self.assertEqual(transform({ 'mode': 'choose', 'branch': BRANCH, 'track': TRACK }, HEBREW), [ ('he', 'he', 'caption') ])

    def test_select_takes_all(self):
        self.assertEqual(len(transform({ 'mode': 'select', 'branch': BRANCH, 'track': TRACK }, HEBREW, ENGLISH)), 2)

    def location(self, **node):
        return Ontology(env, 'ns/medium/resource/url/decode', dict(node, **{ 'inode type': 'file' }))

    def test_kind_of_a_file_in_the_library(self):
        for name, kind in (('unforgiven 1992.09000000000014.mkv', 'mkv'), ('unforgiven 1992.he.09000000000014.srt', 'srt'), ('tmdb33 whatever.mkv', 'mkv')):
            self.assertEqual(self.location(basename=name, dirname='/x')['kind'], kind)

    def test_kind_of_a_loose_file_is_a_closed_list(self):
        piece = 'a' * 40
        for name, kind in (
            ('tmdb33 x.flac', 'flac'), ('tmdb33 x.en.truehd', 'truehd'), ('tmdb33 x.jpeg', 'jpg'), ('tmdb33 x.ssa', 'ass'),
            ('tmdb1 s01e02 x.mkv', 'mkv'), ('tvdb1 s01e02 x.mkv', 'mkv'), ('itmf1 s1e2.m4v', 'm4v'), ('itmf1 d1t2 x.flac', 'flac'),
            ('imdbtt001 x.mkv', 'mkv'), ('itmf5 x.m4v', 'm4v'), (piece + '.en.03.09000000000014.truehd', 'truehd'), (piece + '.03.09000000000014.ac3', 'ac3')):
            self.assertEqual(self.location(basename=name, dirname='/x')['kind'], kind, name)

        for extension in ('nfo', 'torrent', 'resume', 'part', 'mkv.part', 'm4v.new', 'json', 'x264', '1080p', 'MKV', 'mk', 'mkvx'):
            for name in ('tmdb33 x.', 'tvdb1 s01e02 x.', 'itmf1 d1t2 x.', 'imdbtt001 x.', piece + '.03.09000000000014.'):
                location = self.location(basename=name + extension, dirname='/x')
                for concept in ('kind', 'tmdb movie id', 'tvdb tv show id', 'itunes music album id', 'imdb movie id', 'resource path digest'):
                    self.assertIsNone(location[concept], name + extension)

    def test_file_name_rules_list_the_known_extensions(self):
        known = '|'.join(sorted(b['equal']['extension'] for b in env.rule['rule/medium/kind'].branch))
        named = [ b for b in env.rule['rule/medium/resource/basename/parse'].branch if 'tmdb' in b['match']['expression'] or 'imdb' in b['match']['expression']
            or 'tvdb' in b['match']['expression'] or 'itmf' in b['match']['expression'] or '{40}' in b['match']['expression'] ]
        self.assertEqual(len(named), 8)
        for branch in named:
            for expression in [ branch['match']['expression'] ] + [ d['expression'] for d in branch['decode'] ]:
                self.assertIn('(?-i:{})'.format(known), expression)

    def test_a_piece_goes_to_the_volume_of_its_file(self):
        def resource(**node): return types.SimpleNamespace(origin=collections.defaultdict(lambda: None, node), location=collections.defaultdict(lambda: None, node))
        film = resource(**{ 'path digest': 'f' * 40, 'volume': 'seattle' })
        task = types.SimpleNamespace(context=None)
        with unittest.mock.patch.object(Transform, 'space', lambda self: [ film ]), unittest.mock.patch.object(Transform, '__init__', lambda self, *o: None):
            # the default volume must not hide where the file is
            self.assertEqual(ContainerTask.volume(task, resource(**{ 'resource path digest': 'f' * 40, 'volume': 'portland' })), 'seattle')
            self.assertEqual(ContainerTask.volume(task, resource(**{ 'resource path digest': 'e' * 40, 'volume': 'portland' })), 'portland')
            self.assertEqual(ContainerTask.volume(task, film), 'seattle')

    def test_every_kind_has_a_class(self):
        for kind, name in (('mkv', 'Matroska'), ('m4v', 'MP4'), ('m4a', 'MP4'), ('mp4', 'IncomingMP4'), ('srt', 'Subtitles'), ('chp', 'TableOfContent'), ('png', 'Image'), ('ac3', 'RawAudio')):
            location = Ontology(env, 'ns/service/genealogy', { 'kind': kind })
            self.assertEqual(location['implementation'], 'module.multimedia.material.' + name)

    def test_subtitles_are_localized(self):
        self.assertTrue(Ontology(env, 'ns/service/genealogy', { 'kind': 'srt' })['localized'])
        self.assertFalse(Ontology(env, 'ns/service/genealogy', { 'kind': 'mkv' })['localized'])

    def test_presets_do_not_ask_for_what_is_not_there(self):
        for name, preset in env.preset.items():
            for action, setting in (preset['action'] or {}).items():
                for template in (setting or {}).get('transform', ()):
                    for rule in template['track']:
                        for f in (rule.get('override') or {}).get('subtitle filters', ()):
                            self.assertIn(f, env.subtitle_filter, '{} {}'.format(name, action))

class Incoming(unittest.TestCase):
    # an mp4 is only a container, so the name of the file says what is in it
    def file(self, name, *kind, label=None):
        location = Ontology(env, 'ns/medium/resource/url/decode', { 'basename': name, 'dirname': '/x', 'inode type': 'file' })
        location['kind']
        result = IncomingMP4.__new__(IncomingMP4)
        meta = {} if label is None else { 'media kind': label }
        for k, v in { 'location': location, 'path': '/x/' + name, 'env': env, 'meta': meta, 'stream': [ { 'stream kind': k } for k in kind ] }.items():
            patch = unittest.mock.patch.object(IncomingMP4, k, v, create=True)
            patch.start()
            self.addCleanup(patch.stop)
        return result

    def test_the_name_decides_where_it_goes(self):
        for name, target, kind in (('tmdb603 x.mp4', 'm4v', ('video', 'audio')), ('tmdb1396 s01e01.mp4', 'm4v', ('video',)), ('itmf1 d1t2 x.mp4', 'm4a', ('audio', 'image'))):
            file = self.file(name, *kind)
            file.check()
            self.assertEqual(file.target(), target, name)

    def test_content_that_contradicts_the_name(self):
        from error import InvalidResourceError
        for name, kind, label in (('tmdb603 x.mp4', ('audio',), None), ('itmf1 d1t2 x.mp4', ('video', 'audio'), None), ('itmf1 d1t2 x.mp4', ('image',), None), ('tmdb603 x.mp4', ('video',), 10)):
            with self.assertRaises(InvalidResourceError): self.file(name, *kind, label=label).check()
        self.file('tmdb603 x.mp4', 'video', label=9).check()

    def test_it_is_never_changed_in_place(self):
        from module.multimedia.material import Container
        for action in ('update', 'tag', 'optimize'): self.assertIs(getattr(IncomingMP4, action), Container.leave)

    def test_every_preset_that_takes_an_mkv_takes_it(self):
        for name, preset in env.preset.items():
            for action, setting in (preset['action'] or {}).items():
                for template in (setting or {}).get('transform', ()):
                    kind = [ b.get('kind') for b in template['branch'] ]
                    self.assertEqual('mkv' in kind, 'mp4' in kind, '{} {}'.format(name, action))

class Tags(unittest.TestCase):
    def tag(self, **node):
        return Ontology(env, 'ns/medium/resource/meta/tag', { k.replace('_', ' '): v for k, v in node.items() })

    def test_movie(self):
        tag = self.tag(media_kind=9, movie_title='The Full Monty', directors=['Peter Cattaneo'], content_advisory_rating='R', description='Six men')
        for k, v in { 'track name': 'The Full Monty', 'sort name': 'Full Monty', 'artist name': 'Peter Cattaneo', 'long description': 'Six men',
                      'content advisory standard': 'mpaa', 'content advisory score': 400 }.items():
            self.assertEqual(tag[k], v)

    def test_episode(self):
        tag = self.tag(media_kind=10, tv_show_name='Fawlty Towers', tv_episode_name='A Touch of Class', disc_number=1, track_number=1)
        for k, v in { 'track name': 'A Touch of Class', 'album name': 'Fawlty Towers, Season 1', 'artist name': 'Fawlty Towers', 'tv season number': 1 }.items():
            self.assertEqual(tag[k], v)

class Knowledge(object):
    def __init__(self, media_kind, body):
        self.genealogy = Ontology(env, 'ns/service/genealogy', { 'media kind': media_kind })
        self.body = body

class Change(unittest.TestCase):
    # what tagging changes in a file that has these tags
    def change(self, meta):
        task = ContainerTask.__new__(ContainerTask)
        task.job = type('Job', (), { 'env': env })()
        task.resource = type('Resource', (), { 'knowledge': Knowledge(9, { 'movie title': 'Unforgiven' }), 'path': '/x.m4v' })()
        return task.tags(Ontology(env, 'ns/medium/resource/meta', meta))

    def test_what_knowledge_does_not_have_is_removed(self):
        change = self.change({ 'track name': 'Unforgiven', 'comment': 'ripped by me', 'grouping': 'x' })
        self.assertNotIn('track name', change)
        self.assertEqual({ k: change[k] for k in ('comment', 'grouping') }, { 'comment': None, 'grouping': None })

    def test_purchase_details_stay(self):
        purchase = { 'itunes account': 'someone@example.com', 'itunes account type': 0, 'itunes country id': 143441, 'purchase date': '2010-05-01 10:00:00' }
        change = self.change(dict(purchase, comment='x'))
        self.assertIn('comment', change)
        for k in purchase: self.assertNotIn(k, change)

class Poster(unittest.TestCase):
    setting = { 'transform': [
        { 'branch': [ { 'kind': 'srt' } ] },
        { 'branch': [ { 'kind': 'png', 'language': 'en', 'profile': 'normal' }, { 'kind': 'png', 'language': 'he', 'profile': 'normal' } ] } ] }

    def fetched(self, picture, library=()):
        task = ContainerTask.__new__(ContainerTask)
        task.log = logging.getLogger('test')
        task.job = type('Job', (), { 'env': env, 'downloading': threading.Lock() })()
        task.context = None
        picture = [ Ontology(env, 'ns/knowledge/image', { k.replace('_', ' '): v for k, v in p.items() }) for p in picture ]
        task.resource = type('Resource', (), { 'knowledge': Knowledge(9, { 'pictures': picture }), 'path': '/x.m4v', 'env': env })()
        result = []
        task.fetch = lambda poster, branch: result.append((poster['image url'], branch['language']))
        library = [ type('Resource', (), { 'location': Ontology(env, 'ns/service/genealogy', e) })() for e in library ]
        with unittest.mock.patch.object(Transform, 'space', lambda self: library): task.download(self.setting)
        return result

    def test_best_english_poster(self):
        poster = lambda url, language, average, count=1, image='poster': dict(image_url=url, language=language, tmdb_vote_average=average, tmdb_vote_count=count, image_class=image)
        self.assertEqual(self.fetched([ poster('/fr', 'fr', 9.0), poster('/few', 'en', 6.0, 2), poster('/best', 'en', 6.0, 9), poster('/still', 'en', 9.0, 9, 'backdrop'), poster('/he', 'he', 8.0) ]), [ ('/best', 'en') ])
        self.assertEqual(self.fetched([ poster('/fr', 'fr', 9.0), poster('/he', 'he', 1.0) ]), [ ('/he', 'he') ])
        self.assertEqual(self.fetched([ poster('/fr', 'fr', 9.0) ]), [])

    def test_the_library_comes_first(self):
        english = dict(image_url='/en', language='en', image_class='poster')
        for language, profile, expected in (('en', 'normal', []), ('he', 'normal', []), ('en', 'other', [ ('/en', 'en') ])):
            self.assertEqual(self.fetched([ english ], [ { 'kind': 'png', 'language': language, 'profile': profile } ]), expected)

    def test_a_picture_knows_what_it_shows(self):
        body = Ontology(env, 'ns/knowledge/movie', { 'posters': [ Ontology(env, 'ns/knowledge/image', { 'image url': '/p' }) ], 'backdrops': [ Ontology(env, 'ns/knowledge/image', { 'image url': '/b' }) ] })
        body.normalize()
        self.assertEqual({ p['image url']: p['image class'] for p in body['pictures'] }, { '/p': 'poster', '/b': 'backdrop' })

    def test_size(self):
        self.assertEqual(fit({ 'width': 1500, 'height': 2250 }, { 'max length': 1024 })[:2], [ '-vf', 'scale=683:1024:flags=lanczos' ])
        self.assertNotIn('-vf', fit({ 'width': 500, 'height': 750 }, { 'max length': 1024 }))

class Implode(unittest.TestCase):
    # what mp4kit is asked to put in the file
    def piece(self, uri, stream, order=None, delay=None):
        class Piece(AudioVideo):
            uri = path = None
            def __init__(self): pass
        Piece.uri, Piece.path, Piece.stream, Piece.delay = uri, uri, stream, delay
        piece = Piece()
        piece.location = { 'stream order': order }
        return piece

    def test_a_converted_track_takes_the_place_of_the_original(self):
        track = lambda order, kind, language: Ontology(env, 'ns/medium/resource/stream/audio', { 'stream kind': 'audio', 'stream order': order, 'kind': kind, 'language': language })
        movie = self.piece('/m.mkv', [ track(1, 'dts', 'en'), track(2, 'ac3', 'fr') ])
        converted = self.piece('/1.ac3', [ track(0, 'ac3', 'en') ], order=1, delay=40)
        pivot = lambda resource, stream: type('Pivot', (), { 'resource': resource, 'stream': stream })()
        document = []
        movie.edit = lambda task, content, path: document.append(content)
        task = type('Task', (), { 'transform': type('Transform', (), { 'pivot': [ pivot(movie, movie.stream), pivot(converted, converted.stream) ] })() })()
        movie.implode_m4v(task, type('Product', (), { 'path': '/m.m4v' })())
        self.assertEqual(document[0]['stream'], [
            { 'stream kind': 'audio', 'stream order': 1, 'enabled': False },
            { 'stream kind': 'audio', 'path': '/1.ac3', 'language': 'en', 'delay': 40 },
            { 'stream kind': 'audio', 'stream order': 2, 'language': 'fr' } ])

if __name__ == '__main__':
    unittest.main()
