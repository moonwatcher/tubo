# -*- coding: utf-8 -*-
"""
Corrections, deletion and languages, on a real MongoDB with made up sources.

Needs a MongoDB it can create a database in, and drops that database when done:
    TUBO_TEST_MONGODB=localhost python3 tests/test_documents.py
"""

import os
import sys
import json
import shutil
import logging
import tempfile
import time
import unittest
import unittest.mock

from types import SimpleNamespace

from io import BytesIO
from urllib.parse import urlparse

# appended, not inserted: the project must not hide modules python itself needs
sys.path.append(os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DATABASE = 'tubo_automatic_test'
MONGODB = os.environ.get('TUBO_TEST_MONGODB')
if not MONGODB:
    raise unittest.SkipTest('TUBO_TEST_MONGODB does not name a MongoDB host')

def movie(language, title):
    return { 'id': 33, 'imdb_id': 'tt0105695', 'title': title, 'tagline': 'tag in ' + language, 'release_date': '1992-08-07' }

ANSWER = {
    '3/movie/33?language=en': movie('en', 'Unforgiven'),
    '3/movie/33?language=he': movie('he', 'בלתי נסלח'),
    '3/movie/33/external_ids?': { 'id': 33, 'imdb_id': 'tt0105695', 'wikidata_id': 'Q104123' },
    '3/movie/1?language=en': dict(movie('en', 'First'), id=1, imdb_id='tt1', belongs_to_collection={ 'id': 7, 'name': 'Both' }),
    '3/movie/2?language=en': dict(movie('en', 'Second'), id=2, imdb_id='tt2', belongs_to_collection={ 'id': 7, 'name': 'Both' }),
    '3/collection/7?language=en': { 'id': 7, 'name': 'Both', 'parts': [ { 'id': 1, 'title': 'First' }, { 'id': 2, 'title': 'Second' } ] },
    '3/movie/33/images?': { 'id': 33, 'posters': [ { 'file_path': '/a.jpg', 'width': 10, 'height': 15, 'iso_639_1': 'en' } ] },
    '3/movie/33/releases?': { 'id': 33, 'countries': [
        { 'iso_3166_1': 'GB', 'certification': '15', 'release_date': '1992-09-18' },
        { 'iso_3166_1': 'US', 'certification': 'PG', 'release_date': '2017-05-16' },
        { 'iso_3166_1': 'US', 'certification': '', 'release_date': '1992-08-03' },
        { 'iso_3166_1': 'US', 'certification': 'NR', 'release_date': '1992-08-04' },
        { 'iso_3166_1': 'US', 'certification': 'R', 'release_date': '1992-08-07' } ] },
    '3/movie/1/releases?': { 'id': 1, 'countries': [ { 'iso_3166_1': 'GB', 'certification': '15', 'release_date': '1992-09-18' } ] },
    '3/tv/5?language=en': { 'id': 5, 'name': 'Fawlty Towers', 'first_air_date': '1975-09-19' },
    '3/tv/5/content_ratings?': { 'id': 5, 'results': [ { 'iso_3166_1': 'GB', 'rating': '12' }, { 'iso_3166_1': 'US', 'rating': 'TV-PG' } ] },
    'wiki/Special:EntityData/Q104123.json?': { 'entities': { 'Q104123': {
        'id': 'Q104123',
        'sitelinks': { 'enwiki': { 'url': 'https://en.wikipedia.org/wiki/Unforgiven' } },
        'claims': {
            'P345': [ { 'rank': 'normal', 'mainsnak': { 'datavalue': { 'value': 'tt0105695' } } } ],
            'P915': [ { 'rank': 'normal', 'mainsnak': { 'datavalue': { 'value': { 'id': i } } } } for i in ('Q1951', 'Q2') ]
                  + [ { 'rank': 'deprecated', 'mainsnak': { 'datavalue': { 'value': { 'id': 'Q3' } } } }, { 'rank': 'normal', 'mainsnak': {} } ],
            'P444': [ { 'rank': 'normal', 'mainsnak': { 'datavalue': { 'value': value } }, 'qualifiers': {
                'P447': [ { 'datavalue': { 'value': { 'id': reviewer } } } ], 'P585': [ { 'datavalue': { 'value': { 'time': date } } } ] } }
                for value, reviewer, date in (('8.8/10', 'Q105584', '+2026-02-01'), ('96%', 'Q105584', '+2026-01-11'), ('95%', 'Q105584', '+2020-01-11'), ('50%', 'Q1', '+2026-03-01')) ]
        }
    } } },
    'w/api.php?action=query&explaintext=1&exsectionformat=wiki&format=json&formatversion=2&inprop=url&prop=extracts%7Cinfo&redirects=1&titles=Unforgiven': {
        'query': { 'pages': [ { 'title': 'Unforgiven', 'fullurl': 'https://en.wikipedia.org/wiki/Unforgiven',
            'extract': 'A film.\nA western.\n\n\n== Plot ==\nIn Big Whiskey.\n\n\n== Production ==\n\n\n=== Filming ===\nIn Alberta.' } ] } },
    'w/api.php?action=wbgetentities&format=json&ids=Q1951%7CQ2&languages=en%7Cmul&props=labels': { 'entities': {
        'Q1951': { 'labels': { 'en': { 'value': 'Alberta' } } }, 'Q2': { 'labels': {} } } },
    'w/api.php?action=wbgetentities&format=json&ids=Q1951%7CQ2&languages=he%7Cen%7Cmul&props=labels': { 'entities': {
        'Q1951': { 'labels': { 'en': { 'value': 'Alberta' }, 'he': { 'value': 'אלברטה' } } } } },
}

class Documents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp()
        with open(os.path.join(cls.home, 'setting.json'), 'w') as f:
            json.dump({
                'system': { 'repository': 'test', 'host': 'test', 'language': 'en' },
                'repository': { 'test': { 'mongodb': { 'host': MONGODB, 'database': DATABASE } } }
            }, f)
        os.environ['TUBO_HOME'] = cls.home
        logging.disable(logging.ERROR)

        import service
        from environment import Environment
        def answer(request, timeout=None):
            url = request.full_url
            # the key and the order of the parameters don't matter
            parsed = urlparse(url)
            parameter = '&'.join(sorted([ p for p in parsed.query.split('&') if not p.startswith('api_key') ]))
            address = '{}?{}'.format(parsed.path[1:], parameter)
            if address in ANSWER:
                return BytesIO(json.dumps(ANSWER[address]).encode('utf8'))
            raise service.URLError('nothing at {}'.format(url))
        from module.multimedia.service import wikidata
        cls.original, service.urlopen = service.urlopen, answer
        wikidata.urlopen = answer
        wikidata.time = SimpleNamespace(sleep=lambda s: None, monotonic=lambda: 0)
        cls.env = Environment()
        cls.env.ignite({ 'action': 'get' })
        logging.disable(logging.CRITICAL)
        cls.resolver = cls.env.resolver

    @classmethod
    def tearDownClass(cls):
        import service
        from module.multimedia.service import wikidata
        service.urlopen = wikidata.urlopen = cls.original
        wikidata.time = time
        cls.env.repository.connection.drop_database(DATABASE)
        cls.env.close()
        shutil.rmtree(cls.home)
        logging.disable(logging.NOTSET)

    def setUp(self):
        self.env.repository.connection.drop_database(DATABASE)
        self.movie = self.resolver.resolve('/h/movie/tmdb/33')
        self.english = '/k/en/movie/{}'.format(self.movie.genealogy['movie id'])
        self.hebrew = '/k/he/movie/{}'.format(self.movie.genealogy['movie id'])
        self.local = '/c/local/movie/{}'.format(self.movie.genealogy['movie uuid'])

    def exists(self, uri):
        return self.resolver.locate(uri) is not None

    def title(self, uri):
        return self.resolver.resolve(uri).body['movie title']

    def correct(self, **body):
        from ontology import Ontology
        local = self.resolver.correction(self.resolver.resolve(self.english))
        self.assertEqual(local.canonical, self.local)
        local['body'] = Ontology(self.env, 'ns/knowledge/movie', dict([ (k.replace('_', ' '), v) for k,v in body.items() ]))
        self.resolver.save(local)

    def test_a_movie_and_its_collection_do_not_expand_each_other_forever(self):
        home = self.resolver.resolve('/h/movie/tmdb/1')
        collection = self.resolver.resolve('/k/en/movie/{}'.format(home.genealogy['movie id'])).body['part of a collection']
        self.assertEqual((collection['collection name'], collection['movies']), ('Both', None))
        document = self.resolver.resolve('/k/en/collection/{}'.format(collection['collection id']))
        self.assertEqual([ m['tagline'] for m in document.body['movies'] ], ['tag in en', 'tag in en'])

    def test_a_movie_has_the_rating_of_its_first_release_in_the_united_states(self):
        self.assertEqual(self.resolver.resolve(self.english).body['content advisory rating'], 'R')

    def test_a_movie_without_a_rating_in_the_united_states_has_none(self):
        home = self.resolver.resolve('/h/movie/tmdb/1')
        knowledge = self.resolver.resolve('/k/en/movie/{}'.format(home.genealogy['movie id']))
        self.assertEqual(knowledge.body['movie title'], 'First')
        self.assertIsNone(knowledge.body['content advisory rating'])

    def test_a_show_has_its_rating_in_the_united_states(self):
        home = self.resolver.resolve('/h/tv/show/tmdb/5')
        knowledge = self.resolver.resolve('/k/en/tv/show/{}'.format(home.genealogy['tv show id']))
        self.assertEqual(knowledge.body['content advisory rating'], 'TV-PG')

    def test_a_corrected_rating_wins(self):
        self.correct(content_advisory_rating='PG-13')
        self.assertEqual(self.resolver.resolve(self.english).body['content advisory rating'], 'PG-13')

    def test_wikidata_adds_to_the_knowledge_in_its_language(self):
        english, hebrew = [ self.resolver.resolve(u).body for u in (self.english, self.hebrew) ]
        self.assertEqual((english['filming locations'], hebrew['filming locations']), (['Alberta'], ['אלברטה']))
        self.assertEqual(english['wikipedia url'], 'https://en.wikipedia.org/wiki/Unforgiven')
        self.assertEqual(english['tagline'], 'tag in en')

    def test_wikidata_has_the_newest_score_of_the_critics(self):
        self.assertEqual(self.resolver.resolve(self.english).body['rotten tomatoes critics score'], 96)

    def test_an_article_is_fetched_only_when_asked_for_and_then_kept(self):
        article = '/c/en/wikipedia/movie/Q104123'
        self.resolver.resolve(self.english)
        self.assertFalse(self.exists(article))
        body = self.resolver.resolve(article).body
        self.assertEqual((body['article title'], body['article introduction'], body['article plot']), ('Unforgiven', 'A film.\nA western.', 'In Big Whiskey.'))
        self.assertIn('In Alberta.', body['article text'])
        self.assertEqual(body['wikipedia url'], 'https://en.wikipedia.org/wiki/Unforgiven')
        self.assertTrue(self.exists(article))
        # it doesn't disturb what is already known
        self.assertTrue(self.exists(self.english))
        # and it is not asked for again
        saved = ANSWER.copy()
        ANSWER.clear()
        try: self.assertEqual(self.resolver.resolve(article).body['article title'], 'Unforgiven')
        finally: ANSWER.update(saved)

    def test_a_newer_article_replaces_the_one_that_was_kept(self):
        from datetime import datetime, timedelta
        article = '/c/en/wikipedia/movie/Q104123'
        context = { 'job execution': { 'started': datetime.utcnow() + timedelta(days=1) }, 'task execution': { 'task': { 'sync': True } } }
        before = self.resolver.resolve(article).body['article introduction']
        address = [ k for k in ANSWER if 'explaintext' in k ][0]
        saved = ANSWER.pop(address)
        try:
            # without an answer the old one stays
            self.assertEqual(self.resolver.resolve(article, None, context).body['article introduction'], before)
            self.assertEqual(self.resolver.resolve(article).body['article introduction'], before)
            ANSWER[address] = { 'query': { 'pages': [ { 'title': 'Unforgiven', 'fullurl': 'https://en.wikipedia.org/wiki/Unforgiven', 'extract': 'Newer.' } ] } }
            self.assertEqual(self.resolver.resolve(article).body['article introduction'], before)
            self.assertEqual(self.resolver.resolve(article, None, context).body['article introduction'], 'Newer.')
        finally: ANSWER[address] = saved
        body = self.resolver.resolve(article).body
        self.assertEqual((body['article introduction'], body['article plot']), ('Newer.', None))
        self.assertEqual(self.count('wikipedia_movie'), 1)

    def refresh(self, uri):
        from datetime import datetime, timedelta
        return self.resolver.resolve(uri, None, { 'job execution': { 'started': datetime.utcnow() + timedelta(days=1) }, 'task execution': { 'task': { 'sync': True } } })

    def sources(self):
        # what came from outside or by hand. Everything else is made from it
        database = self.env.repository.database
        return { d['head']['canonical']: json.dumps(d['body'], sort_keys=True, default=str)
            for n in database.list_collection_names() for d in database[n].find({}) if 'head' in d and d['head']['canonical'].startswith('/c/') }

    def test_a_refresh_without_an_answer_loses_nothing(self):
        self.correct(movie_title='Mine')
        article = '/c/en/wikipedia/movie/Q104123'
        def page():
            # made again from what is stored
            self.resolver.remove(self.english)
            return json.dumps(self.resolver.resolve(self.english).body, sort_keys=True, default=str)
        self.resolver.resolve(article)
        known, before = page(), self.sources()
        saved = ANSWER.copy()
        lost = {}
        for silent in [ [ k ] for k in saved ] + [ list(saved) ]:
            for k in silent: del ANSWER[k]
            try:
                for uri in (self.english, article): self.refresh(uri)
                after = self.sources()
                name = silent[0] if len(silent) == 1 else 'all of them'
                for k in before:
                    if before[k] != after.get(k): lost[name, k] = (before[k], after.get(k))
                if page() != known: lost[name, 'page'] = True
            finally: ANSWER.update(saved)
            for uri in (self.english, article): self.refresh(uri)
        self.assertEqual(lost, {})

    def test_a_refresh_asks_once_in_a_job_and_again_in_the_next(self):
        import service
        from datetime import datetime
        uri, asked, answer = '/c/en/tmdb/movie/33', [], service.urlopen
        def count(request, timeout=None):
            asked.append(request.full_url)
            return answer(request, timeout)

        def job(tasks):
            time.sleep(0.01)
            started = datetime.utcnow()
            for i in range(tasks):
                time.sleep(0.01)
                # a task starts later than what the one before it fetched
                self.resolver.resolve(uri, None, { 'job execution': { 'started': started }, 'task execution': { 'started': datetime.utcnow(), 'task': { 'sync': True } } })

        self.resolver.resolve(uri)
        with unittest.mock.patch.object(service, 'urlopen', count):
            job(3)
            self.assertEqual(len(asked), 1)
            job(3)
            self.assertEqual(len(asked), 2)

    def test_an_address_without_an_answer_is_asked_once_in_a_job(self):
        import service
        from datetime import datetime
        from ontology import Ontology
        from jobqueue import Job, Task
        asked, answer, down, silent = [], service.urlopen, [ True ], []
        def count(request, timeout=None):
            asked.append(request.full_url)
            if down: raise service.URLError('down')
            return answer(request, timeout)

        def job(uri, sync):
            # a real job and real tasks, that are never run
            j = Job(SimpleNamespace(env=self.env, ontology={ 'cores': 1 }), Ontology(self.env, 'ns/system/job/execution', { 'job': { 'action': 'get' } }))
            time.sleep(0.01)
            j.node['started'] = datetime.utcnow()
            found = []
            for i in range(3):
                task = Task(j, Ontology(self.env, 'ns/system/task', { 'action': 'get', 'sync': sync }))
                self.assertIs(task.context['unanswered'], j.unanswered)
                found.append(self.resolver.resolve(uri, None, task.context))
            self.assertNotIn('unanswered', j.document.node['body'])
            silent.append([ answered for answered in j.unanswered.values() ])
            return found

        with unittest.mock.patch.object(service, 'urlopen', count):
            # something new, and something stored that a refresh asks for again
            self.assertEqual(job('/c/en/tmdb/movie/1', False), [ None ] * 3)
            self.assertEqual(len(asked), 1)
            self.assertNotIn(None, job('/c/en/tmdb/movie/33', True))
            self.assertEqual(len(asked), 2)

            # it was only down for a moment
            down.clear()
            self.assertNotIn(None, job('/c/en/tmdb/movie/1', False))
            self.assertEqual(len(asked), 3)
            # a server that is down has not answered, which is not the same as an answer with nothing in it
            self.assertEqual(silent, [ [ False ], [ False ], [] ])

    def test_files_of_an_unknown_work_ask_for_it_once(self):
        import service
        from jobqueue import ResourceJob
        from ontology import Ontology
        asked, answer = [], service.urlopen
        def count(request, timeout=None):
            asked.append(request.full_url)
            return answer(request, timeout)
        folder = os.path.join(self.home, 'unknown')
        os.mkdir(folder)
        for name in ('tmdb404 a.en.srt', 'tmdb404 b.en.srt', 'tmdb404 c.srt'): open(os.path.join(folder, name), 'w').close()
        with unittest.mock.patch.object(service, 'urlopen', count):
            for i in range(2):
                # the files are found before there is any task
                queue = SimpleNamespace(env=self.env, ontology={ 'cores': 1 })
                job = ResourceJob(queue, Ontology(self.env, 'ns/system/job/execution', { 'job': { 'action': 'update', 'scan path': [ folder ], 'recursive': True } }))
                job.load()
                self.assertEqual(len(job.node['ignored']), 3)
                self.assertEqual(len(asked), i + 1)

    def test_a_work_without_an_article_has_none(self):
        self.assertIsNone(self.resolver.resolve('/c/he/wikipedia/movie/Q104123'))
        self.assertEqual(self.count('wikipedia_movie'), 0)

    def test_a_correction_is_the_last_word_and_the_rest_stays(self):
        self.correct(movie_title='Mine')
        document = self.resolver.resolve(self.english)
        self.assertEqual((document.body['movie title'], document.body['tagline']), ('Mine', 'tag in en'))

    def test_saving_a_correction_drops_the_knowledge(self):
        self.resolver.resolve(self.english)
        self.resolver.resolve(self.hebrew)
        self.correct(movie_title='Mine')
        self.assertEqual((self.exists(self.english), self.exists(self.hebrew)), (False, False))

    def test_a_deleted_correction_is_withdrawn(self):
        self.correct(movie_title='Mine')
        self.resolver.remove(self.local)
        self.assertEqual(self.title(self.english), 'Unforgiven')

    def test_deleting_a_source_drops_what_was_made_from_it_and_never_the_home(self):
        self.resolver.resolve(self.english)
        self.resolver.remove('/c/en/tmdb/movie/33')
        self.assertFalse(self.exists(self.english))
        self.assertTrue(self.exists(self.movie.canonical))
        self.assertTrue(self.exists(self.local))

    def test_a_language_is_only_dropped_by_its_own_source(self):
        self.resolver.resolve(self.english)
        self.resolver.resolve(self.hebrew)
        self.resolver.remove('/c/he/tmdb/movie/33')
        self.assertEqual((self.exists(self.english), self.exists(self.hebrew)), (True, False))

    def test_a_source_without_a_language_drops_them_all(self):
        self.resolver.resolve(self.english)
        self.resolver.resolve(self.hebrew)
        self.resolver.remove('/c/tmdb/movie/33/image')
        self.assertEqual((self.exists(self.english), self.exists(self.hebrew)), (False, False))

    def test_a_language_does_not_overwrite_another(self):
        self.assertEqual(self.title(self.english), 'Unforgiven')
        self.assertEqual(self.title(self.hebrew), 'בלתי נסלח')
        self.assertEqual(self.resolver.locate('/c/en/tmdb/movie/33').body['movie title'], 'Unforgiven')

    def test_a_work_nobody_knows_leaves_nothing_behind(self):
        count = lambda: { name: self.env.repository.database[name].count_documents({}) for name in self.env.repository.database.list_collection_names() }
        before = count()
        for i in range(2): self.assertIsNone(self.resolver.resolve('/h/movie/tmdb/404'))
        self.assertEqual(count(), before)

    def test_a_file_is_read_again_only_after_it_changed(self):
        from datetime import datetime
        from jobqueue import Scanner
        from material import Resource
        from ontology import Ontology
        from module.multimedia.service.fragment import FragmentHandler
        path = os.path.join(self.home, 'tmdb33 x.en.srt')
        slide = '1\n00:00:01,000 --> 00:00:02,000\n{}\n'
        read, reading = [], FragmentHandler.read
        def count(handler, query):
            read.append(query.location['path'])
            return reading(handler, query)

        def look(sync=False, job=None):
            # what every run does first
            location = Scanner(self.env, Ontology(self.env, 'ns/system/scanner', { 'scan path': [ path ] })).results[0]
            resource = Resource.create(self.env, location, { 'job execution': { 'started': job or datetime.utcnow() }, 'task execution': { 'task': { 'sync': sync } } })
            words = str(resource.stream[0]['content'])
            return words, self.resolver.resolve(location['asset uri'])

        with unittest.mock.patch.object(FragmentHandler, 'read', count):
            with open(path, 'w') as f: f.write(slide.format('hello'))
            words, files = look()
            self.assertIn('hello', words)
            self.assertEqual(len(files.body['references']), 1)
            # nothing happened in between, so there is nothing to do
            self.assertEqual(look(), (words, files))
            self.assertEqual(len(read), 1)

            # the same size, at another time
            with open(path, 'w') as f: f.write(slide.format('there'))
            os.utime(path, (1, 1))
            words, again = look()
            self.assertIn('there', words)
            self.assertNotEqual(again, files)
            self.assertEqual(look(), (words, again))
            self.assertEqual(len(read), 2)

            # one task reads what an earlier task of the same job wrote, although the record is newer than the job
            job = datetime.utcnow()
            time.sleep(0.01)
            look(True, job)
            self.assertEqual(len(read), 3)
            look(True, job)
            self.assertEqual(len(read), 3)
            with open(path, 'w') as f: f.write(slide.format('again'))
            os.utime(path, (2, 2))
            self.assertIn('again', look(True, job)[0])
            self.assertEqual(len(read), 4)

    def test_a_home_has_no_language(self):
        self.assertNotIn('language', dict(self.movie.genealogy))

    def test_an_id_in_a_local_document_reaches_the_home(self):
        self.resolver.resolve(self.english)
        local = self.resolver.resolve(self.local)
        local.genealogy['itunes movie id'] = 5
        self.resolver.save(local)
        self.assertEqual(self.resolver.locate('/h/movie/itunes/5').canonical, self.movie.canonical)
        self.assertFalse(self.exists(self.english))

    def clear(self, simulated=False, **option):
        from module.core.queue.table import TableTask
        class Clear(TableTask):
            simulated = False
            ontology = { 'clear {}'.format(k): option.get(k, False) for k in ('resource', 'local', 'home') }
            repository = self.env.repository
            def __init__(self): pass
        Clear.simulated = simulated
        task = Clear()
        task.tables = list(self.env.table.values())
        task.clear()

    def count(self, name):
        return self.env.repository.database[name].count_documents({})

    def fill(self):
        # a movie with everything there is about it, a correction and a crawled file
        self.correct(movie_title='Mine')
        self.resolver.resolve(self.english)
        self.env.repository.database.medium_resource.insert_one({ 'head': { 'canonical': '/m/resource/x', 'alternate': ['/m/resource/x'] } })
        self.env.repository.database.system_job_history.insert_one({ 'head': { 'canonical': '/q/x', 'alternate': ['/q/x'] } })

    def test_clearing_keeps_what_can_not_be_made_again(self):
        self.fill()
        before = dict(self.resolver.locate('/h/movie/tmdb/33').genealogy)
        self.clear()
        for name in ('tmdb_movie', 'tmdb_movie_rating', 'wikidata_movie', 'knowledge_movie', 'knowledge_movie_image'): self.assertEqual(self.count(name), 0, name)
        for name in ('local_movie', 'medium_resource', 'system_job_history'): self.assertEqual(self.count(name), 1, name)
        self.assertEqual(dict(self.resolver.locate('/h/movie/tmdb/33').genealogy), before)
        document = self.resolver.resolve(self.english)
        self.assertEqual((document.body['movie title'], document.body['tagline']), ('Mine', 'tag in en'))

    def test_clearing_more_has_to_be_asked_for(self):
        self.fill()
        self.clear(resource=True)
        self.assertEqual([ self.count(n) for n in ('medium_resource', 'local_movie', 'home') ], [0, 1, 1])
        self.fill()
        self.clear(local=True)
        self.assertEqual([ self.count(n) for n in ('medium_resource', 'local_movie', 'home') ], [1, 0, 1])

    def test_clearing_homes_takes_the_files_and_never_gives_a_number_twice(self):
        self.fill()
        self.clear(home=True)
        self.assertEqual([ self.count(n) for n in ('medium_resource', 'local_movie', 'home') ], [0, 1, 0])
        self.assertGreater(self.resolver.resolve('/h/movie/tmdb/33').genealogy['home id'], self.movie.genealogy['home id'])

    def test_clearing_can_be_simulated(self):
        self.fill()
        known = self.count('tmdb_movie')
        self.clear(simulated=True, resource=True, local=True, home=True)
        self.assertGreater(known, 0)
        self.assertEqual([ self.count(n) for n in ('tmdb_movie', 'medium_resource', 'local_movie', 'home') ], [known, 1, 1, 1])

    def test_a_refresh_keeps_a_correction(self):
        from datetime import datetime, timedelta
        self.correct(movie_title='Mine')
        context = { 'job execution': { 'started': datetime.utcnow() + timedelta(days=1) }, 'task execution': { 'task': { 'sync': True } } }
        self.resolver.resolve(self.local, None, context)
        self.assertEqual(self.resolver.locate(self.local).body['movie title'], 'Mine')

if __name__ == '__main__':
    unittest.main()
