# -*- coding: utf-8 -*-

# What TMDb knows, asked through tubo's own searches and documents, in the few words judge.py needs

from ontology import Ontology
from module.identify.name import same
from error import *

class Source(object):
    def __init__(self, env, context, language):
        self.env = env
        self.context = context
        self.language = language
        self.known = {}

    def resolve(self, uri, location=None):
        # once for a question, however many files it is about
        key = (uri, repr(sorted((location or {}).items(), key=str)))
        if key not in self.known:
            before = self.silent()
            found = self.env.resolver.resolve(uri, Ontology(self.env, 'ns/service/genealogy', location) if location else None, self.context)
            # No answer isn't the same as an answer with nothing in it. It says nothing about the file, so nothing may be decided.
            if self.silent() - before: self.known[key] = NetworkError('TMDb did not answer {}'.format(uri))
            else: self.known[key] = found
        if isinstance(self.known[key], NetworkError): raise self.known[key]
        return self.known[key]

    def silent(self):
        return set([ address for address, answered in self.context['unanswered'].items() if not answered ]) if self.context is not None else set()

    def original(self, uri):
        document = self.resolve(uri)
        return (document.get('original') or {}) if document is not None else {}

    def search(self, kind, word, title, year):
        location = { word: title }
        if year is not None: location['release year'] = year
        found = self.resolve('/c/{}/tmdb/{}/search'.format(self.language, kind), location)
        return [ r['genealogy'] for r in found.body['references'] or () ] if found is not None else []

    def year(self, date):
        return int(date[:4]) if date else None

    def movie(self, number):
        m = self.original('/c/{}/tmdb/movie/{}'.format(self.language, number))
        if m: return { 'id': m['id'], 'title': m['title'], 'original title': m.get('original_title'), 'year': self.year(m.get('release_date')), 'runtime': m.get('runtime') }

    def movies(self, title, year):
        # a film can be dated a year off, so look without the year when the title isn't among those of that year
        result = [ self.movie(g['tmdb movie id']) for g in self.search('movie', 'movie title', title, year) ]
        result = [ m for m in result if m ]
        if year is not None and not any([ same(title, m['title']) or same(title, m['original title']) for m in result ]):
            more = [ self.movie(g['tmdb movie id']) for g in self.search('movie', 'movie title', title, None) ]
            result.extend([ m for m in more if m and m['id'] not in [ r['id'] for r in result ] ])
        return result

    def other_titles(self, number):
        return [ t['title'] for t in self.original('/c/tmdb/movie/{}/alternative'.format(number)).get('titles', ()) ]

    def show(self, number):
        s = self.original('/c/{}/tmdb/tv/show/{}'.format(self.language, number))
        if s: return { 'id': s['id'], 'title': s['name'], 'original title': s.get('original_name'), 'year': self.year(s.get('first_air_date')), 'seasons': [ e['season_number'] for e in s.get('seasons', ()) ] }

    def shows(self, title, year):
        result = [ self.show(g['tmdb tv show id']) for g in self.search('tv/show', 'tv show name', title, None) ]
        return [ s for s in result if s ]

    def season(self, show, number):
        s = self.original('/c/{}/tmdb/tv/season/{}/{}'.format(self.language, show, number))
        return [ { 'number': e['episode_number'], 'title': e['name'], 'runtime': e.get('runtime') } for e in s.get('episodes', ()) ]
