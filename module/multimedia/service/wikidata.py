# -*- coding: utf-8 -*-

import json
import threading
import time

from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from service import ResourceHandler
from ontology import Document

# What a statement of Wikidata is called in the vocabulary of the service. The namespace chooses which are taken.
VALUE = { 'P345': 'imdb_id', 'P4947': 'tmdb_id', 'P4983': 'tmdb_id' }
ITEM = {
    'P915': 'filming_location',
    'P840': 'narrative_location',
    'P2408': 'set_in_period',
    'P166': 'award_received',
    'P921': 'main_subject',
    'P144': 'based_on'
}

class WikidataHandler(ResourceHandler):
    def __init__(self, resolver, node):
        ResourceHandler.__init__(self, resolver, node)
        self.turn = threading.Lock()
        self.last = 0

    def ask(self, url):
        # A public service that asks for patience: one question at a time, not more than one a second, and wait when told to
        request = Request(url, None, { 'Accept': 'application/json', 'User-Agent': 'home-media-library/1.0' })
        with self.turn:
            for attempt in range(3):
                time.sleep(max(0, self.last + 1 - time.monotonic()))
                try:
                    with urlopen(request, timeout=60) as response: return json.loads(response.read().decode('utf8'))
                except HTTPError as e:
                    self.log.warning('Server returned an error when requesting %s: %s', url, e.code)
                    if e.code != 429 and e.code < 500: break
                    wait = e.headers.get('Retry-After') or ''
                    wait = int(wait) if wait.isdigit() else 5 * (attempt + 1)
                    # asked to stay away for longer than anyone would wait for an answer
                    if wait > 60: break
                    time.sleep(wait)
                except (OSError, ValueError) as e:
                    self.log.warning('Could not get an answer when requesting %s: %s', url, e)
                    break
                finally:
                    self.last = time.monotonic()
        return None

    def parse(self, query):
        for source in query.sources:
            node = getattr(self, query.branch['preprocess'])(query, source)
            if node is not None:
                entry = {
                    'branch': query.branch,
                    'record': Document(self.env, query.branch['namespace'], {
                        'head': { 'genealogy': query.genealogy.project('ns/service/genealogy') },
                        'original': node
                    })
                }
                entry['record'].body.interpret(node, self.name)
                entry['record'].genealogy.absorb(entry['record'].body, query.identity)
                query.add_entry(entry)

    def describe(self, query, document):
        # an item that was merged into another answers with the other
        entity = next(iter(document.get('entities', {}).values()), None)
        if entity is None: return None

        language = query.genealogy['language']
        result = { 'id': entity['id'] }
        article = entity.get('sitelinks', {}).get('{}wiki'.format(language))
        if article: result['wikipedia_url'] = article['url']

        item = {}
        for key, claim in entity.get('claims', {}).items():
            value = [ c['mainsnak']['datavalue']['value'] for c in claim if c['rank'] != 'deprecated' and 'datavalue' in c['mainsnak'] ]
            if value and key in VALUE: result[VALUE[key]] = value[0]
            elif value and key in ITEM: item[ITEM[key]] = list(dict.fromkeys([ v['id'] for v in value ]))

        label = self.label(sorted(set([ i for value in item.values() for i in value ])), language)
        for key, value in item.items():
            name = [ label[i] for i in value if i in label ]
            if name: result[key] = name
        return result

    def label(self, item, language):
        # the names of other items, in the language of the document or else in English
        result = {}
        for start in range(0, len(item), 50):
            answer = self.ask('{}/w/api.php?{}'.format(self.node['remote base'], urlencode({
                'action': 'wbgetentities', 'format': 'json', 'props': 'labels', 'languages': '|'.join(dict.fromkeys([ language, 'en', 'mul' ])), 'ids': '|'.join(item[start:start + 50])
            })))
            for key, entity in ((answer or {}).get('entities') or {}).items():
                for l in (language, 'en', 'mul'):
                    if l in entity.get('labels', {}):
                        result[key] = entity['labels'][l]['value']
                        break
        return result
