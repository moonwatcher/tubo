# -*- coding: utf-8 -*-

import re

from urllib.parse import urlencode, unquote, urlparse

from module.multimedia.service.wikidata import WikidataHandler
from ontology import Document

HEADING = re.compile(r'^== *([^=].*?) *== *$', re.MULTILINE)

class WikipediaHandler(WikidataHandler):
    # The article about a work. No document is made from it, so it is only fetched when somebody asks for its address,
    # and then it is kept like any other source.
    def fetch(self, query):
        try:
            item = self.resolver.resolve(query.match['depend'].format(**dict(query.genealogy)), None, query.context)
        except KeyError as e: return
        if item is None: return
        query.discover(item.genealogy)

        # the address as Wikidata gave it, because one can also be deduced when there is no article
        url = dict.get(item.body, 'wikipedia url')
        if url is None: return

        base = self.node['remote base'].format(language=query.genealogy['language'])
        answer = self.ask('{}/w/api.php?{}'.format(base, urlencode({
            'action': 'query', 'format': 'json', 'formatversion': 2, 'redirects': 1, 'prop': 'extracts|info', 'inprop': 'url',
            'explaintext': 1, 'exsectionformat': 'wiki', 'titles': unquote(urlparse(url).path.split('/wiki/', 1)[-1])
        })))
        for page in ((answer or {}).get('query') or {}).get('pages') or ():
            if page.get('extract'): query.sources.append(page)

    def parse(self, query):
        for source in query.sources:
            entry = {
                'branch': query.branch,
                'record': Document(self.env, query.branch['namespace'], {
                    'head': { 'genealogy': query.genealogy.project('ns/service/genealogy') }
                })
            }
            # what comes before the first heading, and then a heading and a text in turns
            part = HEADING.split(source['extract'])
            node = { 'title': source['title'], 'url': source['fullurl'], 'introduction': part[0], 'text': source['extract'] }
            for heading, text in zip(part[1::2], part[2::2]):
                if 'plot' not in node and heading.lower() in self.node['plot heading']: node['plot'] = text
            entry['record'].body.interpret(node, self.name)
            query.add_entry(entry)
