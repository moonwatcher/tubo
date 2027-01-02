# -*- coding: utf-8 -*-

import json
import os

from datetime import datetime, timedelta

from module.core.service.crawler import CrawlHandler
from module.multimedia.text import Menu
from ontology import Ontology
from command import Command
from error import *

def modified_date(path):
    # when a file was last written, as exactly as the database keeps a date
    return datetime(1970, 1, 1) + timedelta(milliseconds=os.stat(path).st_mtime_ns // 1000000)

class ContainerHandler(CrawlHandler):
    # Describes a file with mp4kit, that already speaks the vocabulary of ns/medium/resource
    def __init__(self, resolver, node):
        CrawlHandler.__init__(self, resolver, node)

    def crawl(self, query):
        self.log.debug('crawling %s', query.location['path'])
        # asked first, so that a file that is written while it is read looks changed the next time
        modified = modified_date(query.location['path'])
        content = self.read(query)
        body = Ontology(self.env, 'ns/medium/resource')
        body['meta'] = self.adopt('ns/medium/resource/meta', content['meta'])
        body['meta']['modified date'] = modified
        body['stream'] = []
        for node in content['stream']:
            stream = self.make_stream(query, node)
            if stream is not None: body['stream'].append(stream)
        self.normalize(query, body)
        query.sources.append(body)

    def read(self, query):
        if query.context is None:
            raise InvalidResourceError('{} was not crawled yet, and that takes a task'.format(query.location['path']))

        command = Command('mp4kit', query.context)
        if not command.valid:
            raise InvalidResourceError('mp4kit is needed to read {}'.format(query.location['path']))
        command.ontology['positional'] = [ 'read', query.location['path'] ]
        # reading changes nothing, so a simulated task reads too
        command.node['debug'] = False
        command.execute()
        return json.loads(command.output)

    def make_stream(self, query, node):
        kind = self.env.enumeration['stream kind'].find(node['stream kind'])
        if kind is None:
            self.log.debug('ignoring a stream of unknown kind %s in %s', node['stream kind'], query.location['path'])
            return None

        chapter = node.pop('chapter', None)
        stream = self.adopt(kind.node['namespace'], node)
        if chapter is not None: stream['content'] = Menu.from_chapter(chapter).node

        # und is how a container says it does not know
        if node.get('language') == 'und': dict.pop(stream, 'language', None)
        return stream

    def adopt(self, namespace, node):
        # the names are already those of the namespace, only a date is not a date in JSON
        result = Ontology(self.env, namespace)
        for k, v in node.items():
            prototype = result.namespace.find(k)
            if prototype is None: self.log.debug('%s does not have %s', namespace, k)
            else: result[k] = prototype.cast(v) if prototype.type == 'date' else v
        return result

    def normalize(self, query, body):
        # one stream is what the file is about, and has the most data of its kind
        essence = query.location['essence']
        candidate = [ s for s in body['stream'] if s['stream kind'] == essence ]
        if candidate:
            primary = max(candidate, key=lambda s: ((s['width'] or 0) * (s['height'] or 0) if essence in ('video', 'image') else 0, s['bit rate'] or 0))
            primary['primary'] = True
            if essence in ('video', 'image'):
                for k in ('width', 'height'): body['meta'][k] = primary[k]
