# -*- coding: utf-8 -*-

from service import ResourceHandler
from ontology import Ontology, Document

class HomeHandler(ResourceHandler):
    def __init__(self, resolver, node):
        ResourceHandler.__init__(self, resolver, node)

    def fetch(self, query):
        resolved = False
        self.assign_key(query.genealogy, 'uuid', 'local', query.branch)
        if 'depend' in query.match:
            query.genealogy['language']
            try:
                dependee = self.resolver.resolve(query.match['depend'].format(**dict(query.genealogy)), query.genealogy, query.context)
            except KeyError as e:
                self.log.debug('failed to assemble remote URL for %s because parameter %s was missing.', query.uri, e)
            else:
                if dependee is not None:
                    query.discover(dependee.genealogy)
                    resolved = True

        query.unknown = not resolved and query.result is None
        if not query.unknown:
            query.sources.append(Ontology.clone(query.genealogy))

    def collect(self, query):
        # a work nobody knows gets no home, and then there is nothing to correct by hand either
        if not query.unknown: ResourceHandler.collect(self, query)

    def parse(self, query):
        for source in query.sources:
            entry = {
                'branch':query.branch,
                'record': Document(self.env, query.branch['namespace'], {
                    'head': {
                        'genealogy': query.genealogy.project('ns/service/genealogy')
                    }
                })
            }
            # A language is only borrowed to ask a source. A home is the same in all of them.
            del entry['record'].genealogy['language']
            query.add_entry(entry)
