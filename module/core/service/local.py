# -*- coding: utf-8 -*-

import json
from service import ResourceHandler
from ontology import Ontology, Document

class LocalHandler(ResourceHandler):
    def __init__(self, resolver, node):
        ResourceHandler.__init__(self, resolver, node)

    def save(self, node):
        # An outside id kept in a local document also belongs to the home it corrects.
        # The home goes first, it refuses an id that another home already has.
        branch = self.find(node['head']['canonical'])
        if branch is not None and 'home' in branch:
            try:
                home = self.resolver.locate(branch['home'].format(**dict(node['head']['genealogy'])))
            except KeyError: pass
            else:
                if home is not None:
                    known = dict(home.genealogy)
                    home.genealogy.overlay(node['head']['genealogy'])
                    if dict(home.genealogy) != known: self.resolver.save(home)
        ResourceHandler.save(self, node)

    def fetch(self, query):
        o = Ontology(self.env, query.branch['namespace'])
        # potentially decide eligibility 
        query.sources.append(o)

    def parse(self, query):
        for source in query.sources:
            entry = {
                'branch':query.branch,
                'record': Document(self.env, query.branch['namespace'], {
                    'head': {
                        'genealogy': query.genealogy.project('ns/service/genealogy')
                    },
                    'body': source
                })
            }
            entry['record'].genealogy.absorb(query.location, query.index)
            query.add_entry(entry)
