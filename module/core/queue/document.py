#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import logging
import json
from jobqueue import Job, Task
from ontology import Ontology
from error import *

class DocumentJob(Job):
    def __init__(self, queue, node):
        Job.__init__(self, queue, node)

    def load(self):
        Job.load(self)
        if self.ontology['uris']:
            for uri in self.ontology['uris']:
                self.push(DocumentTask(self, self.ontology.project('ns/system/task'), uri))

class DocumentTask(Task):
    def __init__(self, job, ontology, uri):
        Task.__init__(self, job, ontology)
        self.uri = uri
        self.document = None

        if self.uri is None:
            self.abort('an invalid resource uri was provided')

    def load(self):
        Task.load(self)
        if self.valid:
            self.document = self.env.resolver.resolve(self.uri, self.ontology['genealogy'], self.context)
            if self.document is None:
                self.abort('document {} could not be located'.format(self.uri))

    def get(self):
        try:
            print(json.dumps(self.document, ensure_ascii=False, sort_keys=True, indent=4, default=self.env.default_json_handler))
        except (TuboError) as e:
            self.abort(str(e))

    def set(self):
        if self.ontology['genealogy']:
            self.document['head']['genealogy'].overlay(self.ontology['genealogy'])
            self.env.resolver.save(self.document)
            self.document = self.env.resolver.resolve(self.uri, self.ontology['genealogy'])

        if self.ontology['body path']:
            self.correct(self.read(self.ontology['body path']))

    def read(self, path):
        try:
            with open(path, 'r', encoding='utf8') as f:
                content = json.load(f)
        except (OSError, ValueError) as e:
            raise InvalidResourceError('could not read {} because {}'.format(path, e))

        # accept a whole document, as printed by get, or just its body
        if isinstance(content, dict) and 'head' in content: content = content.get('body')
        if not isinstance(content, dict):
            raise InvalidResourceError('{} does not hold a JSON object'.format(path))
        return content

    def correct(self, content):
        # Knowledge is never edited, it is only made. What is written by hand goes to the local document,
        # and that has only the corrections: the new ones replace the ones that were there.
        document = self.env.resolver.correction(self.document)
        if document is None:
            raise InvalidResourceError('{} has no local document to hold corrections'.format(self.uri))

        namespace = self.env.resolver.find(document.canonical)['namespace']
        unknown = sorted([ k for k in content if k not in self.env.namespace[namespace].element ])
        if unknown:
            raise InvalidResourceError('{} does not have {}'.format(namespace, ', '.join(unknown)))

        body = Ontology(self.env, namespace)
        body.interpret(content)
        document['body'] = body
        self.env.resolver.save(document)
        self.document = document

    def drop(self):
        self.env.resolver.remove(self.uri)
