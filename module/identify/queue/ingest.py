# -*- coding: utf-8 -*-

# Takes the files that identify recognized into the library. It is prepare, told what each file is instead of reading it
# from the name. The file itself stays where it is, with its own name, because it may still be shared.

import os

from datetime import datetime

from jobqueue import Job
from ontology import Document, Ontology
from module.identify.queue.identify import title_of, write_question
from module.multimedia.queue.container import ContainerJob, ContainerTask
from error import *

class IngestJob(ContainerJob):
    @property
    def table(self):
        return self.env.repository.database['identify_file']

    def load(self):
        Job.load(self)
        self.file, self.trouble = {}, {}
        place = self.ontology['scan path'] or ()
        for f in self.table.find({ 'state': { '$in': [ 'identified', 'upgrade' ] } }).sort('path', 1):
            path = f['path']
            if place and not any([ path == p or path.startswith(os.path.join(p, '')) for p in place ]): continue
            if not os.path.isfile(path):
                self.log.warning('%s is not there any more', path)
                continue
            status = os.stat(path)
            if [ status.st_size, int(status.st_mtime) ] != [ f['size'], f['modified'] ]:
                self.log.warning('%s changed after it was identified, so identify has to look at it again', path)
                continue
            try: task = IngestTask(self, self.instruction(f), self.locate(f), f)
            except TuboError as e: self.trouble[path] = (f, str(e))
            else:
                self.file[path] = f
                self.push(task)
        if not self.file and not self.trouble: self.log.info('there is nothing to take in')

    def instruction(self, f):
        o = self.ontology.project('ns/system/task')
        o['action'] = 'prepare'
        if f.get('replace'): o['overwrite'] = True
        return o

    def locate(self, f):
        # the same that a scan finds for a file with the id in its name
        directory, name = os.path.split(f['path'])
        extension = os.path.splitext(name)[1].lower()
        if extension not in ('.mkv', '.mp4'): raise InvalidResourceError('a file of the kind {} can not be packed'.format(extension[1:]))

        known = f['name'] + extension
        location = self.env.repository.resolve_inode(Ontology(self.env, 'ns/medium/resource/url/decode', {
            'path': os.path.join(directory, known), 'inode type': 'file', 'dirname': directory, 'basename': known
        }), { 'unanswered': self.unanswered })
        if location is None: raise UnresolvableResourceError('{} does not lead to a work'.format(f['name']))

        # and the rest is about the real one
        for word in ('path digest', 'resource uri', 'path'): del location[word]
        location['basename'] = name
        location['path'] = f['path']
        return location

    def unload(self):
        # whatever did not end up in the library is on the list, and is not tried again by itself
        for task in list(self.journal['task'].values()):
            f = getattr(task, 'file', None)
            if f is not None and f['path'] in self.file:
                reason = [ str(e) for e in dict.get(task.node, 'errors') or () ]
                if reason and f['path'] not in self.trouble: self.trouble[f['path']] = (f, reason[0])
        for path, f in self.file.items(): self.trouble.setdefault(path, (f, 'it was not finished'))

        if not self.simulated:
            for path, (f, reason) in self.trouble.items():
                self.table.update_one({ 'path': path }, { '$set': { 'state': 'failed', 'before': f['state'], 'updated': datetime.utcnow() }, '$unset': { 'replace': '' } })
                write_question(self.env, 'failed {}'.format(path), 'failed', title_of(f['read']), 'it was not taken in, because ' + reason, [ { 'path': path, 'detail': None } ], [])
        ContainerJob.unload(self)

class IngestTask(ContainerTask):
    def __init__(self, job, ontology, location, file):
        ContainerTask.__init__(self, job, ontology, location)
        self.file = file
        self.last = False

    def prepare(self):
        # said now and not after everything was taken out of a big file
        if self.ontology['preset'] == 'default' and not self.ontology['overwrite']:
            override = { 'routing type': 'repository', 'kind': self.ontology['kind'] or self.resource.target() }
            volume = self.ontology['volume'] or self.volume(self.resource)
            if volume is not None: override['volume'] = volume
            product = self.produce(self.origin('repository'), override)
            self.forget(product)
            if product.path and os.path.exists(product.path): raise NoOverwriteError(product.path)
        self.perform()

    def chain(self):
        last = ContainerTask.chain(self)
        last.last = True
        return last

    def make_follower(self, change, location):
        # replacing was allowed for this one file, and not for the whole job
        change = dict({ 'overwrite': self.ontology['overwrite'] }, **change)
        task = ContainerTask.make_follower(self, change, location)
        return IngestTask(self.job, task.ontology, location, self.file)

    def unload(self):
        # recorded for each file as it is done, and before the job can end
        if self.last and self.valid and not self.simulated:
            if self.products and all([ p.exists for p in self.products ]): self.finish()
            else: self.abort('nothing was made of it')
        ContainerTask.unload(self)

    def finish(self):
        self.job.table.update_one({ 'path': self.file['path'] }, { '$set': { 'state': 'in the library', 'product': self.products[0].path, 'updated': datetime.utcnow() }, '$unset': { 'replace': '' } })
        self.job.file.pop(self.file['path'], None)
        self.log.info('%s is in the library as %s', self.file['path'], self.products[0].path)

        # The pieces are packed now. Left behind, they would fill the disk and get into the next thing made of this work.
        digest = self.resource.location['path digest']
        cursor = self.env.repository.database['medium_resource'].find({ 'head.genealogy.resource path digest': digest, 'head.genealogy.routing type': 'fragment', 'head.genealogy.host': self.env.host })
        for record in list(cursor):
            piece = Document(self.env, None, record)
            path = piece.genealogy['path']
            if path and os.path.exists(path):
                os.remove(path)
                self.env.clean_path(path)
            self.env.resolver.remove(piece.canonical)

        # and the download is not one of the files of the library
        self.env.resolver.remove(self.resource.uri)
