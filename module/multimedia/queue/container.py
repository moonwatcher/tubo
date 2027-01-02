# -*- coding: utf-8 -*-

import os
import threading

from datetime import datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from jobqueue import ResourceJob, ResourceTask, Scanner
from material import Resource
from ontology import Ontology, Document
from module.multimedia.material import fit
from error import *

class ContainerJob(ResourceJob):
    def __init__(self, queue, node):
        ResourceJob.__init__(self, queue, node)
        self.claimed = set()

        # pictures are fetched one at a time, and no more of them once the service didn't answer
        self.downloading = threading.Lock()
        self.reachable = True

    def make_task(self, location):
        return ContainerTask(self, self.ontology, location)

    def claim(self, path):
        # two tracks can lead to the same file, and the first one makes it
        with self.token:
            if path in self.claimed: return False
            self.claimed.add(path)
            return True

class ContainerTask(ResourceTask):
    def __init__(self, job, ontology, location):
        # asked before anything else, because looking a profile up deduces 'default' when none was given
        self.named = dict.__contains__(ontology, 'profile')
        ResourceTask.__init__(self, job, ontology, location)
        self.transform = None

    def load(self):
        ResourceTask.load(self)
        if self.valid:
            if not self.resource.local or not self.resource.exists:
                raise InvalidResourceError('{} is not a file on this host'.format(self.resource.path))

            setting = self.preset['action'][self.ontology['action']]
            if setting:
                if self.ontology['action'] == 'update' and self.ontology['download']: self.download(setting)
                self.transform = Transform(self.resource, self.context)
                self.transform.apply(setting)
                if self.ontology['action'] == 'update' and not any([ pivot.stream for pivot in self.transform.pivot ]):
                    self.log.info('the library has nothing to put in %s', self.resource.path)
                    self.action = self.rest
                elif self.ontology['action'] == 'explode' and not any([ pivot.stream for pivot in self.transform.pivot ]):
                    # a file without subtitles and chapters can still be packed
                    self.log.info('there is nothing to take out of %s', self.resource.path)
                    self.action = self.rest
                elif not any([ pivot.stream for pivot in self.transform.pivot ]):
                    raise InvalidResourceError('preset {} finds nothing to {} in {}'.format(self.ontology['preset'], self.ontology['action'], self.resource.path))

    def perform(self):
        getattr(self.resource, self.ontology['action'])(self)

    def rest(self): pass

    prepare = explode = implode = transcode = update = tag = optimize = perform

    # making files

    def fragment(self, stream):
        # a piece of this file, in the temporary workspace
        override = {
            'routing type': 'fragment',
            'host': self.env.host,
            'resource path digest': self.resource.location['path digest'],
            'stream order': stream['stream order'] or 0,
            'kind': stream['kind'],
            'language': stream['language'] or self.resource.location['language']
        }
        # it was made from this very file, so an older one is no loss
        return self.claim(self.produce(self.resource.origin, override), True)

    def produce_once(self, **override):
        override.setdefault('routing type', self.ontology['routing type'] or 'repository')
        if not self.named and self.transform is not None:
            # a preset names the variation it makes
            for pivot in self.transform.pivot:
                if pivot.profile is not None: override['profile'] = pivot.profile

        origin = self.origin(override['routing type'])

        # a piece stays in the temporary workspace of the host that makes it
        if override['routing type'] == 'fragment': override['host'] = self.env.host

        # without a volume a file stays on the one it is on
        volume = self.ontology['volume'] or self.volume(self.resource)
        if volume is not None: override['volume'] = volume
        return self.claim(self.produce(origin, override), self.ontology['overwrite'] or override['routing type'] == 'fragment')

    # pictures

    def download(self, setting):
        # Fetch a picture the preset looks for, only when the library has none of those it would take
        for template in setting['transform']:
            wanted = [ branch for branch in template['branch'] if branch.get('kind') == 'png' ]
            if not wanted: continue
            with self.job.downloading:
                library = Transform(self.resource, self.context).space()
                if any([ resource.location.match(branch) for resource in library for branch in wanted ]): continue
                for branch in wanted:
                    poster = self.poster(branch.get('language'))
                    if poster is not None:
                        self.fetch(poster, branch)
                        break
                else: self.log.info('no poster is known for %s', self.resource.path)

    def poster(self, language):
        # the one people liked best, and of those the one most people voted for
        knowledge = self.resource.knowledge
        candidate = [
            picture for picture in (knowledge.body['pictures'] if knowledge is not None else None) or ()
            if picture['image class'] == 'poster' and picture['language'] == language and picture['image url']
        ]
        if candidate: return max(candidate, key=lambda p: (p['tmdb vote average'] or 0, p['tmdb vote count'] or 0))

    def fetch(self, poster, branch):
        override = dict({ 'routing type': 'repository' }, **branch)
        volume = self.ontology['volume'] or self.volume(self.resource)
        if volume is not None: override['volume'] = volume

        product = self.produce(self.origin('repository'), override)
        url = self.env.service['tmdb']['remote image base'] + poster['image url']
        if not product.path:
            self.forget(product)
            raise UnresolvableResourceError('not enough is known to decide where the poster of {} goes'.format(self.resource.path))

        # A picture that was put there by hand. Its place says which profile it is, what was known about it did not.
        if os.path.exists(product.path):
            if not self.simulated: self.env.resolver.remove(product.uri)
            product.node
        elif self.simulated:
            self.log.info('would fetch %s to %s', url, product.path)
            self.forget(product)
        elif self.job.reachable and url not in self.job.unanswered and self.save(url, poster, product):
            product.node
        else: self.forget(product)

    def save(self, url, poster, product):
        # the file goes ahead without a cover when there is a problem
        original = os.path.join(self.node['work directory'], os.path.basename(poster['image url']))
        complete = product.path + '.new'
        try:
            self.env.prepare_directory(self.node['work directory'])
            self.log.info('fetching %s', url)
            with urlopen(Request(url, None, { 'User-Agent': 'home-media-library/1.0' }), timeout=60) as response: content = response.read()
            with open(original, 'wb') as f: f.write(content)
            self.env.prepare_to_write_to_path(product.path)
            self.resource.run(self, 'ffmpeg', [ '-y', '-v', 'error', '-i', original ] + fit(poster, self.picture_size()) + [ '-f', 'image2', '-c:v', 'png', complete ])
            os.replace(complete, product.path)
            return True
        except (OSError, HTTPException, TuboError) as e:
            # one picture that is gone says nothing about the others
            if not isinstance(e, TuboError) and not (isinstance(e, HTTPError) and e.code == 404): self.job.reachable = False
            self.job.unanswered.setdefault(url, False)
            self.log.warning('no poster for %s, %s: %s', self.resource.path, url, e)
            return False
        finally:
            for path in (original, complete):
                if os.path.exists(path): os.remove(path)
            self.env.clean_path(product.path)

    def picture_size(self):
        # the same as for a picture that is transcoded by this preset
        for template in (self.preset['action'].get('transcode') or {}).get('transform', ()):
            if any([ branch.get('kind') == 'jpg' for branch in template['branch'] ]):
                for rule in template['track']: return rule.get('override') or {}
        return {}

    def origin(self, routing):
        # what a product inherits from this file, without what is only about the file itself
        origin = Ontology.clone(self.resource.origin)
        for word in ('canonic path', 'fragment dirname', 'fragment basename', 'routing type'): del origin[word]
        for k in ('resource path digest', 'stream order'):
            if routing != 'fragment': del origin[k]
        return origin

    def volume(self, resource):
        # A piece is in the temporary workspace, but belongs with the file it came from. That file is asked first,
        # because a piece is not on any volume and would only get the default one
        if resource.origin['resource path digest'] is not None:
            for sibling in Transform(resource, self.context).space():
                if sibling.location['path digest'] == resource.origin['resource path digest'] and sibling.location['volume'] is not None:
                    return sibling.location['volume']
        return resource.origin['volume']

    def claim(self, product, overwrite):
        if not product.path:
            raise UnresolvableResourceError('not enough is known to decide where the result of {} goes'.format(self.resource.path))

        if not self.job.claim(product.path):
            self.log.warning('%s was already made in this job, ignoring the one from %s', product.path, self.resource.path)
            self.forget(product)
            return None

        if os.path.exists(product.path) and os.path.samefile(product.path, self.resource.path):
            self.forget(product)
            raise InvalidResourceError('{} can not replace the file it is made from'.format(product.path))

        try:
            if not self.simulated: self.env.prepare_to_write_to_path(product.path, overwrite)
        except TuboError:
            self.forget(product)
            raise

        # what is known about a file that is about to be replaced is no longer true
        if not self.simulated: self.env.resolver.remove(product.uri)
        return product

    def forget(self, product):
        # it is not a product of this task after all
        self.products.remove(product)
        self.node['products'].remove(product.location)

    # queueing more work

    def make_follower(self, change, location):
        o = self.job.ontology.project('ns/system/task')
        for k in ('task cores', 'threads', 'method'): del o[k]
        for k, v in change.items(): o[k] = v
        return ContainerTask(self.job, o, location)

    def after(self, task, reference, scope='task'):
        # start when the other completed, and give up when it was aborted
        for status, apply, cardinality in (('completed', 'ready', 'all'), ('aborted', 'aborted', 'any')):
            task.constrain({
                'condition scope': scope,
                'condition cardinality': cardinality,
                'task status': 'pending',
                'task reference': reference,
                'task reference status': status,
                'task status to apply': apply
            })

    def follow(self, stream, product):
        # the preset says what to do next with this piece, and it ends up where this file is.
        # Looking that up later is not safe, because the pieces are worked on at the same time.
        volume = self.ontology['volume'] or self.volume(self.resource)
        for change in dict.get(stream, 'tasks') or ():
            if self.simulated:
                self.log.info('would %s %s', change['action'], product.path)
            else:
                task = self.make_follower(change if volume is None else dict({ 'volume': volume }, **change), product.location)
                task.group = self.group
                self.after(task, self.uuid)
                self.job.push(task)

    def chain(self):
        # what the whole file is made by is the last one, and it is returned
        # explode the file, and implode the pieces after everything that was started for them is done
        explode = self.make_follower({ 'action': 'explode' }, self.location)
        preset = 'fragment' if self.ontology['preset'] == 'default' else self.ontology['preset']
        implode = self.make_follower({ 'action': 'implode', 'preset': preset }, self.location)
        self.after(explode, self.uuid)
        self.after(implode, explode.uuid, 'group')
        self.job.push(explode)
        self.job.push(implode)
        return implode

    # tags

    def tags(self, meta, hd=None):
        # The tags of a file follow from knowledge. What knowledge doesn't have is removed from the file,
        # except for the details of a purchase, which only the file knows.
        # Returns only what has to change, with None for a tag to remove
        knowledge = self.resource.knowledge
        if knowledge is None:
            raise InvalidResourceError('nothing is known about the work in {}'.format(self.resource.path))

        wanted = Ontology(self.env, 'ns/medium/resource/meta/tag')
        for source, allowed in self.sources(knowledge):
            for k, v in source.items():
                if v is not None and (allowed is None or k in allowed): self.collect(wanted, k, v)
        if hd is not None: wanted['hd video'] = hd
        if 'content advisory standard' not in wanted: del wanted['content advisory rating']

        change = {}
        for k in wanted.namespace.element:
            if k not in MEASURED and k not in PURCHASE and wanted[k] != meta.get(k): change[k] = wanted[k]
        return change

    def sources(self, knowledge):
        # an episode is also described by its show, and what it says itself comes last and wins
        result = []
        if knowledge.genealogy['media kind'] == 10:
            uri = self.resource.location.project('ns/service/genealogy')['tv show knowledge uri']
            show = self.env.resolver.resolve(uri, None, self.context) if uri else None
            if show is not None: result.append((show.body, ('genres', 'tv network name', 'networks', 'content advisory rating', 'tv show name')))
        return result + [ (knowledge.genealogy, None), (knowledge.body, None) ]

    def collect(self, wanted, key, value):
        if key == 'genres':
            if value: wanted['genre name'] = value[0]['genre name']
        elif key == 'networks':
            if value: wanted['tv network name'] = value[0]['network name']
        elif key == 'production companies':
            # Apple's list of credits has room for one
            if value: wanted['studio'] = [ value[0]['company name'] ]
        elif key == 'people':
            credit = {}
            for person in value:
                tag = OCCUPATION.get(person['occupation name'])
                if tag is not None and person['person name'] not in credit.setdefault(tag, []): credit[tag].append(person['person name'])
            for k, v in credit.items(): wanted[k] = v
        elif not isinstance(value, (list, dict)):
            wanted[key] = value

# the credits a file has a place for, by the occupation in the knowledge base
OCCUPATION = {
    'Actor': 'actors',
    'Director': 'directors',
    'Co-Director': 'codirectors',
    'Producer': 'producers',
    'Screenplay': 'screenwriters',
    'Writer': 'screenwriters'
}

# measured from the file, worked out from other tags, or about the program that made it. Not for knowledge to say.
MEASURED = set((
    'bit rate', 'encoded by', 'encoding tool', 'height', 'imdb movie id', 'itunextc', 'itunmovi', 'kind', 'language', 'modified date',
    'profile', 'simple name', 'disc position', 'tag date', 'tmdb movie id', 'track position', 'volume', 'width'
))

# who bought the file, when, and in which store
PURCHASE = set(( 'itunes account', 'itunes account type', 'itunes country id', 'purchase date' ))

class Transform(object):
    # Selects the files and the streams that take part in an action, by the pivot and the transform of a preset
    def __init__(self, resource, context):
        self.resource = resource
        self.context = context
        self.pivot = []

    @property
    def env(self):
        return self.resource.env

    def space(self):
        # every known file of the same work, on this host
        result = []
        for attempt in range(10):
            asset = self.env.resolver.resolve(self.resource.location['asset uri'], None, self.context)
            # a file that another task added at this very moment took the list away
            if asset is not None: break
        if asset is not None:
            for reference in asset.body['references'] or ():
                location = Ontology(self.env, 'ns/service/genealogy', reference['genealogy'])
                if location['host'] == self.env.host:
                    resource = Resource.create(self.env, location, self.context)
                    if resource.exists: result.append(resource)
        # always the same order, or the tracks would change places from one time to the next
        return sorted(result, key=lambda resource: resource.path)

    def add(self, resource):
        if not any([ p.resource.uri == resource.uri for p in self.pivot ]):
            self.pivot.append(Pivot(resource))

    def this(self, constraint):
        self.add(self.resource)

    def fragments(self, constraint):
        self.select({ 'resource path digest': self.resource.location['path digest'], 'routing type': 'fragment' })

    def select(self, constraint):
        for resource in self.space():
            if resource.location.match(constraint): self.add(resource)

    def intersect(self, constraint):
        self.pivot = [ p for p in self.pivot if p.resource.location.match(constraint) ]

    def subtract(self, constraint):
        self.pivot = [ p for p in self.pivot if not p.resource.location.match(constraint) ]

    def apply(self, setting):
        # the file itself has to be known, or its own streams can't be selected
        self.resource.body

        for branch in setting['pivot']:
            operator = branch['operator']
            if operator not in ('this', 'fragments', 'select', 'intersect', 'subtract'):
                raise ConfigurationError('unknown pivot operator {}'.format(operator))
            getattr(self, operator)(branch['constraint'] if 'constraint' in branch else {})

        for template in setting['transform']: self.choose(template)

    def choose(self, template):
        # branches are in the order they are preferred
        for branch in template['branch']:
            for pivot in self.pivot:
                if pivot.location.match(branch) and pivot.apply(template) and template['mode'] == 'choose': return

class Pivot(object):
    def __init__(self, resource):
        self.resource = resource
        self.location = Ontology.clone(resource.location)
        self.profile = None
        self.stream = []

    def apply(self, template):
        taken = False
        for rule in template['track']:
            if self.choose(rule): taken = True

        if taken and 'override' in template:
            for k, v in template['override'].items(): self.location[k] = v
            if 'profile' in template['override']: self.profile = template['override']['profile']
        return taken

    def choose(self, rule):
        taken = False
        for branch in rule['branch']:
            for stream in self.resource.stream:
                if stream.match(branch):
                    selected = Ontology.clone(stream)
                    if 'override' in rule:
                        for k, v in rule['override'].items(): selected[k] = v
                    self.stream.append(selected)
                    taken = True
                    if rule['mode'] == 'choose': return True
        return taken
