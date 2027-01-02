# -*- coding: utf-8 -*-

# What can be done to each kind of media file.
# A task calls the method named after its action with itself, and reads its settings from the transform of its preset.

import os
import json

from contextlib import contextmanager

from ontology import Ontology
from material import Resource
from command import Command
from module.multimedia.service.container import modified_date
from module.multimedia.text import Caption, Menu, CaptionFilter
from error import *

def fit(picture, limit):
    # what ffmpeg has to do to make a picture no larger than the preset allows
    size = (picture['width'], picture['height'])
    factor = 1.0
    if limit.get('max length') and max(size) > limit['max length']: factor = limit['max length'] / max(size)
    elif limit.get('min length') and min(size) > limit['min length']: factor = limit['min length'] / min(size)
    argument = [ '-vf', 'scale={}:{}:flags=lanczos'.format(*[ round(e * factor) for e in size ]) ] if factor != 1.0 else []
    return argument + [ '-frames:v', '1', '-update', '1' ]

class Container(Resource):
    @property
    def node(self):
        # What is known about a file is used as long as the file is the same, and read again when it is not
        if self._node is None:
            node = Resource.node.fget(self)
            if node is not None and self.context is not None and self.local and self.exists and self.changed(node):
                self.log.debug('%s has changed', self.path)
                self.env.resolver.remove(self.uri)
                self._node = None
                Resource.node.fget(self)
        return self._node

    def changed(self, node):
        meta = (node['body'] or {}).get('meta') or {}
        return meta.get('modified date') != modified_date(self.path) or meta.get('file size') != os.path.getsize(self.path)

    @property
    def body(self):
        if self.node is None:
            raise InvalidResourceError('nothing is known about the content of {}'.format(self.path))
        return self.node['body']

    @property
    def meta(self):
        return self.body['meta'] or {}

    @property
    def stream(self):
        # each stream has the namespace of its kind
        result = []
        for node in self.body['stream'] or ():
            kind = self.env.enumeration['stream kind'].find(node['stream kind'])
            result.append(Ontology(self.env, kind.node['namespace'], node))
        return result

    @property
    def delay(self):
        hint = self.body['hint']
        return hint['delay'] if hint else None

    def remember_delay(self, delay):
        # The time a track started at in the file it came from. The track itself doesn't know it.
        if delay and self.exists and self.node is not None:
            self.node['body']['hint'] = Ontology(self.env, 'ns/medium/resource/hint', { 'delay': delay })
            self.env.resolver.save(self.node)

    def refresh(self, task):
        # read the file again, because it was changed in place
        if not task.simulated:
            self.env.resolver.remove(self.uri)
            self._node = None
            return self.node

    def refuse(self, task):
        raise InvalidResourceError('{} is not possible for {}'.format(task.ontology['action'], self.path))

    explode = implode = transcode = prepare = refuse

    def leave(self, task):
        # a volume holds many kinds of files, and these are only about the mp4 files among them
        self.log.debug('there is nothing to %s in %s', task.ontology['action'], self.path)

    update = tag = optimize = leave

    def run(self, task, name, argument):
        command = Command(name, task.context)
        if not command.valid:
            raise InvalidResourceError('command {} is not available'.format(name))
        command.ontology['positional'] = [ str(a) for a in argument ]
        command.execute()
        return command

    def trace(self, path):
        # changes when the file is written again, None when there is nothing in it
        if not os.path.exists(path) or not os.path.getsize(path): return None
        status = os.stat(path)
        return (status.st_ino, status.st_mtime_ns, status.st_size)

    def write(self, task, path, content):
        if task.simulated:
            print('write {}'.format(path))
        else:
            with open(path, 'w', encoding='utf8') as f: f.write(content)

    def edit(self, task, document, path=None):
        # hand a document to mp4kit, in the same vocabulary it describes a file with
        directory = task.node['work directory']
        self.env.prepare_directory(directory)
        name = os.path.join(directory, 'document.json')
        with open(name, 'w', encoding='utf8') as f:
            json.dump(document, f, ensure_ascii=False, default=self.env.default_json_handler)
        if task.simulated: print(json.dumps(document, ensure_ascii=False, indent=4, sort_keys=True, default=self.env.default_json_handler))
        self.run(task, 'mp4kit', [ 'write', path or self.path, name ])
        if not task.simulated:
            os.remove(name)
            self.env.clean_path(name)

class AudioVideo(Container):
    def target(self):
        # what the pieces are packed into when nobody says
        return 'mkv'

    def prepare(self, task):
        task.chain()

    def explode(self, task):
        # the streams that are only text are written here, the rest are extracted together
        extract = []
        for pivot in task.transform.pivot:
            for stream in pivot.stream:
                product = task.fragment(stream)
                if product is None: continue
                if stream['stream kind'] == 'menu':
                    self.write(task, product.path, Menu(stream['content']).encode())
                else:
                    extract.append((stream, product))
                task.follow(stream, product)

        if extract:
            self.extract(task, extract)
            if not task.simulated:
                for stream, product in extract: product.remember_delay(stream['delay'] if stream['stream kind'] == 'audio' else None)

    def extract(self, task, extract):
        self.refuse(task)

    def transcode(self, task):
        kind = task.ontology['kind'] or 'm4v'
        if kind not in ('m4v', 'mkv'): raise InvalidResourceError('transcoding into {} is not possible'.format(kind))
        product = task.produce_once(kind=kind)
        if product is None: return

        argument, audio, video = [], [], False
        for pivot in task.transform.pivot:
            for stream in pivot.stream:
                if stream['stream kind'] == 'video' and not video:
                    video = True
                    for k, v in (stream['handbrake parameters'] or {}).items():
                        argument.append(k)
                        if v is not None: argument.append(v)
                    encoder = stream['handbrake x264 settings']
                    if encoder: argument.extend([ '--encopts', ':'.join([ '{}={}'.format(k, v) for k, v in encoder.items() ]) ])

                elif stream['stream kind'] == 'audio':
                    audio.append(dict({ '--audio': stream['stream kind position'] }, **(stream['handbrake audio encoder settings'] or {})))
        if not video: raise InvalidResourceError('the preset selects no video in {}'.format(self.path))

        # the tracks keep the order of the source, with everything made from one together
        audio.sort(key=lambda track: track['--audio'])

        # One track can be encoded more than once, so every setting is a list as long as the list of tracks.
        # A track that does not mention a setting still has a place in it, or the next one's would be taken for it.
        for k in dict.fromkeys([ k for track in audio for k in track ]):
            argument.extend([ k, ','.join([ str(track.get(k, 'auto')) for track in audio ]) ])

        # what the command line says wins over the preset, HandBrake takes the last
        for k, flag in (('quantizer', '--quality'), ('width', '--maxWidth'), ('crop', '--crop')):
            if k in task.ontology and task.ontology[k] is not None: argument.extend([ flag, task.ontology[k] ])

        # HandBrake returns 0 even when it gives up, so look at the file. One that was there before does not count.
        before = self.trace(product.path)
        command = self.run(task, 'handbrake', argument + [ '--input', self.path, '--output', product.path ])
        if not task.simulated and self.trace(product.path) in (None, before):
            said = [ line.strip() for line in (command.error or command.output or '').splitlines() if line.strip() ]
            said = [ line for line in said if line != 'HandBrake has exited.' ]
            raise UnsuccessfulTerminationError('handbrake made no file{}'.format(' : {}'.format(said[-1]) if said else ''))

    def implode(self, task):
        kind = task.ontology['kind'] or self.target()
        action = getattr(self, 'implode_{}'.format(kind), None)
        if action is None: raise InvalidResourceError('imploding into {} is not possible'.format(kind))
        product = task.produce_once(kind=kind)
        if product is not None: action(task, product)

    def implode_mkv(self, task, product):
        # an existing file is only replaced by one that is finished
        path = product.path
        if os.path.exists(path): path += '.new'
        argument = [ '--output', path ]
        for pivot in task.transform.pivot:
            if not pivot.stream: continue
            argument.extend(pivot.location['mkvmerge flags'] or ())
            if isinstance(pivot.resource, AudioVideo):
                for kind in ('audio', 'video'):
                    order = [ str(s['stream order']) for s in pivot.stream if s['stream kind'] == kind ]
                    argument.extend([ '--{}-tracks'.format(kind), ','.join(order) ] if order else [ '--no-{}'.format(kind) ])

            for stream in pivot.stream:
                if stream['stream kind'] == 'menu':
                    argument.extend([ '--chapter-language', stream['language'] or 'und', '--chapter-charset', 'UTF-8', '--chapters', pivot.resource.path ])
                    continue

                order = stream['stream order'] or 0
                if stream['language'] is not None: argument.extend([ '--language', '{}:{}'.format(order, stream['language']) ])
                if dict.get(stream, 'stream name'): argument.extend([ '--track-name', '{}:{}'.format(order, stream['stream name']) ])
                if stream['kind'] == 'srt': argument.extend([ '--sub-charset', '{}:UTF-8'.format(order) ])
                if pivot.resource.delay: argument.extend([ '--sync', '{}:{}'.format(order, pivot.resource.delay) ])

            # chapters are an option of the output and not a file to add
            if any([ s['stream kind'] != 'menu' for s in pivot.stream ]): argument.append(pivot.resource.path)

        # mkvmerge ends with 1 when it only has something to say
        try:
            self.run(task, 'mkvmerge', argument)
        except UnsuccessfulTerminationError:
            if task.command[-1]['return code'] != 1:
                if not task.simulated and os.path.exists(path): os.remove(path)
                raise
        if path != product.path and not task.simulated: os.replace(path, product.path)

    def implode_m4v(self, task, product):
        stream, sound, replaced = [], [], set()
        for pivot in task.transform.pivot:
            own = pivot.resource.uri == self.uri
            for s in pivot.stream:
                described = self.describe(pivot, s)
                if s['stream kind'] != 'audio': stream.append(described)
                else:
                    # a piece takes the place of the track it was made from
                    order = s['stream order'] if own else pivot.resource.location['stream order']
                    if not own and order is not None: replaced.add(order)
                    sound.append((order, own, described))

        # mp4kit keeps the sound of the source that it isn't told to leave out
        for s in self.stream:
            if s['stream kind'] == 'audio' and s['stream order'] in replaced:
                stream.append({ 'stream kind': 'audio', 'stream order': s['stream order'], 'enabled': False })

        sound = [ e for e in sound if not (e[1] and e[0] in replaced) ]
        sound.sort(key=lambda e: (e[0] is None, e[0] or 0))
        stream.extend([ e[2] for e in sound ])

        # mp4kit never replaces a file, so the new one is made next to it and takes its place when it is done
        path = product.path
        if os.path.exists(path): path += '.new'
        self.edit(task, { 'source': self.path, 'stream': stream, 'optimize': True }, path)
        if path != product.path and not task.simulated: os.replace(path, product.path)

    implode_m4a = implode_m4v

    def describe(self, pivot, stream):
        # a stream the way mp4kit takes it: its number in the source, or a file of its own
        result = { 'stream kind': stream['stream kind'] }
        if stream['stream kind'] == 'menu':
            result['chapter'] = Menu(stream['content']).chapter
        else:
            if pivot.resource.uri == self.uri: result['stream order'] = stream['stream order']
            else: result['path'] = pivot.resource.path
            if stream['language'] is not None: result['language'] = stream['language']
            if dict.get(stream, 'stream name'): result['stream name'] = stream['stream name']
            if stream['stream kind'] == 'audio' and 'path' in result and pivot.resource.delay: result['delay'] = pivot.resource.delay
            if stream['stream kind'] == 'caption' and stream['forced'] is not None: result['forced'] = stream['forced']
        return result

class Matroska(AudioVideo):
    def extract(self, task, extract):
        self.run(task, 'mkvextract', [ self.path, 'tracks' ] + [ '{}:{}'.format(s['stream order'], p.path) for s, p in extract ])

class MP4(AudioVideo):
    @contextmanager
    def changing(self, task):
        # mp4kit leaves a file alone when it is already what it should be, and then there is nothing new to read
        before = self.trace(self.path)
        try: yield
        finally:
            if self.trace(self.path) != before: self.refresh(task)
            elif not task.simulated: self.log.info('%s needs no %s', self.path, task.ontology['action'])

    def optimize(self, task):
        with self.changing(task): self.run(task, 'mp4kit', [ 'optimize', self.path ])

    def tag(self, task):
        video = [ s for s in self.stream if s['stream kind'] == 'video' ]
        hd = None
        if video:
            width = max([ s['width'] or 0 for s in video ])
            hd = 2 if width >= 1900 else 1 if width >= 1200 else 0
        change = task.tags(self.meta, hd)
        if change:
            with self.changing(task): self.edit(task, { 'meta': change })
        else:
            self.log.info('the tags of %s already say what is known', self.path)

    def update(self, task):
        # A new subtitle takes the place of the ones in its language, the other languages stay
        stream, language = [], set()
        for pivot in task.transform.pivot:
            for s in pivot.stream:
                stream.append(self.describe(pivot, s))
                if s['stream kind'] == 'caption': language.add(s['language'])

        drop = [
            { 'stream kind': 'caption', 'track id': s['track id'], 'enabled': False }
            for s in self.stream if s['stream kind'] == 'caption' and s['language'] in language and s['track id'] is not None
        ]
        with self.changing(task): self.edit(task, { 'stream': drop + stream })

class IncomingMP4(AudioVideo):
    # An mp4 is only a container. What is in it follows from the name of the file, and the library never has one:
    # it is taken apart and packed like an mkv, and changing it in place is for an m4v or an m4a.
    @property
    def music(self):
        return self.location['media kind'] == 1

    def target(self):
        return 'm4a' if self.music else 'm4v'

    def check(self):
        # The name says what the work is. The content can't say that, but it can say that the name is wrong.
        picture, sound = [ any([ s['stream kind'] == kind for s in self.stream ]) for kind in ('video', 'audio') ]
        own, named = self.meta.get('media kind'), self.location['media kind']
        name = lambda key: (lambda e: e.node['name'] if e else str(key))(self.env.enumeration['media kind'].find(key))
        if self.music and picture: problem = 'there is a moving picture in it'
        elif self.music and not sound: problem = 'there is no sound in it'
        elif not self.music and not picture: problem = 'there is no moving picture in it'
        elif own is not None and own != named: problem = 'it is labelled {}'.format(name(own))
        else: return
        raise InvalidResourceError('the name of {} says {}, but {}'.format(self.path, name(named), problem))

    def prepare(self, task):
        self.check()
        AudioVideo.prepare(self, task)

    def explode(self, task):
        self.check()
        for pivot in task.transform.pivot:
            for stream in pivot.stream:
                # the captions of Apple have no file of their own
                if stream['kind'] == 'tx3g': stream['kind'] = 'srt'
        AudioVideo.explode(self, task)

    def extract(self, task, extract):
        argument = [ '-y', '-v', 'error', '-i', self.path ]
        for stream, product in extract:
            codec = 'srt' if stream['kind'] == 'srt' else 'copy'
            argument.extend([ '-map', '0:{}'.format(stream['stream order']), '-c', codec, '-f', stream['kind'], product.path ])
        self.run(task, 'ffmpeg', argument)

    def implode(self, task):
        self.check()
        kind = task.ontology['kind'] or self.target()
        if self.music != (kind == 'm4a'): raise InvalidResourceError('{} does not belong in an {}'.format(self.path, kind))
        AudioVideo.implode(self, task)

    def transcode(self, task):
        self.check()
        AudioVideo.transcode(self, task)

class RawAudio(Container):
    def transcode(self, task):
        kind = task.ontology['kind'] or 'ac3'
        for pivot in task.transform.pivot:
            for stream in pivot.stream:
                product = task.produce_once(kind=kind)
                if product is None: return
                argument = [ '-y', '-v', 'error', '-i', self.path ]
                for k, v in (stream['ffmpeg parameters'] or {}).items():
                    argument.append(k)
                    if v is not None: argument.append(v)
                self.run(task, 'ffmpeg', argument + [ product.path ])
                if not task.simulated: product.remember_delay(self.delay)
                return

class Image(Container):
    def transcode(self, task):
        for pivot in task.transform.pivot:
            for stream in pivot.stream:
                product = task.produce_once(kind=task.ontology['kind'] or 'png')
                if product is None: return
                self.run(task, 'ffmpeg', [ '-y', '-v', 'error', '-i', self.path ] + fit(stream, stream) + [ product.path ])
                return

class Text(Container):
    # subtitles and chapters are read, changed and written by tubo itself
    def transcode(self, task):
        for pivot in task.transform.pivot:
            for stream in pivot.stream:
                product = task.produce_once(kind=self.kind)
                if product is None: return
                text = self.text(stream['content'])
                for name in dict.get(stream, 'subtitle filters') or ():
                    if name not in self.env.subtitle_filter: raise ConfigurationError('subtitle filter {} is not defined'.format(name))
                    CaptionFilter(self.env.subtitle_filter[name]).filter(text)

                # first the speed, then the position, so the shift is in the time of the result
                source, target = task.ontology['source frame rate'], task.ontology['target frame rate']
                if source and target:
                    rate = self.env.enumeration['frame rate']
                    text.scale(rate.find(source).node['float'] / rate.find(target).node['float'])
                if task.ontology['time shift']: text.shift(int(task.ontology['time shift']))
                self.write(task, product.path, text.normalize().encode())
                return

class Subtitles(Text):
    kind = 'srt'
    text = Caption

class TableOfContent(Text):
    kind = 'chp'
    text = Menu
