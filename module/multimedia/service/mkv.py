# -*- coding: utf-8 -*-

import json

from subprocess import PIPE

from module.multimedia.service.container import ContainerHandler
from command import Command

class MatroskaHandler(ContainerHandler):
    def __init__(self, resolver, node):
        ContainerHandler.__init__(self, resolver, node)

    def read(self, query):
        content = ContainerHandler.read(self, query)

        # A track taken out of the file loses the time it starts at, so remember it while it is known
        command = Command('mkvmerge', query.context)
        if command.valid:
            command.ontology['positional'] = [ '--identification-format', 'json', '--identify', query.location['path'] ]
            command.node['debug'] = False
            command.stdout = PIPE
            command.execute()
            start = {}
            for track in json.loads(command.output).get('tracks', ()):
                if 'minimum_timestamp' in track['properties']:
                    start[track['id']] = track['properties']['minimum_timestamp'] // 1000000

            video = [ start[s['stream order']] for s in content['stream'] if s['stream kind'] == 'video' and s['stream order'] in start ]
            for stream in content['stream']:
                if video and stream['stream kind'] == 'audio' and stream['stream order'] in start:
                    delay = start[stream['stream order']] - video[0]
                    if delay: stream['delay'] = delay
        return content
