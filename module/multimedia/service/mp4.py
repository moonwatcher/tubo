# -*- coding: utf-8 -*-

import json

from module.multimedia.service.container import ContainerHandler
from command import Command

class Mp4Handler(ContainerHandler):
    def __init__(self, resolver, node):
        ContainerHandler.__init__(self, resolver, node)

    def read(self, query):
        content = ContainerHandler.read(self, query)

        # A track taken out of the file loses the time it starts at, so remember it while it is known.
        # Only an mp4 that comes in is taken apart.
        if query.location['kind'] == 'mp4':
            command = Command('ffprobe', query.context)
            if command.valid:
                command.ontology['positional'] = [ '-v', 'error', '-show_entries', 'stream=index,start_time', '-of', 'json', query.location['path'] ]
                command.node['debug'] = False
                command.execute()
                start = {}
                for track in json.loads(command.output).get('streams', ()):
                    if 'start_time' in track: start[track['index']] = round(float(track['start_time']) * 1000)

                video = [ start[s['stream order']] for s in content['stream'] if s['stream kind'] == 'video' and s['stream order'] in start ]
                for stream in content['stream']:
                    if video and stream['stream kind'] == 'audio' and stream['stream order'] in start:
                        delay = start[stream['stream order']] - video[0]
                        if delay: stream['delay'] = delay
        return content
