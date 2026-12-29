# -*- coding: utf-8 -*-

import os

from module.multimedia.service.container import ContainerHandler
from module.multimedia.text import Caption, Menu, decode_text

class FragmentHandler(ContainerHandler):
    # A file that holds a single stream: subtitles, chapters, audio or a picture
    def __init__(self, resolver, node):
        ContainerHandler.__init__(self, resolver, node)

    def read(self, query):
        kind = query.location['kind']
        if kind in ('srt', 'ass', 'chp'):
            with open(query.location['path'], 'rb') as f: content = decode_text(f.read())
            text = Menu.decode(content) if kind == 'chp' else Caption.decode(content, kind)
            result = {
                'meta': { 'kind': kind, 'file size': os.path.getsize(query.location['path']) },
                'stream': [ { 'stream kind': 'menu' if kind == 'chp' else 'caption', 'kind': kind, 'stream order': 0, 'content': text.node } ] if text.valid else []
            }
        else:
            result = ContainerHandler.read(self, query)
            result['meta']['kind'] = kind
            for stream in result['stream']:
                # to a video library a picture is a very short film
                if query.location['essence'] == 'image': stream['stream kind'] = 'image'

        # the name of the file knows the language, the content does not
        for stream in result['stream']:
            if stream.get('language') in (None, 'und') and 'language' in query.location:
                stream['language'] = query.location['language']
        return result
