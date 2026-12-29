# -*- coding: utf-8 -*-

from module.multimedia.service.container import ContainerHandler

class Mp4Handler(ContainerHandler):
    def __init__(self, resolver, node):
        ContainerHandler.__init__(self, resolver, node)
