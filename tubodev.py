#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# The command line with the actions that are only for development, such as clear

import logging
import sys

from tubo import Tubo

def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s.%(levelname)s: %(message)s', datefmt='%a %b %d %H:%M:%S %Y')
    tubo = Tubo(
        {
            'parse command line': True,
            'start rest api': False,
            'interface': 'development',
            'interactive': False,
            'blocking': False
        }
    )
    tubo.stop()
    sys.exit(0)

if __name__ == '__main__':
    main()
