# -*- coding: utf-8 -*-

# What the name of a downloaded file says: the title, the year, the season and the episode.
# It only reads. Whether any of it is true is decided in judge.py.

import os
import re
import unicodedata

from difflib import SequenceMatcher

VIDEO = ('.mkv', '.mp4', '.m4v', '.avi', '.mov')

# where a name stops being about the work, and starts being about the release
RELEASE = re.compile(r'(?i)(?:^|[\s(\[-]+)(?:\d{3,4}[pi]|web-?dl|web-?rip|web(?=\s*(?:[hx] ?26\d|\d{3,4}p|$))|blu-?ray|b[dr]rip|dvd(?:rip)?|hdtv|hdr\d*|uhd|repack|proper|remastered|x ?26[45]|h ?26[45]|hevc|10-?bit|e?ac-?3|aac ?\d?|ddp? ?\d|amzn|hmax|dsnp|ds4k|(?:dual|multi)-audio)(?![a-z]).*$')
EPISODE = re.compile(r'(?i)(?<![a-z0-9])s(\d{1,2}) ?e(\d{1,3})((?:-?e\d{1,3})*)(?![a-z0-9])')
YEAR = re.compile(r'(?<![A-Za-z0-9])((?:19|20)\d\d)(?![A-Za-z0-9])')

def is_sample(path):
    part = path.lower().split('/')
    return 'sample' in part[:-1] or re.search(r'(?<![a-z])sample(?![a-z])', part[-1]) is not None

def plain(text):
    # the same for two ways of writing the same title
    text = unicodedata.normalize('NFKD', text or '').casefold().replace('&', ' and ')
    return ''.join([ c for c in text if c.isalnum() ])

def same(one, other):
    return bool(plain(one)) and plain(one) == plain(other)

def alike(one, other):
    # names of episodes are written with less care: a different spelling, or a part left out
    a, b = plain(one), plain(other)
    if not a or not b: return False
    if a == b: return True
    if re.findall(r'\d+', a) != re.findall(r'\d+', b): return False
    return (min(len(a), len(b)) > 5 and (a in b or b in a)) or SequenceMatcher(None, a, b).ratio() >= 0.9

def without_part(title):
    # TMDb numbers the halves of a story, like "Lost Girls (1)", and names of files often don't
    return re.sub(r'(?i)\s*\((?:part\s*)?\d+\)$', '', title or '')

def tidy(text):
    text = re.sub(r'^(?:\s*\[[^\]]*\]\s*)+', '', text)
    text = re.sub(r'^\d{1,2}\.\s+', '', text)
    return re.sub(r'[._\s]+', ' ', text).strip(' -([')

def split_year(text):
    # the last one, because a title can have a year in it too
    found = [ m for m in YEAR.finditer(RELEASE.sub('', text)) if m.start() > 0 ]
    if not found: return tidy(RELEASE.sub('', text)), None
    return tidy(text[:found[-1].start()]), int(found[-1].group(1))

def read(path):
    # The name of the file, and when that says nothing the folders it is in, from the inside out
    part = [ p for p in path.split('/') if p ]
    part[-1] = os.path.splitext(part[-1])[0]
    for text in reversed(part):
        text = tidy(text)
        episode = EPISODE.search(text)
        if episode:
            title, year = split_year(text[:episode.start()])
            if title:
                return {
                    'kind': 'episode', 'title': title, 'year': year, 'season': int(episode.group(1)), 'episode': int(episode.group(2)),
                    'several': bool(episode.group(3)), 'episode title': tidy(RELEASE.sub('', text[episode.end():])) or None
                }
        else:
            title, year = split_year(text)
            if title and year: return { 'kind': 'movie', 'title': title, 'year': year }
    return { 'kind': 'movie', 'title': split_year(tidy(part[-1]))[0], 'year': None }
