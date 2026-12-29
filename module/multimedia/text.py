# -*- coding: utf-8 -*-

# Subtitles and chapters as time coded text: reading, cleaning, moving in time and writing

import re
import logging

TIMECODE = re.compile(r'(?:([0-9]+):)?([0-9]+):([0-9]+)[,.]([0-9]+)')
MARKUP = re.compile(r'</?[a-zA-Z][^>]*>|\{\\[^}]*\}')
CHAPTER_TIME = re.compile(r'^CHAPTER([0-9]+)=(.*)$')
CHAPTER_NAME = re.compile(r'^CHAPTER([0-9]+)NAME=(.*)$')

# a name that only repeats the time or the number of the chapter
JUNK_NAME = re.compile(r'^(?:[0-9]{,2}:[0-9]{,2}:[0-9]{,2}[.,][0-9]+|[0-9]+|chapter[\s0-9]+)$', re.IGNORECASE)

def decode_time(value):
    result = None
    match = TIMECODE.search(value)
    if match:
        hour, minute, second, fraction = match.groups()
        # the digits after the point are a fraction, .5 is half a second
        result = ((int(hour or 0) * 60 + int(minute)) * 60 + int(second)) * 1000 + int(fraction[:3].ljust(3, '0'))
    return result

def encode_time(value, separator):
    second, millisecond = divmod(int(value), 1000)
    minute, second = divmod(second, 60)
    hour, minute = divmod(minute, 60)
    return '{:02d}:{:02d}:{:02d}{}{:03d}'.format(hour, minute, second, separator, millisecond)

def decode_text(content):
    # Old subtitles come in many encodings. Hebrew ones that are not unicode are nearly always cp1255.
    for encoding in ('utf-8-sig', 'utf-16') if content[:2] in (b'\xff\xfe', b'\xfe\xff') else ('utf-8-sig',):
        try:
            return content.decode(encoding)
        except UnicodeDecodeError: pass

    hebrew = sum([ 0xe0 <= b <= 0xfa for b in content ])
    other = sum([ b >= 0x80 for b in content ]) - hebrew
    return content.decode('cp1255' if hebrew > 4 * other and has_words(content) else 'cp1252', 'replace')

def has_words(content):
    # in a western language accented letters stand alone, in Hebrew they are whole words
    return re.search(rb'[\xe0-\xfa]{3}', content) is not None

class Timed(object):
    # A list of dictionaries, each with a time
    def __init__(self, node=None):
        self.node = [ dict(e) for e in node or [] ]

    @property
    def valid(self):
        return len(self.node) > 0

    def shift(self, offset):
        for e in self.node:
            for k in self.time:
                if k in e: e[k] += offset

    def scale(self, factor):
        for e in self.node:
            for k in self.time:
                if k in e: e[k] = int(round(e[k] * factor))

    def normalize(self):
        self.node = sorted([ e for e in self.node if self.accept(e) ], key=lambda e: e[self.time[0]])
        for index, e in enumerate(self.node): e['index'] = index + 1
        return self

class Caption(Timed):
    time = ('begin', 'end')

    def accept(self, slide):
        return 0 <= slide['begin'] < slide['end'] and slide['content']

    def add(self, begin, end, lines):
        if begin is not None and end is not None:
            lines = [ MARKUP.sub('', line).strip() for line in lines ]
            self.node.append({ 'begin': begin, 'end': end, 'content': [ line for line in lines if line ] })

    @classmethod
    def decode(cls, content, kind):
        result = cls()
        getattr(result, '_decode_{}'.format(kind))(content.splitlines())
        return result.normalize()

    def _decode_srt(self, content):
        # a slide starts at the line above a time line, that has only a number
        start = []
        for index, line in enumerate(content):
            if '-->' in line:
                begin, end = line.split('-->', 1)
                if decode_time(begin) is not None and decode_time(end) is not None:
                    numbered = index > 0 and content[index - 1].strip().isdigit()
                    start.append((index - 1 if numbered else index, index, decode_time(begin), decode_time(end)))

        for index, (first, line, begin, end) in enumerate(start):
            last = start[index + 1][0] if index + 1 < len(start) else len(content)
            self.add(begin, end, content[line + 1:last])

    def _decode_ass(self, content):
        column = None
        event = False
        for line in content:
            line = line.strip()
            if line.startswith('['):
                event = line.lower() == '[events]'

            elif event and line.startswith('Format:'):
                column = [ c.strip().lower() for c in line[7:].split(',') ]

            elif event and column and line.startswith('Dialogue:'):
                # only the last column, the text, may have commas of its own
                value = dict(zip(column, line[9:].strip().split(',', len(column) - 1)))
                if all([ c in value for c in ('start', 'end', 'text') ]):
                    text = value['text'].replace('\\h', ' ')
                    self.add(decode_time(value['start']), decode_time(value['end']), re.split(r'\\[Nn]', text))

    def encode(self):
        result = []
        for slide in self.node:
            result.append(str(slide['index']))
            result.append('{} --> {}'.format(encode_time(slide['begin'], ','), encode_time(slide['end'], ',')))
            result.extend(slide['content'])
            result.append('')
        return '\n'.join(result) + '\n'

class Menu(Timed):
    time = ('time',)

    def accept(self, chapter):
        return chapter['time'] >= 0

    def add(self, time, name):
        name = (name or '').replace('&quot;', '"').strip().strip('"\'').strip()
        if time is not None: self.node.append({ 'time': time, 'name': name })

    @classmethod
    def decode(cls, content):
        result = cls()
        time, name = {}, {}
        for line in content.splitlines():
            for expression, found in ((CHAPTER_TIME, time), (CHAPTER_NAME, name)):
                match = expression.match(line.strip())
                if match: found[int(match.group(1))] = match.group(2)
        for index in time: result.add(decode_time(time[index]), name.get(index))
        return result.normalize()

    @classmethod
    def from_chapter(cls, chapter):
        result = cls()
        for c in chapter: result.add(c['time'], c.get('name'))
        return result.normalize()

    @property
    def chapter(self):
        return [ { 'time': c['time'], 'name': c['name'] } for c in self.node ]

    def normalize(self):
        Timed.normalize(self)
        for chapter in self.node:
            if not chapter['name'] or JUNK_NAME.match(chapter['name']):
                chapter['name'] = 'Chapter {}'.format(chapter['index'])
        return self

    def encode(self):
        result = []
        for chapter in self.node:
            result.append('CHAPTER{:02d}={}'.format(chapter['index'], encode_time(chapter['time'], '.')))
            result.append('CHAPTER{:02d}NAME={}'.format(chapter['index'], chapter['name']))
        return '\n'.join(result) + '\n'

class CaptionFilter(object):
    # Removes or repairs what does not belong in a caption, by the expressions in the configuration
    def __init__(self, node):
        self.log = logging.getLogger('Caption')
        self.action = node['action']
        self.scope = node['scope']
        self.expression = []

        flags = re.UNICODE
        if node['ignore case']: flags |= re.IGNORECASE
        if self.scope == 'slide': flags |= re.MULTILINE
        for e in node['expression']:
            pattern, replacement = e if self.action == 'replace' else (e, None)
            try:
                self.expression.append((re.compile(pattern, flags), replacement))
            except re.error as error:
                self.log.warning('ignoring subtitle expression %s because %s', pattern, error)

    def filter(self, caption):
        for slide in caption.node:
            if self.scope == 'slide':
                slide['content'] = self.apply('\n'.join(slide['content'])).split('\n')
            else:
                slide['content'] = [ self.apply(line) for line in slide['content'] ]
            slide['content'] = [ line.strip() for line in slide['content'] if line.strip() ]

    def apply(self, text):
        result = text
        for expression, replacement in self.expression:
            if self.action == 'replace':
                result = expression.sub(replacement, result)
            elif expression.search(result) is not None:
                result = ''
                break
        if result != text: self.log.debug('replaced "%s" --> "%s"', text, result)
        return result
