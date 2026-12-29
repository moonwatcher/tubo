# -*- coding: utf-8 -*-
"""
Reading, cleaning, moving in time and writing subtitles and chapters.

Run with: python3 tests/test_text.py
"""

import json
import os
import sys
import unittest

# appended, not inserted: the project must not hide modules python itself needs
ROOT = os.environ.get('TUBO_SOURCE') or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(ROOT)

from module.multimedia.text import Caption, Menu, CaptionFilter, decode_text, decode_time, encode_time

SRT = '1\n00:00:01,000 --> 00:00:02,500\n<i>Iook</i> at that\n\n2\n00:00:03,000 --> 00:00:04,000\nfirst\n\nsecond\n\n3\n00:00:05,000 --> 00:00:05,000\nno time at all\n'
ASS = '''[Script Info]
Format: not, this, one
[Events]
Format: Layer, Start, End, Style, Text
Dialogue: 0,0:00:03.00,0:00:04.50,Default,{\\i1}Well, yes\\Nand no
Dialogue: 0,0:00:01.00,0:00:02.00,Default,Before
'''

class Text(unittest.TestCase):
    def test_time(self):
        self.assertEqual(decode_time('01:02:03,004'), 3723004)
        self.assertEqual(decode_time('0:00:03.50'), 3500)
        self.assertEqual(encode_time(3723004, ','), '01:02:03,004')

    def test_srt(self):
        caption = Caption.decode(SRT, 'srt')
        self.assertEqual([ s['content'] for s in caption.node ], [ ['Iook at that'], ['first', 'second'] ])
        self.assertEqual(Caption.decode(caption.encode(), 'srt').node, caption.node)

    def test_a_number_alone_is_not_always_a_slide(self):
        caption = Caption.decode('1\n00:00:01,000 --> 00:00:02,000\nHow many?\n42\n\n2\n00:00:03,000 --> 00:00:04,000\nyes\n', 'srt')
        self.assertEqual(caption.node[0]['content'], ['How many?', '42'])

    def test_ass(self):
        caption = Caption.decode(ASS, 'ass')
        self.assertEqual([ (s['begin'], s['content']) for s in caption.node ], [ (1000, ['Before']), (3000, ['Well, yes', 'and no']) ])

    def test_shift_drops_what_falls_before_the_start(self):
        caption = Caption.decode(SRT, 'srt')
        caption.shift(-1500)
        self.assertEqual([ (s['index'], s['begin']) for s in caption.normalize().node ], [ (1, 1500) ])

    def test_encodings(self):
        self.assertEqual(decode_text('שלום לכם'.encode('cp1255')), 'שלום לכם')
        self.assertEqual(decode_text('déjà vu'.encode('cp1252')), 'déjà vu')
        self.assertEqual(decode_text('\ufeffשלום'.encode('utf8')), 'שלום')
        self.assertEqual(decode_text('שלום'.encode('utf-16')), 'שלום')

    def test_filters(self):
        with open(os.path.join(ROOT, 'module/multimedia/configuration/subtitle.json'), encoding='utf8') as f:
            setting = json.load(f)['subtitle filter']
        caption = Caption.decode(SRT, 'srt')
        for node in setting.values(): CaptionFilter(node).filter(caption)
        self.assertEqual(caption.node[0]['content'], ['look at that'])

    def test_chapters(self):
        menu = Menu.decode('CHAPTER01=00:00:00.000\nCHAPTER01NAME=One\nCHAPTER02=00:10:00.000\nCHAPTER02NAME=00:10:00.000\n')
        self.assertEqual(menu.chapter, [ {'time': 0, 'name': 'One'}, {'time': 600000, 'name': 'Chapter 2'} ])
        self.assertEqual(Menu.decode(menu.encode()).node, menu.node)

if __name__ == '__main__':
    unittest.main()
