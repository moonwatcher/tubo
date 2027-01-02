# -*- coding: utf-8 -*-

# identify finds out what new files with messy names are, question shows what it could not decide, answer decides it.
# A file is never renamed, moved or changed, and a task never waits for a human: it writes the question down and goes on.

import os
import re
import time

from datetime import datetime

from jobqueue import Job, Task
from command import Command
from ontology import Document
from module.identify.name import VIDEO, is_sample, read
from module.identify.judge import by_title, judge_movie, judge_season
from module.identify.source import Source
from error import *

# a file that was written this recently, in seconds, may still be arriving
SETTLED = 60

def title_of(r):
    return r['title'] + (', season {}'.format(r['season']) if r['kind'] == 'episode' else ' ({})'.format(r['year']) if r['year'] else '')

def write_question(env, key, kind, title, issue, files, candidate):
    question = env.repository.database['identify_question']
    now = datetime.utcnow()
    node = question.find_one({ 'key': key })
    if node is None: node = { 'key': key, 'number': env.resolver.issue('question'), 'created': now, 'file': [] }

    # files that were there before stay in the question, without repeating the ones asked about again
    path = [ f['path'] for f in files ]
    keep = [ e for e in node['file'] if node.get('state') == 'open' and e['path'] not in path ]
    node['file'] = sorted(keep + files, key=lambda e: e['path'])
    node.update({ 'state': 'open', 'issue': issue, 'candidate': candidate, 'updated': now, 'kind': kind, 'title': title })
    question.replace_one({ 'key': key }, node, upsert=True)

class IdentifyJob(Job):
    def load(self):
        Job.load(self)
        self.push(IdentifyTask(self, self.ontology.project('ns/system/task')))

class IdentifyTask(Task):
    @property
    def table(self):
        database = self.repository.database
        return database['identify_file'], database['identify_folder'], database['identify_question']

    _source = None
    def source(self):
        if self._source is None: self._source = Source(self.env, self.context, self.env.system['language'])
        return self._source

    # identify

    def identify(self):
        path = self.job.ontology['scan path'] or ()
        if not path: raise InvalidResourceError('a folder to look in must be given')
        for folder in path:
            if os.path.isdir(folder): self.look(folder)
            else: self.log.error('%s is not a folder', folder)

    def look(self, folder):
        file, place, question = self.table
        found, late = self.scan(folder)
        known = { f['path']: f for f in file.find({ 'path': { '$in': list(found) } }) }
        fresh = [ p for p, trace in found.items() if p not in known or [ known[p]['size'], known[p]['modified'] ] != trace ]
        if late: self.log.info('%d files in %s may still be arriving, and are left for the next time', late, folder)

        if not self.ontology['all'] and place.find_one({ 'path': folder }) is None:
            # most of what is in a folder the first time was dealt with long ago
            self.log.info('%s is new, so the %d files in it are not. --all looks at them too.', folder, len(fresh))
            if not self.simulated:
                for p in fresh: self.record({ 'path': p, 'state': 'old' }, found[p])
                place.replace_one({ 'path': folder }, { 'path': folder, 'created': datetime.utcnow() }, upsert=True)
            return

        if not self.simulated: place.update_one({ 'path': folder }, { '$setOnInsert': { 'created': datetime.utcnow() } }, upsert=True)
        again = [ p for p, f in known.items() if p not in fresh and (f['state'] == 'old' and self.ontology['all'] or f['state'] == 'asked' and self.ontology['sync']) ]

        work = []
        for p in sorted(fresh + again):
            minutes = known[p].get('minutes') if p in again else None
            if minutes is None: minutes = self.measure(p)
            work.append({ 'path': p, 'minutes': minutes, 'read': read(os.path.relpath(p, folder)), 'trace': found[p] })

        count = {}
        for key, files in self.group(folder, work).items():
            try: done = self.decide(key, files)
            except NetworkError as e:
                # not recorded, so they are still new the next time
                self.log.warning('%s, so %d files are left for the next time', e, len(files))
                done = [ 'left' ] * len(files)
            for state in done: count[state] = count.get(state, 0) + 1
        if work: self.log.info('%s in %s', ', '.join([ '{} {}'.format(n, s) for s, n in sorted(count.items()) ]), folder)
        else: self.log.info('nothing is new in %s', folder)

    def scan(self, folder):
        found, late = {}, 0
        for base, directory, names in os.walk(folder):
            if not self.job.ontology['recursive']: directory.clear()
            directory[:] = [ d for d in directory if not d.startswith('.') ]
            for name in names:
                path = os.path.join(base, name)
                if name.startswith('.') or not name.lower().endswith(VIDEO) or is_sample(os.path.relpath(path, folder)) or not os.path.isfile(path): continue
                status = os.stat(path)
                if 0 <= time.time() - max(status.st_mtime, status.st_ctime) < SETTLED: late += 1
                else: found[path] = [ status.st_size, int(status.st_mtime) ]
        return found, late

    def probe(self, path, what):
        command = Command('ffprobe', self.context)
        if not command.valid: raise InvalidResourceError('ffprobe is needed to measure {}'.format(path))
        command.ontology['positional'] = [ '-v', 'error' ] + what + [ '-of', 'csv=p=0', path ]
        command.node['debug'] = False
        try:
            command.execute()
            return float(command.output.strip().split('\n')[0].strip(','))
        except (TuboError, ValueError): return None

    def measure(self, path):
        second = self.probe(path, [ '-show_entries', 'format=duration' ])
        return second / 60 if second else None

    def group(self, folder, work):
        # A season in one folder is one question. Episodes that come one by one, each in its own folder, belong together too.
        together = {}
        for f in work:
            r = f['read']
            if r['kind'] == 'episode': together.setdefault((os.path.dirname(f['path']), r['title'].casefold(), r['season']), []).append(f)

        result = {}
        for f in work:
            r = f['read']
            if r['kind'] == 'movie': key = 'movie {}'.format(f['path'])
            else:
                directory = os.path.dirname(f['path'])
                alone = directory == folder or len(together[(directory, r['title'].casefold(), r['season'])]) == 1
                key = 'season {} {} s{:02d} {}'.format(folder if alone else directory, r['title'].casefold(), r['season'], r['year'] or '')
            result.setdefault(key, []).append(f)
        return result

    def decide(self, key, files):
        file, place, question = self.table
        broken = [ f for f in files if f['minutes'] is None ]
        files = [ f for f in files if f['minutes'] is not None ]
        state = [ self.record({ 'path': f['path'], 'state': 'unreadable', 'read': f['read'] }, f['trace']) for f in broken ]
        if not files: return state

        # what was answered about the first episodes holds for the next ones
        before = question.find_one({ 'key': key })
        if before is not None and before['state'] == 'answered':
            identity, problem = self.follow(before, files)
            issue, detail, candidate = ('the answer that was given does not fit these files', problem, before['candidate']) if problem else (None, {}, [])
        else:
            judge = judge_movie(files[0], self.source()) if files[0]['read']['kind'] == 'movie' else judge_season(files, self.source())
            identity, issue, detail, candidate = judge.identity, judge.issue, judge.detail, judge.candidate

        unsure = []
        for f in files:
            if f['path'] in identity: state.append(self.settle(f, identity[f['path']]))
            else: unsure.append(f)

        for f in unsure: state.append(self.record({ 'path': f['path'], 'state': 'asked', 'read': f['read'], 'minutes': f['minutes'] }, f['trace']))
        if unsure: self.ask(key, issue, unsure, detail, candidate)
        elif before is not None and before['state'] == 'open' and not self.simulated: self.close(before, [ f['path'] for f in files ])
        return state

    def settle(self, f, identity):
        # a file whose work is known, unless there is one already
        name, state = self.name(identity), None
        if identity['kind'] != 'ignore':
            # Someone who downloads what is in the library already may want to replace an old copy with a better one
            state = self.compare(f, identity)
            if state == 'owned':
                self.ask('owned {}'.format(name.split('e')[0] if identity['kind'] == 'episode' else name), 'the library has it already, and the picture is not bigger', [ f ], {}, [])
            if state in ('owned', 'in the library'): return self.record({ 'path': f['path'], 'state': state, 'read': f['read'], 'minutes': f['minutes'], 'name': name }, f['trace'])
            other = self.table[0].find_one({ 'name': name, 'state': { '$in': [ 'identified', 'upgrade', 'copy' ] }, 'path': { '$ne': f['path'] } })
            if other is not None and os.path.exists(other['path']):
                r = f['read']
                key = 'copy {}'.format(name.split('e')[0] if identity['kind'] == 'episode' else name)
                self.ask(key, 'there is more than one copy', [ dict(path=other['path'], read=other['read']), f ], {}, [])
                return self.record({ 'path': f['path'], 'state': 'copy', 'read': r, 'minutes': f['minutes'], 'name': name, 'upgrade': state == 'upgrade' }, f['trace'])
        return self.record({ 'path': f['path'], 'state': 'ignored' if identity['kind'] == 'ignore' else state or 'identified', 'read': f['read'], 'minutes': f['minutes'], 'name': name }, f['trace'])

    def name(self, identity):
        # the way tubo wants a file to be named
        if identity['kind'] == 'movie': return 'tmdb{}'.format(identity['id'])
        if identity['kind'] == 'episode': return 'tmdb{} s{:02d}e{:02d}'.format(identity['id'], identity['season'], identity['episode'])

    def compare(self, f, identity):
        # None when the library doesn't have it
        if identity['kind'] == 'movie': uri = '/h/movie/tmdb/{}'.format(identity['id'])
        else: uri = '/h/tv/episode/tmdb/{}/{}/{}'.format(identity['id'], identity['season'], identity['episode'])
        home = self.env.resolver.locate(uri)
        if home is None: return None
        cursor = self.repository.database['medium_resource'].find({ 'head.genealogy.home id': home.genealogy['home id'], 'head.genealogy.kind': { '$in': [ 'mkv', 'm4v' ] } })
        owned = [ Document(self.env, None, r) for r in cursor ]
        # a download that is waiting to be taken in is known too, and is not in the library
        owned = [ r.body['meta'] for r in owned if r.body and r.body['meta'] and self.table[0].find_one({ 'path': r.genealogy['path'] }) is None ]
        if not owned: return None
        size = self.picture(self.probe(f['path'], [ '-select_streams', 'v:0', '-show_entries', 'stream=width' ]))
        if size > max([ self.picture(m['width']) for m in owned ]): return 'upgrade'
        # a library file that is newer was most likely made from this one
        modified = datetime.utcfromtimestamp(os.stat(f['path']).st_mtime)
        return 'in the library' if max([ m['modified date'] or datetime.min for m in owned ]) >= modified else 'owned'

    def picture(self, width):
        # DVD, 720p, 1080p or 4K. By width, because the black bars above and below are often cut off, with room for the sides.
        return len([ w for w in (1000, 1400, 2200) if float(width or 0) > w ])

    def record(self, node, trace=None):
        if self.simulated: self.log.info('%s: %s %s', node['state'], node['path'], node.get('name') or '')
        else:
            node = dict(node, updated=datetime.utcnow())
            if trace is not None: node['size'], node['modified'] = trace
            self.table[0].update_one({ 'path': node['path'] }, { '$set': node }, upsert=True)
        return node['state']

    def ask(self, key, issue, files, detail, candidate):
        if self.simulated: return self.log.info('would ask about %d files: %s', len(files), issue)
        r, kind = files[0]['read'], key.split(' ')[0]
        write_question(self.env, key, kind if kind in ('copy', 'owned') else r['kind'], title_of(r), issue, [ { 'path': f['path'], 'detail': detail.get(f['path']) } for f in files ], candidate)

    def close(self, question, path):
        # it settled itself, because TMDb knows more than it did
        question['file'] = [ e for e in question['file'] if e['path'] not in path ]
        if not question['file']: self.table[2].delete_one({ 'key': question['key'] })
        else: self.table[2].replace_one({ 'key': question['key'] }, question)

    # question

    def question(self):
        question = self.table[2]
        wanted = self.job.ontology['questions']
        if wanted:
            for number in wanted:
                node = question.find_one({ 'number': int(number) }) if number.isdigit() else None
                if node is None: self.log.error('there is no question %s', number)
                else: self.show(node, True)
        else:
            found = list(question.find({ 'state': 'open' }).sort('number', 1))
            for node in found: self.show(node)
            if not found: print('There are no open questions.')

    def show(self, node, full=False):
        count = len(node['file'])
        print('{}. {}{}: {}'.format(node['number'], node['title'], '' if count == 1 else ', {} files'.format(count), node['issue']))
        for i, c in enumerate(node['candidate'] if node['kind'] != 'copy' else self.folder(node)):
            print('     {}) {}'.format(i + 1, c if isinstance(c, str) else '{}  tmdb{}'.format(c['label'], c['id'])))
        for e in node['file'] if full else node['file'][:1]:
            if full or node['kind'] != 'copy': print('     {}{}'.format(os.path.basename(e['path']), ': ' + e['detail'] if e['detail'] else ''))
        if node['state'] == 'answered': print('     answered: {}'.format(' '.join(node['answer'])))

    def folder(self, node):
        # copies are chosen by where they are. A film on its own is a choice by itself.
        place = [ os.path.dirname(e['path']) for e in node['file'] ]
        return sorted(set(place)) if len(set(place)) > 1 else [ e['path'] for e in node['file'] ]

    # answer

    def answer(self):
        file, place, question = self.table
        number, word = self.job.ontology['answer'][0], [ w.lower() for w in self.job.ontology['answer'][1:] ]
        node = question.find_one({ 'number': int(number), 'state': 'open' }) if number.isdigit() else None
        if node is None: raise InvalidResourceError('there is no open question {}'.format(number))
        if not word: raise InvalidResourceError('question {} needs an answer'.format(number))

        files = list(file.find({ 'path': { '$in': [ e['path'] for e in node['file'] ] } }))
        if node['kind'] == 'copy': self.choose(node, files, word)
        elif node['kind'] == 'owned':
            if word not in ([ 'upgrade' ], [ 'ignore' ]): raise InvalidResourceError('question {} is answered with upgrade or ignore'.format(number))
            for f in files: self.record({ 'path': f['path'], 'state': 'upgrade' if word == [ 'upgrade' ] else 'ignored', 'name': f['name'] })
        elif node['kind'] == 'failed':
            if word not in ([ 'retry' ], [ 'replace' ], [ 'ignore' ]): raise InvalidResourceError('question {} is answered with retry, replace or ignore'.format(number))
            for f in files:
                change = { 'path': f['path'], 'state': 'ignored' if word == [ 'ignore' ] else f.get('before') or 'identified', 'name': f['name'] }
                if word == [ 'replace' ]: change['replace'] = True
                self.record(change)
        else:
            node['answer'] = word
            identity, problem = self.follow(node, files)
            if problem: raise InvalidResourceError('that leaves {} of {} files without an episode. {}'.format(len(problem), len(files), '; '.join([ '{}: {}'.format(os.path.basename(p), w) for p, w in sorted(problem.items())[:5] ])))
            for f in files: self.settle(dict(f, trace=None), identity[f['path']])

        node.update({ 'state': 'answered', 'answer': word, 'updated': datetime.utcnow() })
        if not self.simulated: question.replace_one({ 'key': node['key'] }, node)

    def choose(self, node, files, word):
        option = self.folder(node)
        if len(word) != 1 or not (word[0] == 'ignore' or word[0].isdigit() and 0 < int(word[0]) <= len(option)):
            raise InvalidResourceError('choose one of the {} copies by its number, or ignore'.format(len(option)))
        chosen = None if word[0] == 'ignore' else option[int(word[0]) - 1]
        name = set([ f['name'] for f in files if chosen in (f['path'], os.path.dirname(f['path'])) ])
        for f in files:
            mine = chosen in (f['path'], os.path.dirname(f['path']))
            # a file the chosen folder has no copy of is still the only one
            wanted = mine or chosen is not None and f['name'] not in name
            upgrade = f['state'] == 'upgrade' or f.get('upgrade')
            self.record({ 'path': f['path'], 'state': 'ignored' if not wanted else 'upgrade' if upgrade else 'identified', 'name': f['name'] })

    def follow(self, question, files):
        # what an answer says about each file, and what is wrong with it
        word, identity, problem = question['answer'], {}, {}
        if word == [ 'ignore' ]: return { f['path']: { 'kind': 'ignore' } for f in files }, {}

        number, season, order, pair = None, None, 'number', {}
        for w in word:
            if re.fullmatch(r'tmdb\d+', w): number = int(w[4:])
            elif re.fullmatch(r's\d+', w): season = int(w[1:])
            elif w in ('number', 'title'): order = w
            elif re.fullmatch(r'\d+=(\d+|ignore)', w): pair[int(w.split('=')[0])] = w.split('=')[1]
            elif w.isdigit() and 0 < int(w) <= len(question['candidate']):
                number, season = question['candidate'][int(w) - 1]['id'], question['candidate'][int(w) - 1].get('season')
            else: raise InvalidResourceError('{} is not an answer to question {}'.format(w, question['number']))
        if number is None:
            if len(question['candidate']) != 1: raise InvalidResourceError('say which one it is, by its number or as tmdb and its id')
            number = question['candidate'][0]['id']

        source = self.source()
        if question['kind'] == 'movie':
            if source.movie(number) is None: raise InvalidResourceError('TMDb has no film {}'.format(number))
            return { f['path']: { 'kind': 'movie', 'id': number } for f in files }, {}

        if source.show(number) is None: raise InvalidResourceError('TMDb has no show {}'.format(number))
        taken = {}
        for f in files:
            r = f['read']
            where = season if season is not None else r['season']
            known = source.season(number, where)
            if pair.get(r['episode']) == 'ignore':
                identity[f['path']] = { 'kind': 'ignore' }
                continue
            if r['episode'] in pair: episode = int(pair[r['episode']])
            else: episode = by_title(known, r['episode title']) if order == 'title' else r['episode']
            if episode not in [ e['number'] for e in known ]:
                problem[f['path']] = 'no episode has its title' if episode is None else 'season {} has no number {}'.format(where, episode)
            elif (where, episode) in taken and taken[(where, episode)]['read']['episode'] != r['episode']: problem[f['path']] = 'it is the same episode as {}'.format(os.path.basename(taken[(where, episode)]['path']))
            else:
                taken[(where, episode)] = f
                identity[f['path']] = { 'kind': 'episode', 'id': number, 'season': where, 'episode': episode }
        return identity, problem
