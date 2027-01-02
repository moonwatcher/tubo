# -*- coding: utf-8 -*-

# Decides what a file is, from what its name says, how long it is, and what TMDb knows.
# It is only sure when exactly one answer fits. Otherwise it says what the issue is, for a human to settle.

from module.identify.name import alike, same, without_part

class Verdict(object):
    def __init__(self):
        self.identity = {}      # what a file is, by its path
        self.issue = None       # what could not be decided, about all the other files
        self.detail = {}        # what is wrong with each of them
        self.candidate = []

def near(minutes, runtime, loose=False):
    # how a film is counted differs by a little, and advertising and credits of an episode by more
    if not runtime or not minutes: return False
    return abs(minutes - runtime) <= max(1.5 if loose else 3, (0.25 if loose and runtime > 20 else 0.15 if loose else 0.05) * runtime)

def judge_movie(file, source):
    result, read, minutes = Verdict(), file['read'], file['minutes']
    known = source.movies(read['title'], read['year'])

    def describe(m): return { 'kind': 'movie', 'id': m['id'], 'label': '{} ({}, {} min)'.format(m['title'], m['year'], m['runtime']) }
    def when(m): return read['year'] is None or (m['year'] is not None and abs(m['year'] - read['year']) <= 1)
    def named(m): return same(read['title'], m['title']) or same(read['title'], m['original title'])

    match = [ m for m in known if named(m) ]
    if not match:
        # it may be known by another name as well, which is one more question, so only for those that fit
        match = [ m for m in known if when(m) and near(minutes, m['runtime']) and any([ same(read['title'], t) for t in source.other_titles(m['id']) ]) ]

    fit = [ m for m in match if when(m) and near(minutes, m['runtime']) ]
    exact = [ m for m in fit if m['year'] == read['year'] ]
    if len(fit) > 1 and len(exact) == 1: fit = exact

    if len(fit) == 1:
        result.identity[file['path']] = { 'kind': 'movie', 'id': fit[0]['id'] }
        return result

    if fit: result.issue, shown = 'more than one film fits', fit
    elif [ m for m in match if when(m) ]: result.issue, shown = 'the file is {:.0f} minutes long, and the film is not'.format(minutes), [ m for m in match if when(m) ]
    elif match: result.issue, shown = 'the year is not that of the film', match
    elif known: result.issue, shown = 'no film has exactly this title', sorted(known, key=lambda m: not (when(m) and near(minutes, m['runtime'])))
    else: result.issue, shown = 'no film was found', []
    result.candidate = [ describe(m) for m in shown[:5] ]
    return result

def by_title(season, title):
    # the number of the only episode with this title
    found = [ e['number'] for e in season if same(title, e['title']) ] or [ e['number'] for e in season if alike(title, e['title']) ]
    return found[0] if len(found) == 1 else None

def judge_season(files, source):
    # Files of one season in one release. Releases order episodes differently, so they are judged together.
    result, read = Verdict(), files[0]['read']
    known = source.shows(read['title'], read['year'])
    shows = [ s for s in known if same(read['title'], s['title']) or same(read['title'], s['original title']) ]
    dated = [ s for s in shows if read['year'] is None or s['year'] is None or abs(s['year'] - read['year']) <= 1 ]

    attempt = [ (show, compare(files, source.season(show['id'], read['season']))) for show in dated if read['season'] in show['seasons'] ]
    whole = [ (show, found) for show, (found, wrong) in attempt if not wrong ]
    # one where the titles agree is better than one that merely has as many episodes
    titled = [ (show, found) for show, found in whole if any([ how == 'title' for number, how in found.values() ]) ]
    if len(whole) > 1 and len(titled) == 1: whole = titled

    def keep(show, found):
        for path, (number, how) in found.items():
            result.identity[path] = { 'kind': 'episode', 'id': show['id'], 'season': read['season'], 'episode': number }
    def describe(show): return { 'kind': 'show', 'id': show['id'], 'season': read['season'], 'label': '{} ({})'.format(show['title'], show['year']) }

    if len(whole) == 1:
        keep(*whole[0])
        return result

    if whole: result.issue, shown = 'more than one show fits', [ show for show, found in whole ]
    elif len(attempt) == 1:
        show, (found, wrong) = attempt[0]
        # those whose title and number agree are not in doubt
        keep(show, { path: f for path, f in found.items() if f[1] == 'title' })
        result.detail = { f['path']: wrong.get(f['path'], 'nothing says that the number is right') for f in files if f['path'] not in result.identity }
        result.issue, shown = 'the episodes are not those of TMDb', [ show ]
    elif attempt: result.issue, shown = 'no show fits', [ show for show, found in attempt ]
    elif dated: result.issue, shown = 'the show has no season {}'.format(read['season']), dated
    elif shows: result.issue, shown = 'the year is not that of the show', shows
    elif known: result.issue, shown = 'no show has exactly this name', known
    else: result.issue, shown = 'no show was found', []
    result.candidate = [ describe(show) for show in shown[:5] ]
    return result

def compare(files, season):
    found, wrong, moved = {}, {}, {}
    number = { e['number']: e for e in season }
    for f in files:
        read, path = f['read'], f['path']
        episode, title = number.get(read['episode']), read['episode title']
        if title and title.lower().replace(' ', '') == 'episode{}'.format(read['episode']): title = None

        if read['several']: wrong[path] = 'there is more than one episode in it'
        elif title:
            if episode and (alike(title, episode['title']) or alike(title, without_part(episode['title'])) and near(f['minutes'], episode['runtime'], True)): found[path] = (read['episode'], 'title')
            else:
                other = by_title(season, title)
                if other is not None: moved[path] = other
                wrong[path] = 'it is called "{}", and {}{}'.format(title,
                    'number {} is "{}"'.format(read['episode'], episode['title']) if episode else 'there is no number {}'.format(read['episode']),
                    '' if other is None else ', "{}" is number {}'.format(title, other))
        elif episode is None: wrong[path] = 'there is no number {}'.format(read['episode'])
        elif not near(f['minutes'], episode['runtime'], True):
            wrong[path] = 'it is {:.0f} minutes long, and number {} {}'.format(f['minutes'], read['episode'],
                'is {}'.format(episode['runtime']) if episode['runtime'] else 'has no known length')
        else: found[path] = (read['episode'], 'length')

    # Another order is believed when it accounts for every file, and no two of them are the same episode
    if wrong and set(wrong) == set(moved):
        number = [ n for n, how in found.values() ] + list(moved.values())
        if len(set(number)) == len(number):
            for path, n in moved.items(): found[path] = (n, 'title')
            wrong = {}
    return found, wrong
