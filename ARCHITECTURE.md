# How tubo works

This is my reading of the original code, for you to correct. It describes commit `bd64844`, before any of my changes. Section 13 covers what I added.

Line numbers refer to that commit. `queue.py` is called `jobqueue.py` in the working tree, and some other files have shifted by a few lines.

Three kinds of statement are kept apart:

- **Plain text** is what the code says.
- **Tested** means I ran the original engine against a stand-in for the database, kept in memory, and saw it happen. Unless it says live data, it ran offline.
- **You said** marks what you told me about the design.

Where the code doesn't settle something, it is a question in section 14, not a guess.

## 1. The idea

Tubo keeps two things in step: *what is known* about a work, and *the files* that hold copies of it.

- Knowledge lives in MongoDB, as documents written in one vocabulary, whatever source they came from.
- A file is only a rendition of something known. Its name, folder and tags can all be derived from the knowledge, so they can always be thrown away and derived again.
- The Python is a general engine, about 7,000 lines. It knows nothing about movies or sequencing. What it should do is declared in about 40,000 lines of JSON.

The same engine serves two subjects: a media library (`module/multimedia`) and a sequencing pipeline (`module/bio`). `boot.json` ships with bio enabled and multimedia disabled. Some things multimedia only declares are fully working in bio, so several examples below come from bio.

## 2. The layers

From the bottom up:

1. **Configuration** (`environment.py:40`) loads and merges the JSON.
2. **Environment** (`environment.py:828`) turns it into live objects: namespaces, enumerations, rules, services, commands.
3. **Ontology** (`ontology.py:14`) is the dictionary everything is made of. It can deduce values that nobody set.
4. **Resolver** (`service.py:24`) turns a URI into a document, fetching or composing it if it doesn't exist yet.
5. **Resource** (`material.py:9`) ties one file to its crawled record and to its knowledge.
6. **Queue, Job, Task** (`queue.py:299`, `:544`, `:817`) do the work on files.
7. **Command** (`command.py:14`) runs outside programs.
8. The front ends are `tubo.py` (command line), `tubod.py` (daemon) and `rest.py` (web API).

## 3. Configuration

### Sections

The configuration has these sections, processed in this order (`boot.json`): module, constant, expression, system, archetype, enumeration, rule, namespace, table, service, command, preset, repository, interface.

### Loading order

Later files merge over earlier ones:

1. The enabled modules, each through the `include` list in its `module.json`.
2. `repository.json`, then `host.json`, from `TUBO_HOME` or else `TUBO_SYSTEM_HOME`.
3. `setting.json`, from the user's folder only.
4. Generated pieces: the version, volume routing, and which programs are installed.
5. The command line.

### Merging

`merge_element` (`environment.py:711`) merges dictionaries key by key, **extends** lists, and replaces plain values. Anything with `enabled: false` is dropped, and lists whose members have an `order` are sorted by it.

This is how modules plug into core without core knowing them. Core declares an empty rule such as `rule/genealogy/home/uri` (`module/core/configuration/rule.json:23`). Multimedia adds branches for movies, episodes and music. Bio adds flowcells, lanes and libraries to the same rule.

### Volumes

A volume is a named place on a named host, for example `titan` on `multivac`. `apply_volume_routing` (`environment.py:399`) turns the list of volumes into ordinary rules, so "which host" and "which path" are deduced from the volume name like everything else. Moving a volume to another disk is one line of configuration.

### Cache

The merged result is pickled in `cache.db`, keyed by the content of every file loaded plus a `salt`. Changing the salt throws away every cache.

## 4. The vocabulary

**Archetype.** One concept, defined once: `movie title`, `disc number`, `cast`. It gives the type, whether it is plural, and the mp4 atom if there is one. Core has 184, multimedia 393.

**Namespace.** The set of concepts that make sense in one place, for example `ns/knowledge/movie`. Each concept starts from the namespace defaults, then the archetype, then local overrides (`environment.py:625`).

**Synonyms.** A namespace can give a concept a different name on each axis. The same concept can be `title` for TMDb, something else for iTunes, mediainfo or Subler, and a flag on a command line. `interpret(mapping, axis)` (`ontology.py:253`) reads a foreign dictionary into tubo's words. This is the answer to every tool having its own vocabulary: translation happens once, at the edge, and is data rather than code.

**Enumeration.** A closed list with its own synonyms: languages, countries, genres, media kinds, file kinds.

**Table.** A MongoDB collection with its namespace and indexes. Every document table has unique indexes on `head.canonical` and `head.alternate`.

## 5. The ontology

An `Ontology` is a dictionary bound to a namespace. It holds two kinds of value:

- **Kernel** values were set explicitly.
- **Deduced** values were worked out by a rule when somebody asked for them.

### Deduction

Asking for a missing concept runs the rules that can provide it (`ontology.py:92`). A rule has branches, and the first one that fits is taken. A branch may require other concepts, which are deduced in turn, and may test values or match a pattern. It then assigns a value, formats a string, decodes a string with named groups, or computes a digest.

Setting or deleting a concept also deletes everything deduced from it. So changing the volume of a location makes its path, folder and digest recalculate the next time they are read.

`clone` and `project` copy only the kernel. Deduced values are never carried across. They are derived again under the rules of the new namespace.

**Tested:** given only `home id` 1234 and `media kind` 9, the engine deduced the home URI `/h/movie/1234`, the knowledge URI `/k/en/movie/1234` and the identifier `09000000004d28`.

### Merging two ontologies

`overlay` (`ontology.py:243`) merges a second ontology over the first, following each concept's type:

- **Plain value:** the newcomer wins, unless it is empty.
- **Object:** merged concept by concept.
- **List:** members that are *similar* are merged, the rest are added (`ontology.py:875`). Similar means that one of the namespace's `similarity` key sets agrees, for example the same `library uuid`.

So a later source can replace a value and add to a list, but it can never remove anything.

### Documents

A `Document` (`ontology.py:346`) has:

- `head`: the namespace, created and modified dates, one canonical URI, all alternate URIs, and the **genealogy**.
- `body`: the actual content.

The genealogy is the set of identifiers that say *what this is*: the home id, uuid, TMDb id, disc and track number, and so on. Every URI is generated from it.

## 6. Addresses

Everything has a URI, and the first letter says what kind of thing it is.

- **`/h/` home.** Identity. One per work, person, genre, company, season and so on. It holds the home id, the uuid and the ids used by every outside source, and no content.
- **`/c/` source.** What one source said, translated into tubo's vocabulary: `/c/en/tmdb/movie/238`, `/c/itunes/...`, `/c/rottentomatoes/...`.
- **`/c/local/`** is also a source, for things entered by hand. You said you started it and never finished it. It is keyed by the uuid of the home.
- **`/k/` knowledge.** The answer composed from all sources. `/k/en/movie/1` depends on language. `/k/movie/1/people` does not.
- **`/m/resource/`** is one crawled file, keyed by the sha1 of its path.
- **`/m/asset/`** lists every file that belongs to one home.
- **`/q/job/`** is a job in the queue, or the record of one that ran.
- **`/s/`** is the live configuration.

One document answers to many addresses. **Tested:** the home of The Godfather answered to `/h/1`, `/h/movie/1`, `/h/movie/uuid/...`, `/h/movie/tmdb/238` and `/h/movie/imdb/tt0068646`. This is how a file named after a TMDb id, a link from iTunes and a hand-made record all arrive at the same work.

### The IMDb id is the glue

**You said:** the IMDb id is what ties the sources together. Everyone carries it as a secondary key.

The code uses it that way. Homes of movies, people, shows, seasons and episodes can all be reached by IMDb id. TMDb is searched by it through its `find` service, and Rotten Tomatoes through `movie_alias`. A season uses the id of its show plus the season number.

iTunes has no IMDb id to offer, so it is resolved in other ways:

- **By name.** The iTunes service has search addresses for movies, shows, albums and people, such as `/c/itunes/tv/show/search`. Nothing in the code calls them by itself. **Tested** with live data: the album search works, and the movie, show and person searches come back empty. Apple's search still finds shows when asked for `tvSeason` instead of `tvShow`, and each season carries the show's id.
- **By iTunes ids stored in the files.** The vocabulary has the mp4 atoms: `cnID` for the content, `plID` for the playlist and `atID` for the artist. In TV episodes these are the ids of the episode, its season and its show. **Tested** with a small sample: most ids tagged with the US store still lead to the right title, and none of those with no store did. No rule in the code turns them into the ids a home uses.
- **By parent.** An episode or a track is found by its season or album id plus its number, and a season by its show id plus its number.

### The home id and the umid

Home ids come from a counter in MongoDB. The umid (`ontology.py:1010`) packs one into 14 hex digits: media kind (2), nibble number (1), home id (10) and a check digit (1). It goes into the file name, so a file can be identified even if everything else in the name is wrong. In bio, the nibble number is the read number of a sequencing run. In multimedia it stays 0.

## 7. The resolver

`resolve(uri)` (`service.py:429`) works the same way for every kind of document:

1. Find the service and branch whose pattern matches. Named groups in the pattern become genealogy.
2. **Locate** the document in the branch's table by any of its addresses. If it is there, return it.
3. Otherwise **trigger** other URIs that may create it, **collect** identifiers from related documents, **fetch**, **parse** into tubo's vocabulary, **store** and locate again.

Asking is therefore enough. Nothing is imported in advance, and each answer is kept.

`store` (`service.py:577`) normalizes the body, builds all the addresses, and issues a home id and uuid for something new. On an update the new body **replaces** the old one, while the genealogy is **merged**, so identifiers accumulate. It then drops the documents listed as dependent.

### The handlers

- **Home** resolves the source document named in the pattern and copies its identifiers.
- **Knowledge** composes, as described in the next section.
- **Local** creates an empty record, ready for you to fill.
- **Medium** lists the files of a home.
- **Crawlers** open a file. For a symlink they use the record of its target.
- **TMDb, iTunes, Rotten Tomatoes** and the NYU lab server (`web`) fetch from outside.

### Updating is deleting

**You said:** this is fundamental. Almost every record has a rule that generates it, probably recursively from other records. So an update is simply deleting the record you want refreshed. The next request regenerates it.

The resolver works this way. `remove` (`service.py:395`) deletes a record and the documents its branch lists as dependent, and `resolve` rebuilds whatever is missing. **Tested:** after a source changed, the knowledge record kept its old value. Once dropped, it was regenerated with the new one.

Deleting a record doesn't delete what it was made from. To pick up new data from TMDb, the `/c/` record has to go as well as the `/k/` record built on it.

### Home is the root

**You said:** home is the root of the tree. It is small because it holds only the minimum needed to keep the primary key associations. Unless something went horribly wrong, there is no reason to delete one. Almost everything except home and local can be wiped, and asking for the records rebuilds it.

**Tested:** a deleted home does come back, but with a new home id and uuid. The Godfather went from home id 1 to 2. Umids in existing file names contain the old id, so they would no longer lead to it.

Local is the other one to keep: it comes back empty, because nothing else holds its content.

### Two leaves: knowledge and asset

**You said:** knowledge is the leaf for metadata. Asset is the listing of all the physical instantiations you have. Knowledge is metadata, asset is resources: physical objects. They are separate because you don't want to regenerate knowledge every time there is a new render of a movie.

- **Knowledge, `/k/`,** is the objective of most of this. It is the conclusion of collecting the metadata from all the sources, and maybe corrections from local. The page of a thing is built from it: a movie, show, season, episode, album, track, person, studio and so on. It is the record deleted most often, so that it is regenerated.
- **Asset, `/m/asset/`,** lists the resources of one home.

The code keeps them apart. No knowledge branch in any module has a crawled record among its sources. Storing or deleting the record of a crawled media file drops the asset of its home, and leaves knowledge alone.

### Crawled files are generated too

**You said:** a resource record is generated by a crawler rather than from another ontology, but it is still generated. As long as the file exists at the expected path, it can be regenerated.

What the crawler needs is the path. The record's address holds only a digest of it, so once the record is deleted the path has to come from a scan or a job (`module/core/service/crawler.py:15`).

## 8. Knowledge, and how local fits in

A knowledge branch has an `aggregate` list of sources, each with an `order`. `KnowledgeBaseHandler.parse` (`module/core/service/knowledge.py:31`) lays them over each other in that order, so the last one wins.

In core and bio the order is deliberate. A library is composed like this:

1. order 10: `/c/web/library/...`, what the lab server says
2. order 100: `/c/local/library/...`, what you entered
3. order 110: `/k/library/.../barcodes`, a part composed separately in the same way

So local overrides online. **Tested:** a library name entered in the local record came through in the knowledge page.

After merging, every embedded object is given its own home, and is then filled in from its own knowledge page (`knowledge.py:47` and `:67`). A genre inside a movie is therefore a real entity with its own identity, not a string.

### Local is unfinished

**You said:** local was something you started adding but never finished, and there are no historical local records.

This is how far it got. The multimedia module has the local tables, the local services and the uuid on every home. The last link is missing: the knowledge branches for movie, show, season, episode, collection, company, album and track don't list the local source. For movies see `module/multimedia/configuration/service.json:2016`. People are the exception, because core supplies their local source.

**Tested:** I gave The Godfather a local title, and the knowledge page still showed the TMDb title. Two additions fixed it: `movie uuid` in the branch's index, and the local source at order 100. The page then showed the local title.

Except for people, multimedia's sources have no `order` either. They are used in the order written, so for a movie it is Rotten Tomatoes, then TMDb, then iTunes, then people, keywords and images. iTunes therefore beats TMDb.

Refreshing with `--sync` empties a local record. The flag discards the body and generates it again, and for local that gives an empty body. It is passed on to every source, so refreshing a knowledge record that includes local empties the local record too. **Tested.**

There is also no command to edit the content of a local record. `tubo set` changes only the genealogy (`module/core/queue/document.py:42`). In bio, hand-made content came in through `import-samplesheet`, which reads a CSV, checks it against what is known, and writes local records (`module/bio/queue/sheet.py`). Multimedia has no counterpart.

### Lists are giving way to dictionaries

**You said:** lists are a gray area. Sometimes you want to merge them and sometimes to replace them, and there is no way to settle that generically. So you have been slowly shifting to dictionaries indexed by a stable id, and the question goes away. A stable id can be difficult to find, but in most cases the home id is just that.

The home id is available at the right moment: each source has its embedded objects expanded with their homes before it is merged (`module/core/service/knowledge.py:43`).

### Everything is assumed correct

**You said:** the fundamental principle is that all the information is correct and it is only added up. Treating some of it as wrong would need a full diff, and is a different discussion. So a local record can add and correct, but it can't remove.

### Where lists are still merged

This follows the knowledge branches that have more than one source, and the lists those sources fill.

- **People**, in movies, shows, seasons and episodes. Cast, crew, guests and creators are joined into one `people` list, and entries with the same person id are then merged.
- **Seasons of a show and episodes of a season.** TMDb and iTunes both supply them. Neither namespace declares `similarity`, so nothing is matched. **Tested** with live data: the knowledge record of Fawlty Towers listed season 1 twice, and the season listed its 6 episodes as 12. This needs the home to know both ids, and I had to add the iTunes show id by hand. Both copies carried the same home id, so a dictionary indexed by home id would have joined them.
- **Pictures.** Posters, backdrops and stills are joined into one list. Nothing is matched, only added.
- **Bio.** Lanes, pools, samples and barcodes, from the lab server and then local. All of these have `similarity` keys.

Genres, keywords, companies and networks come only from TMDb today, so nothing merges them. They would be merged once local becomes a source, and they have no `similarity` either.

**Tested:** merging people loses roles. I gave the original engine one person as an actor, a director and a producer of the same movie. The TMDb record had all three. The knowledge record had one entry, with the character name from the first and the occupation from the last. The director was gone. With live data the same happened to Clint Eastwood in Unforgiven: he is listed as William Munny and Producer, and no longer as Director.

**You said:** the way to resolve this is one person record with a dictionary of roles.

### Two faults in the merge itself

Both are in the original code, and both were **tested**:

1. Matching entries in `cast` or `crew` make the merge fail, because the multimedia archetypes lack the `single` setting that core and bio have. `people` comes from core and has it.
2. Two lists of plain strings that share a value recurse without end.

## 9. Files

### From a name to a work

The `Scanner` (`queue.py:174`) walks the given paths and decodes each name with rules. `resolve_inode` (`environment.py:1197`) then:

1. replaces alternate mount points with the canonical path,
2. finds which volume the file is in,
3. decodes the umid, if the name has one,
4. finds the home, and copies its identifiers into the location.

A file whose work can't be identified is ignored, with the reason recorded.

**Tested:** `tmdb238 whatever.mkv` was identified as The Godfather. So was `the godfather 1972.09000000000014.mkv`, from the umid alone. `The Godfather.mkv` was ignored, because no rule identifies a work from a title.

Names it accepts include `tmdb1396 s01e02 ...`, `imdbtt...`, `tvdb...` and, for music, `itmf... d1t2`.

### From a work to a name

`Task.produce` (`queue.py:930`) decides where a new file goes. It copies the location, deletes everything about the place, applies the new volume and profile, and lets the rules deduce the path again.

The canonical forms for media are:

- `{volume}/movie/{kind}/{profile}/{title} {year}.{umid}.{kind}`
- `{volume}/music/{kind}/{profile}/{album id}/{disc}/...`
- `{volume}/tv show/{kind}/{profile}/{show}.{show umid}/{disc}.{season umid}/{show} s01e02 {title}.{umid}.{kind}`

A **profile** names one rendition of a work, such as `original`, `clean` or `normal`. The same work can exist in several profiles on several volumes, and `/m/asset` lists them all.

At this commit the multimedia path rules still use older names (`canonic directory`, `file name`), where core now expects `canonic dirname` and `canonic basename`. **Tested:** no output path could be deduced for a movie.

### The three views of a resource

A `Resource` (`material.py:9`) offers its `location`, its `node` (what the crawler found in the file) and its `knowledge` (the composed page). There is a namespace for tags, `ns/medium/resource/meta/tag`, with a `subler` axis and rules that derive sort names, album names and episode numbers.

## 10. Jobs

- A **job** is one instruction: an action, paths and options. The rule `rule/job/implementation` picks the class from the action.
- A **task** is one unit of that work, usually one file.
- A **preset** says which actions it supports and with what settings. An action the preset doesn't list is refused.
- A **condition** lets a task wait for another. This is how follow-up work is chained.

Every task crawls whatever it produced (`queue.py:1009`), so the database follows the disk. When a file is gone, its record is dropped.

The queue runs in one of two ways. The command line runs its own list and exits. With `--submit`, the job is saved in MongoDB, and the daemon on the chosen host picks it up. That is how one database drives several machines. Tasks share a pool of slots: cores times a ratio, 1.5 by default.

Core has info, crawl, copy, symlink, move, delete, get, set, drop, backup, restore, export, import and rebuild. A move is an rsync followed by a delete. Bio adds basecall, demux, filter, merge, implode, explode, sav and the sample sheet actions.

### Bio as the worked example

`demux` shows the design at full stretch (`module/bio/queue/demux.py`):

1. Group the scanned files by flowcell and lane, one task each.
2. Get the lane's knowledge: its pools, samples, libraries and barcodes.
3. Find a crawled run folder through `/m/asset`, to learn the shape of the reads.
4. Work out an output file for each library with `produce`.
5. Write the configuration for `pheniqs` in that program's vocabulary, and run it.

Knowledge plus files gives a plan, the plan becomes a command, and the products are crawled.

## 11. Commands

`Command` (`command.py:14`) gives each outside program its own namespace. The preset's settings go in first, then the task's, then explicit ones. Concepts with a `cli` synonym become arguments. With `--debug` the command is only printed. Passwords are hidden in logs.

Multimedia declares HandBrake, mkvmerge, mkvextract, ffmpeg, mediainfo and SublerCLI, plus mp4art and mp4file marked as off.

## 12. What multimedia declares but doesn't do

- **The actions.** prepare, transcode, update, tag, explode, pack and optimize are all on the command line. They all point to a class that doesn't exist, `module.core.multimedia.unknow.UnknownJob`, and there is no `module/multimedia/queue`.
- **The presets.** `preset.json` is detailed, but isn't in the module's `include` list. Neither is `subtitle.py`, which is still written for Python 2.
- **The crawlers.** The mp4 and mkv handlers run mediainfo and print the result. Nothing is stored.
- **Playlists.** There is a table and a knowledge address, but no home for a playlist to have.
- **Collections.** A collection's page expands its movies, and each movie expands its collection, with nothing to stop the loop.

### What the presets contain

A preset describes a selection. `pivot` says which files take part: this file, or its fragments, which are the pieces extracted from it. `transform` then either *chooses* the first track that fits or *selects* all that fit, and overrides settings on them. The default preset has these actions, in no stated order:

- **explode:** take Hebrew and English subtitles and the chapters out of the mkv. Keep each subtitle in two profiles, `original` and `clean`.
- **transcode:** pictures to at most 1024 pixels, and extracted DTS to AC3 at a bitrate that depends on the number of channels. A separate preset, `ac3audio`, is the one that extracts DTS and FLAC tracks for this.
- **pack:** put video, audio, clean subtitles and chapters back into one file.
- **update:** Hebrew and English subtitles, artwork and chapters.
- **prepare**, **tag** and **optimize:** supported, with no settings.

The cleaning filters in `subtitle.py` drop credits and advertising in both languages, strip formatting, and repair typical OCR mistakes such as `Iook` for `look`.

The first of Hebrew or English is added a second time, marked as *Swedish*, named "Smart" and placed slightly higher. The code doesn't say why.

## 13. What I added, and where it departs from this

None of this is committed. Only this document is.

- `theater/` is the website. `tools/mp4kit/` reads and writes mp4 files using tubo's vocabulary.
- `docker/` and `tests/`, a rename of `queue.py` so it doesn't hide Python's own `queue`, updates for current Python and MongoDB, a new file probe in place of mediainfo, and a Wikidata source.

The main departures from your design are:

1. The site's tagging code reads the TMDb source directly. It should read the `/k/` page, so that all the sources count.
2. The site's edit page writes to the file, so what is typed there is not in the knowledge base.
3. "Retag" was built to start from the file's own tags. It should ignore them: take the knowledge page, drop every tag in the file, and write the new set.

## 14. Questions for you

**Updating**

1. When a record is deleted, should the records built from it go too, or do you delete each one yourself? The code does this only for crawled files, which drop their `/m/asset`.

**Local**

2. Do you want local finished? If so, should it always be the last source, for every kind of thing?
3. What is the key in a person's dictionary of roles? Occupation is almost enough: of 1,141 movies in the current database, 21 list someone twice with the same occupation, such as one singer voicing two characters.

**Sources and identity**

4. iTunes comes after TMDb for movies, so it wins. Was that deliberate?
5. What is the uuid on a home for, next to the home id?
6. Does the nibble number mean anything in multimedia?
7. Should a file with only a title in its name stay unidentified?

**Files**

8. What is a profile, in your words, and which ones did you use?
9. Is the folder layout in section 9 still the one you want?

**Workflow**

10. In what order were the preset actions meant to run, and what was `prepare` for?
11. What is the Swedish "Smart" subtitle track for, and do you still want it?
12. Is there an older working copy of the multimedia tasks, or a dump of the old database?
