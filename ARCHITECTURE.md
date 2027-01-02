# How tubo works

This is my reading of the original code, for you to correct. It describes your original code, commit `bd64844`, plus the changes listed in section 13. The original is kept on the branch `original`. Line numbers refer to the code as it is now.

Three kinds of statement are kept apart:

- **Plain text** is what the code says.
- **Tested** means I ran the engine against a stand-in for the database, kept in memory, and saw it happen. Unless it says live data, it ran offline.
- **You said** marks what you told me about the design.

Where the code doesn't settle something, it is a question in section 14, not a guess.

## 1. The idea

Tubo keeps two things in step: *what is known* about a work, and *the files* that hold copies of it.

- Knowledge lives in MongoDB, as documents written in one vocabulary, whatever source they came from.
- A file is only a rendition of something known. Its name, folder and tags can all be derived from the knowledge, so they can always be thrown away and derived again.
- The Python is a general engine, about 7,000 lines. It knows nothing about movies or sequencing. What it should do is declared in about 40,000 lines of JSON.

The same engine was built to serve two subjects: a media library (`module/multimedia`) and a sequencing pipeline (`module/bio`). Bio is removed, and stays on the branch `original`. Some things multimedia only declares are fully working there, so several examples below come from it.

### How it came to be

**You said:** multimedia came first. Then you stopped working on it and developed bio, and a lot of work went into the engine for it. Then you started porting multimedia to the new engine, and ran out of time. Bio is mostly abandoned by now.

The code from before that fork still exists, in a separate repository. Its last commit is from November 2014. Every multimedia action is implemented there except tagging, which is half done, and its eight presets are identical to the ones here. Below it is called *the older code*. It is Python 2 and drives `SublerCLI`, so it is a reference for what each action means, not something to copy as it is.

So where the two differ, core and bio show the newer way, and what looks odd in multimedia is usually an unfinished port.

### The heart

**You said:** the ontology is the heart, the idea that a dictionary can deduce. The rest is machinery to make it possible. The simplest example is a full name. You don't want a field for it in a record. You want first, middle and last name, maybe a prefix and a suffix, and rules that derive the full name. You can always read it, and never have to maintain it.

The same idea repeats at every level. An address follows from ids. A path follows from a work, a volume and a profile. A knowledge record follows from its sources. What is stored is only what is known.

## 2. The layers

From the bottom up:

1. **Configuration** (`environment.py:41`) loads and merges the JSON.
2. **Environment** (`environment.py:977`) turns it into live objects: namespaces, enumerations, rules, services, commands.
3. **Ontology** (`ontology.py:15`) is the dictionary everything is made of. It can deduce values that nobody set.
4. **Resolver** (`service.py:31`) turns a URI into a document, fetching or composing it if it doesn't exist yet.
5. **Resource** (`material.py:9`) ties one file to its crawled record and to its knowledge.
6. **Queue, Job, Task** (`jobqueue.py:301`, `jobqueue.py:545`, `jobqueue.py:827`) do the work on files.
7. **Command** (`command.py:14`) runs outside programs.
8. The front ends are `tubo.py` (command line), `tubod.py` (daemon) and `rest.py` (web API).

## 3. Configuration

### Sections

The configuration has these sections, processed in this order (`boot.json`): module, constant, expression, system, archetype, enumeration, rule, namespace, table, service, command, preset, subtitle filter, repository, interface.

### Loading order

Later files merge over earlier ones:

1. The enabled modules, each through the `include` list in its `module.json`.
2. `repository.json`, then `host.json`, from `TUBO_HOME` or else `TUBO_SYSTEM_HOME`.
3. `setting.json`, from the user's folder only.
4. Generated pieces: the version, volume routing, and which programs are installed.
5. The command line.

### Merging

`merge_element` (`environment.py:859`) merges dictionaries key by key, **extends** lists, and replaces plain values. Anything with `enabled: false` is dropped, and lists whose members have an `order` are sorted by it. Where only some have one, those without come first, in the order they were written, so a high order marks a fallback. Core uses 1000 for that.

This is how modules plug into core without core knowing them. Core declares an empty rule such as `rule/genealogy/home/uri` (`module/core/configuration/rule.json:24`). Multimedia adds branches for movies, episodes and music. Bio adds flowcells, lanes and libraries to the same rule.

When a node says `extend` it is different: a list it declares **replaces** the one it would inherit, as section 4 explains. So anything that should add up in both cases is a dictionary, with names. The actions of an interface are kept that way. Names have no order of their own, so each action declares an `order`, as the sections in `boot.json` do. Core uses the 100s and 200s, multimedia the 300s and `development` the 900s.

### Interfaces

An interface is a menu: the commands that are available and their options. There are four, `default`, `development`, `daemon` and `rest`. `development` extends `default`, so it has every command the modules add there, and its own: clear, backup, restore, export and import.

The setting `interface` in `system` picks the one the command line uses. `TUBO_HOME` picks the folder the settings come from, so a folder for development can have its own menu, and its own database too:

```
{ "system": { "interface": "development" } }
```

### Volumes

A volume is a named place on a named host, for example `portland` on `pooh`. `apply_volume_routing` (`environment.py:406`) turns the list of volumes into ordinary rules, so "which host" and "which path" are deduced from the volume name like everything else. Moving a volume to another disk is one line of configuration. The current drives are in `setting/home/repository.json`, which goes in the folder `TUBO_SYSTEM_HOME` names. `pooh.json` and `alice.json` say which host this is, and are the `setting.json` of each machine. The default volume, for a new file when none is given, is the rule `rule/genealogy/volume` there: portland. A file that is already on a volume stays on it, and a piece goes where the file it came from is. `setting/mpk` keeps what is left of the old set: the daemon's service files, the shell profile and the development settings.

### Cache

The merged result is pickled in `cache.db`, keyed by the content of every file loaded, the code of `environment.py` and a `salt`. Changing the salt throws away every cache.

## 4. The vocabulary

**Archetype.** One concept, defined once: `movie title`, `disc number`, `cast`. It gives the type, whether it is plural, and the mp4 atom if there is one. Core has 184, multimedia 393.

**Namespace.** The set of concepts that make sense in one place, for example `ns/knowledge/movie`. Each concept starts from the namespace defaults, then the archetype, then local overrides (`environment.py:745`).

### A namespace is a context

**You said:** the idea of attaching an ontology to a namespace is that you can have different rules in different contexts.

A concept such as `cast` is defined once, but the namespace it is used in decides what its members are. Inside a movie they are people. Inside a person they are credits (`ns/knowledge/person/credit`). The namespace also carries the rules that deduce values, the `normalize` steps, the synonyms and the `similarity` that decides when two entries are the same.

**You said:** inheritance between namespaces is something you meant to implement and didn't get to. It is now there, for every section of the configuration and not only for namespaces. A node says `extend` and declares only what differs:

```json
"ns/tmdb/credit/person": {
    "extend": "ns/knowledge/person",
    "similarity": [["tmdb person id", "occupation name", "character name"]]
}
```

It is resolved in `apply_inheritance` (`environment.py`), after the modules are merged and before defaults are filled in. Dictionaries merge. Everything else the child declares replaces the parent's, lists included, and what it doesn't mention is inherited. A parent can have a parent. An undefined parent or a loop is an error. This differs from merging modules, where lists are added together, because there two modules describe the same thing.

### Mistakes are reported

**You said:** switching the verbosity to debug gives much more error reporting. With `-v debug` every request, save and issued key is logged, and so is a concept its namespace doesn't declare, at the moment one is set. It is the first thing to turn on when something is wrong.

What that can't show is a mistake nothing has run into yet. So when a configuration is loaded for the first time, `validate_reference` (`environment.py`) reads all of it and warns about names that lead nowhere: rules, namespaces, tables and enumerations that don't exist, concepts used in an address but not declared, a condition on a concept the rule doesn't require, and `preprocess` functions the handler doesn't have. Of about 45 warnings, two are left. Both are about playlists, and both are true (section 12).

### The rest of the vocabulary

**Synonyms.** A namespace can give a concept a different name on each axis. The same concept can be `title` for TMDb, something else for iTunes or HandBrake, and a flag on a command line. `interpret(mapping, axis)` (`ontology.py:260`) reads a foreign dictionary into tubo's words. This is the answer to every tool having its own vocabulary: translation happens once, at the edge, and is data rather than code.

**Enumeration.** A closed list with its own synonyms: languages, countries, genres, media kinds, file kinds.

**Table.** A MongoDB collection with its namespace and indexes. Every document table has unique indexes on `head.canonical` and `head.alternate`.

## 5. The ontology

An `Ontology` is a dictionary bound to a namespace. It holds two kinds of value:

- **Kernel** values were set explicitly.
- **Deduced** values were worked out by a rule when somebody asked for them.

### Deduction

Asking for a missing concept runs the rules that can provide it (`ontology.py:101`). A rule has branches, and the first one that fits is taken. A branch may require other concepts, which are deduced in turn, and may test values or match a pattern. It then assigns a value, formats a string, decodes a string with named groups, or computes a digest.

Setting or deleting a concept also deletes everything deduced from it. So changing the volume of a location makes its path, folder and digest recalculate the next time they are read.

For this the engine remembers every concept a rule looked at, including those that made it skip a branch. If a full name was made of first and last, and a middle name is added later, the full name is deduced again. A value that was set explicitly is never dropped or hidden by a deduction.

**Tested** (`tests/test_deduction.py`). The original code broke this in three ways, described in section 13.

Deduction happens when a concept is asked for. Listing or copying an ontology shows only what has been set or already read. Addresses are formatted from such a copy, which is why the code reads `query.genealogy['language']` on a line of its own before building one.

`clone` and `project` copy only the kernel. Deduced values are never carried across. They are derived again under the rules of the new namespace.

**Tested:** given only `home id` 1234 and `media kind` 9, the engine deduced the home URI `/h/movie/1234`, the knowledge URI `/k/en/movie/1234` and the identifier `09000000004d28`.

### Merging two ontologies

`overlay` (`ontology.py:250`) merges a second ontology over the first, following each concept's type:

- **Plain value:** the newcomer wins, unless it is empty.
- **Object:** merged concept by concept.
- **List:** members that are *similar* are merged, the rest are added (`ontology.py:884`). The next section says what similar means.

So a later source can replace a value and add to a list, but it can never remove anything.

### Similarity

**You said:** this is the same as implementing an equal method for an object. And almost every namespace should declare at least its authoritative id: the home id for things tubo discovers, the key of the enumeration for a language or a country.

A namespace can declare `similarity`: one or more sets of concepts. Two entries are similar when every concept in one of the sets agrees (`ontology.py:590`). This is what makes merging lists work. It is only a matter of declaring the right set.

**You said**, about choosing the set:

- A concept missing from both entries is an equal null. A director has no character, and that must not stop two director entries from matching.
- Use the id that is reliable at that stage. When TMDb's answer is stored nobody in it has a home id yet, so the TMDb namespace uses the TMDb person id. In knowledge the homes are attached, so it uses the home id.
- A record with no home id can't exist.

- At least one concept in the set must have a value. Entries that have none of the keys don't match, so they can't all collapse into one. **You also said** that needing this suggests the wrong namespace is being used.

The check only covers a set that is entirely empty. If the id is missing but the occupation is there, two different people with the same occupation still match. That is the case the TMDb namespace is there to prevent: the set must contain an id that is present at that stage.

A namespace can list alternative sets, such as `person id` or `person uuid`. That is safe with this check: an alternative missing from both entries is ignored.

A person credited in a movie, show, season or episode is the worked example. The set is id, occupation and character, so one person can be an actor in two parts, a director and a producer.

**Tested** with live data, original code against the current one:

- Unforgiven has 156 credits on TMDb. The original knowledge record had 149, and Clint Eastwood was only a producer. Now all 156 are there, and he is actor, director and producer.
- Fawlty Towers went from 11 to 13, gaining its two creators. Its first episode went from 13 to 14.
- Nothing apart from people changed in any of the records.

### Documents

A `Document` (`ontology.py:354`) has:

- `head`: the namespace, created and modified dates, one canonical URI, all alternate URIs, and the **genealogy**.
- `body`: the actual content.

The genealogy is the set of identifiers that say *what this is*: the home id, uuid, TMDb id, disc and track number, and so on. Every URI is generated from it.

## 6. Addresses

Everything has a URI, and the first letter says what kind of thing it is.

- **`/h/` home.** Identity. One per work, person, genre, company, season and so on. It holds the home id, the uuid and the ids used by every outside source, and no content.
- **`/c/` source.** What one source said, translated into tubo's vocabulary: `/c/en/tmdb/movie/238`, `/c/itunes/...`.
- **`/c/local/`** is also a source, for things entered by hand. It is described in section 8, and is keyed by the uuid of the home.
- **`/k/` knowledge.** The answer composed from all sources. `/k/en/movie/1` depends on language. `/k/movie/1/people` does not.
- **`/m/resource/`** is one crawled file, keyed by the sha1 of its path.
- **`/m/asset/`** lists every file that belongs to one home.
- **`/q/job/`** is a job in the queue, or the record of one that ran.
- **`/s/`** is the live configuration.

One document answers to many addresses. **Tested:** the home of The Godfather answered to `/h/1`, `/h/movie/1`, `/h/movie/uuid/...`, `/h/movie/tmdb/238` and `/h/movie/imdb/tt0068646`. This is how a file named after a TMDb id, a link from iTunes and a hand-made record all arrive at the same work.

### The IMDb id is the glue

**You said:** the IMDb id is what ties the sources together. Everyone carries it as a secondary key.

The code uses it that way. Homes of movies, people, shows, seasons and episodes can all be reached by IMDb id. TMDb is searched by it through its `find` service. A season uses the id of its show plus the season number.

iTunes has no IMDb id to offer, so it is resolved in other ways:

- **By name.** The iTunes service has search addresses for movies, shows, albums and people, such as `/c/itunes/tv/show/search`. Nothing in the code calls them by itself. **Tested** with live data: the album search works. Shows are now found through their seasons, because Apple no longer answers for `tvShow`. Apple's search is of little use for movies. Asked for movies only (`media=movie`) it returns nothing. Asked for everything (`media=all`) it returns some, but most are missing: of 72 movies whose id is known it found 13, while 68 of those ids are still in the store. Adding the director or the year didn't help. An iTunes id you already have still works.
- **By iTunes ids stored in the files.** The vocabulary has the mp4 atoms: `cnID` for the content, `plID` for the playlist and `atID` for the artist. In TV episodes these are the ids of the episode, its season and its show. **Tested** with a small sample: most ids tagged with the US store still lead to the right title, and none of those with no store did. No rule in the code turns them into the ids a home uses.
- **By parent.** An episode or a track is found by its season or album id plus its number, and a season by its show id plus its number.

### The uuid is for what no source knows

**You said:** this is why it exists. Without it there is no way to index something that isn't in at least one of the sources. Jobs and tasks are created the same way.

A home id can only find a home that already exists: it comes from a counter when the home is stored. Every other way into a home depends on an outside source. The uuid is the one address that can be made up, and it depends on `/c/local/...`, so local can start a home by itself. **Tested:** asking for a movie home with a new uuid created it. After wiping everything except local, the old home id found nothing, and the uuid rebuilt the home with its local content attached.

So what comes from a source is named by the source, and what we create ourselves is named by a uuid. For matching in knowledge the home id is still the key, because by then everything has one.

One gap: if homes are lost and a movie is first asked for by its TMDb id, its new home gets a new uuid, and the old local record is left unattached.

### The home id and the umid

Home ids come from a counter in MongoDB. The umid (`ontology.py:1033`) packs one into 14 hex digits: media kind (2), nibble number (1), home id (10) and a check digit (1). It goes into the file name, so a file can be identified even if everything else in the name is wrong. In bio, the nibble number is the read number of a sequencing run. In multimedia it stays 0.

## 7. The resolver

`resolve(uri)` (`service.py:507`) works the same way for every kind of document:

1. Find the service and branch whose pattern matches. Named groups in the pattern become genealogy.
2. **Locate** the document in the branch's table by any of its addresses. If it is there, return it.
3. Otherwise **trigger** other URIs that may create it, **collect** identifiers from related documents, **fetch**, **parse** into tubo's vocabulary, **store** and locate again.

Asking is therefore enough. Nothing is imported in advance, and each answer is kept.

`store` (`service.py:660`) normalizes the body, builds all the addresses, and issues a home id and uuid for something new. On an update the new body **replaces** the old one, while the genealogy is **merged**, so identifiers accumulate. It then drops the documents listed as dependent.

### The handlers

- **Home** resolves the source document named in the pattern and copies its identifiers.
- **Knowledge** composes, as described in the next section.
- **Local** creates an empty record, ready for you to fill.
- **Fragment** reads files that hold a single stream: subtitles, chapters, audio and pictures.
- **Medium** lists the files of a home.
- **Crawlers** open a file. For a symlink they use the record of its target.
- **TMDb, iTunes, Wikidata and Wikipedia** fetch from outside. Rotten Tomatoes closed its service, so it was removed. The score of its critics comes from Wikidata.

### Preparing the answer of a source

**You said:** there is room to run additional Python when fetching from a source, so the data can be manipulated before it is handed to the engine.

A branch names a function in `preprocess`. It is a method of the service's own handler, and gets the query and the raw answer. What it returns is what the namespace interprets. The answer it returns is also what is kept as `original`. It is used when the shape of an answer doesn't fit, not to choose what is taken. That is the job of the namespace, by omitting a name. Today:

- `expand_tv_season` and `expand_tv_episode` (`module/multimedia/service/tmdb.py`) copy the id of the show into each season or episode, which TMDb leaves out.
- `resolve_media_kind` marks each credit of a person as a movie or a show.
- `parse_itunes_genres` turns Apple's tree of genres into a list.
- `describe` (`module/multimedia/service/wikidata.py`) flattens an item of Wikidata. Its facts point to other items by number, so it also asks for their names, in the language of the record and otherwise in English.

The TMDb, iTunes and Wikidata handlers support it. A new source calls it in its own `parse`.

### Updating is deleting

**You said:** this is fundamental. Almost every record has a rule that generates it, probably recursively from other records. So an update is simply deleting the record you want refreshed. The next request regenerates it.

**You said:** note the exact time a job started, and even with `--refresh` don't update a record whose last update is later than that, like the "visited" flag in Dijkstra's algorithm. The time is that of the **job**, not of each task, so a refresh of a whole folder fetches what its files share once. The cost is that a task can't refresh what an earlier task of the same job fetched. Nothing needs to: the one thing tasks hand to each other is files, and a file that was rewritten is noticed by its date and size. **Tested** (`tests/test_documents.py`).

A request that failed saves nothing, so it has no time to compare. Each job therefore keeps a list of the outside addresses that gave nothing (`Job.unanswered`), and none of them is asked again in that job. It covers ids a service doesn't know, services that are closed or down, and posters that are gone. It notes which of them the server really answered, with nothing, and which got no answer at all, because only the first says something about the work. The list is only in memory. It is not in the database on purpose: a service that was down for a moment would leave a work broken for good. The files of a folder are found before there is any task, so the scanner gets the list as well. **Tested** (`tests/test_documents.py`), and with the program on a folder with three files of an unknown movie: one request instead of three, and one again in the next run.

**A refresh is weaker than deleting.** `get --refresh` asks for a new answer first, and replaces the stored source only when a whole one arrived. Without one, the old source stays, and a page made from it can always be made again. `drop` deletes first, and is for getting rid of something. **Tested** (`tests/test_documents.py`): each outside address is silenced in turn, and then all of them, and no source is lost.

**You also said** deleting should cascade, to keep things sane. Every source now names what is built from it in `dependency`, so deleting a source drops the knowledge made from it, and what was made from that.

- A source with no language in its address, such as the images, drops the page in every language. One with a language drops only its own.
- It never reaches a home or a local record. The local service is marked `protected`, and only an explicit `tubo drop` of a local address deletes one.

The resolver works this way. `remove` (`service.py:473`) deletes a record and the documents its branch lists as dependent, and `resolve` rebuilds whatever is missing. **Tested:** after a source changed, the knowledge record kept its old value. Once dropped, it was regenerated with the new one.

Deleting a record doesn't delete what it was made from. To pick up new data from TMDb, drop the `/c/` record. The `/k/` record built on it goes with it.

### Home is the root

**You said:** home is the root of the tree. It is small because it holds only the minimum needed to keep the primary key associations. Unless something went horribly wrong, there is no reason to delete one. Almost everything except home and local can be wiped, and asking for the records rebuilds it.

**Tested:** a deleted home does come back, but with a new home id and uuid. The Godfather went from home id 1 to 2. Umids in existing file names contain the old id, so they would no longer lead to it.

Local is the other one to keep: it comes back empty, because nothing else holds its content.

### Clearing

`tubo clear` deletes everything tubo can make again: the answers of the sources, knowledge and assets. It is in the `development` interface (section 3), for when a change in the configuration makes what is stored out of date.

- **Homes and corrections stay.** `--local` and `--home` delete them, and have to be asked for.
- **The records of crawled files stay** too, because finding the files again takes a crawl. `--resource` deletes them. So does `--home`, since those records name their home by number.
- **The jobs and their history,** and the numbers already given to homes, are never cleared.
- With `-d`, before the action, it only says what it would delete.

A table that holds something that can't be made again says so in `table.json`, with `keep` naming the option that clears it. A table without it is cleared, so a new table filled in by hand has to have one.

**Tested** (`tests/test_documents.py`), and with the real program: 153 homes before and after, and the page of a movie was made again.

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

After merging, every embedded object is given its own home, and is then filled in from its own knowledge page (`module/core/service/knowledge.py:47` and `:75`). A genre inside a movie is therefore a real entity with its own identity, not a string.

The sources of a movie are, in this order: TMDb, TMDb's list of outside ids, Wikidata, iTunes, people, keywords, pictures, and local last. A namespace omits what a source shouldn't supply (section 14).

A record is kept for each language. **Tested:** the Hebrew and English pages of one movie are both right, and what is embedded in them is in the language of the page. The original saved the Hebrew answer of TMDb over the English one, so a database where a Hebrew page was ever requested may hold such records. Dropping them is enough.

### What local is for

**You said**, from memory: dump a knowledge record to a file, edit it to keep only what you want to override, and save that to local. Now everything can be regenerated. You get the latest from the sources, and your correction is still applied.

**Tested** in a trial copy with local connected for movies: a corrected title stayed after the source changed and knowledge was dropped, while the tagline followed the source.

Inside a list, the correction has to keep the concepts of the `similarity` set, or it is added as a new entry. A value that is part of the set, such as a character name, can't be corrected this way.

For something no source knows, local isn't a correction. It is the only source.

### Correcting something by hand

**You said:** local was something you started adding but never finished. It is now connected for movies, collections, companies, networks, shows, seasons, episodes, albums and tracks. People and groups already had it. It is always the last source, so a correction wins.

1. `tubo get /k/en/movie/1 > movie.json`
2. Edit the file, and keep only what you want to override.
3. `tubo set /k/en/movie/1 --file movie.json`

The file can be the whole document or only its body. A concept the namespace doesn't have is refused. A new file replaces the previous correction. To withdraw it, drop the local address. `tubo set -g` still changes the identifiers of a record, as before.

Saving a correction drops the knowledge built from it, and refreshing a page leaves local alone. The original emptied it. **Tested** (`tests/test_documents.py`), on a real MongoDB.

A local record has no language, so a correction applies to the page in every language. That is fine for a year and wrong for a title. It is an open question in section 14.

Genres, departments, occupations and keywords have no page of their own that a correction could be merged into, so they can't be corrected yet.

### Lists and dictionaries

**You said:** lists are a gray area. Sometimes you want to merge them and sometimes to replace them, and there is no way to settle that generically. So you have been slowly shifting to dictionaries indexed by a stable id, which in most cases is the home id.

**You also said** that similarity solves the merge, given the right set. I found no list in the media knowledge records that it can't handle: they are all lists of objects, so each can have a set. Two sources still have to agree on the values in it. If they spell a character differently, that is two roles.

The home id is available at the right moment: each source has its embedded objects expanded with their homes before it is merged (`module/core/service/knowledge.py:43`).

### Everything is assumed correct

**You said:** the fundamental principle is that all the information is correct and it is only added up. Treating some of it as wrong would need a full diff, and is a different discussion. So a local record can add and correct, but it can't remove.

### Lists that more than one source fills

- **People**, in movies, shows, seasons and episodes. Cast, crew and creators are joined into one `people` list, and in an episode the guests as well. Solved, as described in section 5.
- **Seasons of a show and episodes of a season**, from TMDb and iTunes. **Tested** with live data: Fawlty Towers used to list season 1 twice and its 6 episodes as 12. Now each is there once, with the ids of both sources. This needs the home to know both the TMDb and the iTunes id of the show, and I had to add the iTunes one by hand.
- **Pictures.** Posters, backdrops and stills are joined into one list. Nothing is matched, only added.
- **Bio.** Lanes, pools, samples and barcodes, from the lab server and then local. They have sets, most with alternative ids. **Tested** for barcodes only. Bio is only on `original` now.

Genres, keywords, companies and networks come only from TMDb today. They declare their home id, so they are ready for a second source. Certifications, reviews, pictures, and the credits inside a person or a company have no single id and no `similarity` yet.

## 9. Files

### From a name to a work

**You said:** there was a conscious effort to make things depend only on the file name, and not on the path. A file can be moved to any folder and still be recognized. The folders are written from what is known, and never read back. The volume is the exception, because it says where the file is and not what it is.

The `Scanner` (`jobqueue.py:176`) walks the given paths and decodes each name with rules. `resolve_inode` (`environment.py:1352`) then:

1. replaces alternate mount points with the canonical path,
2. finds which volume the file is in,
3. decodes the umid, if the name has one,
4. finds the home, and copies its identifiers into the location.

A file whose work can't be identified is ignored, with the reason recorded.

**Tested:** `tmdb238 whatever.mkv` was identified as The Godfather. So was `the godfather 1972.09000000000014.mkv`, from the umid alone. `The Godfather.mkv` was ignored, because no rule identifies a work from a title.

Names it accepts include `tmdb1396 s01e02 ...`, `imdbtt...`, `tvdb...` and, for music, `itmf... d1t2`.

### From a work to a name

`Task.produce` (`jobqueue.py:940`) decides where a new file goes. It copies the location, deletes everything about the place, applies the new volume and profile, and lets the rules deduce the path again.

The canonical forms for media are:

- `{volume}/movie/{kind}/{profile}/{title} {year}.{umid}.{kind}`, with `.{language}` before the umid for subtitles, chapters, pictures and single audio tracks
- `{volume}/music/{kind}/{profile}/{album id}/{disc}/...`
- `{volume}/tv show/{kind}/{profile}/{show}.{show umid}/{disc}.{season umid}/{show} s01e02 {title}.{umid}.{kind}`

The kind of a file is a closed list, the extensions in `rule/medium/kind`, which also says that `jpeg` is `jpg` and `ssa` is `ass`. A loose file named by an id, such as `tmdb33 whatever.mkv`, and an extracted piece are recognized only with one of those extensions, in lower case. Anything else, such as `.nfo`, `.torrent` or a folder with a dot in its name, isn't a file tubo knows. The list is repeated in the expressions of `rule/medium/resource/basename/parse`, and a test checks that they agree.

The path is made of a folder and a name, each deduced by a rule for the kind of place it is in: `canonic` for the library, `fragment` for the temporary workspace. This is the way core does it. The multimedia rules still used an older vocabulary, so no path could be deduced for a movie.

A piece extracted from a file has the digest of the path it came from in its name, plus its language and track number, for example `a23c...bb26.he.04.09000000000014.srt`.

**You said:** a profile is a way to have variations of something. To have the same movie twice, once in 1080p and once in 4K, something has to make them different, or one overwrites the other.

So the name of a file says which work it is, and the profile says which variation. It is part of every canonical path, and `/m/asset` lists all the variations of a work. If nothing sets a profile, core calls it `default`. The multimedia presets use `original`, `clean` and `normal`.

The file name doesn't carry the profile, and by the rule above the folder doesn't count. **Tested:** a file in a folder named `4k` and one in a folder named `1080p` both came out of a scan as `default`.

**A file outside every volume has a record too,** and it is stored. It is found by the digest of its path, and doesn't say a volume. What it does need is a name that leads to a known work, otherwise it is ignored. **Tested:** with and without a default volume. The older code meant to do it differently: each volume had an `index` setting, and a file was only worth storing (`Resource.indexed`) when its volume had it on. Nothing used that, and here `indexed` is always true.

**You said:** how a file carries its profile is an open question, and you have been through the options several times: in the file name, in a tag inside the file, or not at all. In the name, it would be encoded twice in one path, which could then contradict itself. You could name the profile when moving a file, to put it in the right one by hand.

**The older code answered part of it, by reading the content.** Its crawler (`_infer_profile`) looked at the largest stream of a file:

- Video: the H.264 profile and level, such as `High@L4.0`.
- Audio: `lossless`, `surround` or `lossy`, by codec.
- Subtitles, chapters and pictures: nothing. `original` and `clean` can't be seen in the content.

Copy, move and implode used that value. Transcode used the profile its preset declares, so `High@L4.0` in a preset is the name of the variation it makes, and a crawl of the result was meant to find the same value. A profile given by hand won over both. The preset's name works that way again: `iphone` makes `Main10@L4.1`. Reading it from the content wasn't ported, because it depends on the open question above.

It tells apart files with a different H.264 level, but not two encodings at the same level.

## 10. Jobs

- A **job** is one instruction: an action, paths and options. The rule `rule/job/implementation` picks the class from the action.
- A **task** is one unit of that work, usually one file.
- A **preset** says which actions it supports and with what settings. An action the preset doesn't list is refused. **You said:** it is a different set of parameters for doing something. Given a subtitle file, do you clean it or not? Encoding to H.264 in an mp4, with what settings? So a preset is *how* something is made, and a profile is *which variation* came out. A transcoding preset names the profile it produces (section 9), and one given by hand still wins.
- A **condition** lets a task wait for another. This is how follow-up work is chained.

When a task ends it queues a crawl of every file it made, in its own group. Whoever waits for the group therefore also waits until the products are known.

Every task crawls whatever it produced (`jobqueue.py:1032`), so the database follows the disk. When a file is gone, its record is dropped.

The queue runs in one of two ways. The command line runs its own list and exits. With `--submit`, the job is saved in MongoDB, and the daemon on the chosen host picks it up. That is how one database drives several machines. Tasks share a pool of slots: cores times a ratio, 1.5 by default.

Core has info, crawl, copy, symlink, move, delete, implode, explode, get, set, drop, backup, restore, export, import and rebuild, and clear for development. A move is an rsync followed by a delete. Bio, on `original`, adds its own.

### Implode and explode

**You said:** these are fundamental concepts, and always defined. The whole thing is a giant multiplexer and demultiplexer: in any domain there are containers, and you can break one into its streams, adjust them, and pack it back up. A generic pipeline can assume both exist, even when what they do isn't known yet.

So core declares `implode` and `explode`, with the options every domain shares, in the `default` interface that others extend. A module says what they do, with a rule for `rule/job/implementation`, and declares only the options it adds. Repeating core's would list them twice, because merging adds to a list. An action no module implements is reported, and nothing runs.

Bio implodes a run folder into a tar archive. In multimedia, `explode` takes a video apart, and `implode` puts one together. It was called `pack` until December 2026.

**You said:** keep the odd names. They are easy to search for, and won't clash with anything later.

### Bio as the worked example

`demux`, on `original`, shows the design at full stretch (`module/bio/queue/demux.py`):

1. Group the scanned files by flowcell and lane, one task each.
2. Get the lane's knowledge: its pools, samples, libraries and barcodes.
3. Find a crawled run folder through `/m/asset`, to learn the shape of the reads.
4. Work out an output file for each library with `produce`.
5. Write the configuration for `pheniqs` in that program's vocabulary, and run it.

Knowledge plus files gives a plan, the plan becomes a command, and the products are crawled. The media actions in the next section have the same shape.

Also worth reading there: `MergeTask` in the same file, for many files into one, and `module/bio/queue/sheet.py`, for a table filled in by hand that becomes local records.

## 11. Commands

`Command` (`command.py:14`) gives each outside program its own namespace. The preset's settings go in first, then the task's, then explicit ones. Concepts with a `cli` synonym become arguments. With `--debug` the command is only printed. Passwords are hidden in logs.

When a program fails, the last thing it said is part of the message in the log.

Multimedia declares HandBrake, mkvmerge, mkvextract, ffmpeg and `mp4kit`.

**`mp4kit`** (`tools/mp4kit`) takes the place of mediainfo, SublerCLI, mp4art and mp4file. It is a small C++ program over mp4v2 and the FFmpeg libraries, built with CMake: `cmake -S tools/mp4kit -B build`, then `cmake --build build`. That also downloads mp4v2 from [our fork](https://github.com/moonwatcher/mp4v2), in the exact version `CMakeLists.txt` names. The fork's `FORK.md` explains where it comes from and how to update it. The comment at the top of `main.cpp` says which file does what. It speaks tubo's vocabulary, so there is nothing to translate:

- `mp4kit read FILE` describes any media file as JSON, with the concepts of `ns/medium/resource`.
- `mp4kit write FILE DOCUMENT` changes an mp4 to match a document in the same words: tags, tracks, chapters and artwork. With a `source` it makes a new one, and its audio tracks can come from the source or from files of their own, each with a `delay` after the picture.
- `mp4kit optimize FILE` rewrites it so it can start playing before it is fully read.

Neither of the last two touches a file that is already what it should be. `write` compares the subtitles, the cover and the chapters with the ones in the file, in the exact form it would write them. `optimize` looks at the order of the parts. A large film takes about a tenth of a second to check.

## 12. Working on media files

### What is known about a file

A crawled file is a record with three parts: `meta` for the file and its tags, `stream` for its tracks, and `hint` for what the file itself can't say. Each stream has the namespace of its kind: video, audio, caption, image or menu. The main one is marked `primary`.

- **mkv, m4v, m4a, mp4** and the rest are read by `mp4kit` (`module/multimedia/service/container.py`).
- **srt, ass and chapters** are parsed by tubo itself (`module/multimedia/text.py`), and their slides are kept in the record. Hebrew files in the old Windows encoding are recognized.
- An audio track that starts late loses that when it is taken out of the file. The delay is measured in the mkv, kept as a `hint` on the extracted piece, and given back when packing.

### The actions

The task (`module/multimedia/queue/container.py`) applies the preset and decides where results go. What is done to each kind of file is in `module/multimedia/material.py`, in a class chosen by the rule `rule/container/implementation`. They are ported from the older code and run on Python 3.

- **prepare** queues two tasks for an mkv or an mp4: explode it, then implode the pieces with the `fragment` preset. The second waits until explode and everything it started are done. It is given up if any of them failed. A file without subtitles and chapters has nothing to take out, and is only packed.
- **explode** takes out the chosen tracks and chapters, and queues what the preset lists for each piece, such as making the clean subtitles.
- **implode** builds one mkv with `mkvmerge`, or an m4v with `mp4kit` when asked with `-k m4v`.
- **transcode** depends on the file: HandBrake for video, ffmpeg for audio and pictures, and the cleaning filters for subtitles, along with `--shift`, `--from` and `--to`.
- **update** puts subtitles, artwork and chapters into an m4v. A subtitle replaces the one in its own language, and other languages stay. The older code dropped them all first. With `--download` it also fetches a poster, see below.
- **tag** writes the tags that follow from knowledge, and removes the ones knowledge doesn't have. **You said:** retagging is to derive the tags from the knowledge base, drop the existing ones and apply. The details of a purchase stay: the account and its type, the store's country and the date. Only the file knows those. The older code only printed the result. If nothing differs, the file isn't touched.
- **optimize** rewrites the m4v so it can start playing early.

`prepare` is the only action that chains others.

**You said:** if you run `update` on an entire volume twice in a row, without touching it between the runs, the second should do nothing. The same holds for `tag` and `optimize`:

- The record of a file keeps the date and the size it had when it was read (`modified date`, which the older code took from mediainfo). As long as both are the same the file is not read, and when one differs it is. A subtitle edited by hand is noticed this way.
- The list of files of a work (`/m/asset`) is only made again when one of its files has a newer record.
- A work that no source knows gets no home, and leaves no record of corrections behind.
- What a file should hold is compared with what it holds, and it is only written when they differ.
- A file the action is not about, like a picture in the same volume, is passed over.

**Tested** on a volume with movies, episodes, subtitles, pictures, music and names that mean nothing. The first `update --download` made 1,194 requests, two for each person in the credits. The second read no file, wrote none, and only put together the lists the last change had dropped. It did make one request, see section 14. On a real film of 5.7 GB, one changed word in a subtitle gave one more `update` and one more `optimize`, and then nothing again. `transcode`, `explode` and `implode` refuse to replace a file without `--overwrite`.

Outside services are asked only for what is missing. **You said:** avoid hammering APIs.

Three rules hold for all of them:

- A file is never replaced by something made from it, and any other existing file only with `--overwrite`.
- If two tracks lead to the same file name, the first one makes it and the log says so.
- What is known about a file is dropped before it is replaced, and read again after it was changed in place.

`--debug` shows every command and document without changing anything.

### An mp4 is only an input

**You said:** mp4 is a generic container. It can be a movie, music, an audiobook or anything else, so it is only ever an input, like mkv.

- **The name decides.** `tmdb603 x.mp4` is a movie, `tmdb1396 s01e01.mp4` an episode, `itmf1 d1t2 x.mp4` a music track. Without an id in its name a file is ignored, like any other.
- **The content is only a check.** When the name says movie and there is no moving picture, when a music track has one, or when the file's own label says something else, the task stops and says why.
- **It is packed like an mkv.** `prepare` makes an m4v of a movie or an episode, and an m4a of a music track. `-k mkv` makes an mkv. English and Hebrew captions are taken out as srt, and a sound track that starts late stays in sync.
- **The library never has one.** `update`, `tag` and `optimize` pass it over, and nothing is ever packed or transcoded into an mp4.

An audiobook has no address and no source in tubo yet, and `.m4b` is not a known extension. Recognizing files without an id is the work of a separate module with a command of its own (below), because tubo isn't supposed to deal with everything it sees.

**Tested** with the program on short clips (`IncomingMP4` in `module/multimedia/material.py`, and `tests/test_material.py`).

### Finding out what a messy name is

**You said:** pick up new downloads without a human, never stop and wait, and keep a short list of what is ambiguous, in a table, with a command that shows it and what the issue was.

This is the module `module/identify`. It plugs into core the way multimedia does, and nothing else in tubo calls it.

- **`identify -r FOLDER`** finds out what the new files are. It never renames, moves or changes a file. It only records what they are.
- **`question`** shows what it could not decide and why. `question 3` shows every file of one question.
- **`answer 3 ...`** settles one: a candidate by its number, an id (`tmdb603`, or `tmdb31623 s03`), `title` when a release orders the episodes differently, `6=7` or `20=ignore` for a single episode, `ignore` for all of it, or `upgrade`. An answer that leaves a file without an episode is refused. One about a season also holds for episodes of it that arrive later.

**What is new.** The first time a folder is looked at, everything in it is old. After that a file is new if it wasn't there before, or its size or date changed. `--all` looks at the old ones too. A file written in the last minute waits for the next time, and so does one that TMDb didn't answer about. `-R` asks again about the files that have a question.

**When it is sure.** Exactly one film has the title, the year and the length. Exactly one show has the name, and every episode of the season fits by its title, or by its number and length when it has no title. Releases order episodes differently, so files of a season in one folder are judged together: the titles win over the numbers when they account for every file.

**When the library has it already** the file is not simply passed over, because it can be a better copy of something old. A bigger picture (DVD, 720p, 1080p, 4K) makes it an upgrade. Otherwise, a library file that is newer than the download was most likely made from it. If the library's is older, that is a question. Nothing is replaced. Several downloads of the same work are a question too.

**`ingest`** takes the files that were identified into the library (`module/identify/queue/ingest.py`). It is `prepare`, told what each file is instead of reading it from the name, and it takes the same options. Given folders, it only takes the files in them.

- The download stays where it is, unchanged, because it may still be shared. Its record is removed afterwards, and so are the pieces that were taken out of it.
- A file that is in the way is not replaced, also not for an upgrade. That is a question, and the answers are `replace`, `retry` and `ignore`. The old file is only gone when the new one is finished.
- Anything else that goes wrong is a question too, and the file isn't tried again until it is answered.
- A file that changed since it was identified has to be identified again first.
- Only mkv and mp4 can be packed.

The tables are `identify_folder`, `identify_file` and `identify_question`. `clear` leaves them alone unless it is told to delete what was made by hand.

**Tested** in `tests/test_identify.py`, with the program on made-up files of the right length and on copies of real downloads, and its judgement on the names and lengths of 1,043 real downloads.

### The cover

`update --download` fetches a poster when the library has none of the pictures the preset looks for. The option is from 2010 in the older code ("only download images if --download flag specified"), but what it does was lost in the rewrite of 2012.

The preset decides the language: English, and Hebrew when there is no English one. Of those it takes the poster with the best rating on TMDb. The result is a png of at most 1024 pixels in the library, at `movie/png/normal`. To use a picture of your own, put it there under the same name.

Pictures are fetched one at a time. When TMDb can't be reached or refuses, the rest of that job asks for no more, and the files go on without a cover. Without the option nothing is fetched.

It works from the pictures in the knowledge, so for a movie whose images were stored before pictures knew what they show (`image class`), refresh those first.

Not ported: choosing another poster from the command line (`--choose-movie-poster`). Not done: pictures for an episode. `transcode` also accepts `--download`, and ignores it.

### The tags

The namespace `ns/medium/resource/meta/tag` deduces what it can: the artist from the director or the show, the album name of a season, the sort names, the parental advisory from the rating. New rules beside the existing ones give it the title and the description. Credits come from the people in knowledge, by occupation. Genre and network of an episode come from its show.

**Tested:** a correction made by hand reaches the tags of the file.

### What the presets contain

A preset describes a selection. `pivot` says which files take part: this file, its fragments, or other files of the same work. `transform` then either *chooses* the first track that fits or *selects* all that fit, and overrides settings on them. The default preset has these actions:

- **explode:** take English and Hebrew subtitles and the chapters out of the mkv. Keep each subtitle in two profiles, `original` and `clean`.
- **transcode:** H.264 in an m4v, pictures to at most 1024 pixels, and extracted DTS, TrueHD or FLAC to AC3 at a bitrate that depends on the number of channels.
- **implode:** put video, audio, clean subtitles and chapters back into one file.
- **update:** English and Hebrew subtitles, artwork and chapters.
- **prepare**, **tag** and **optimize:** supported, with no settings.

A separate preset, `ac3audio`, also takes out DTS, TrueHD and FLAC tracks and implodes them as AC3, into an mkv or an m4v. More than 6 channels become 5.1. An mkv keeps the original FLAC next to the AC3, but not the DTS or TrueHD. In an m4v the converted track takes the place of the original, in the same position and in sync. **Tested** with a beep: 0.3 ms apart.

The cleaning filters are now in `subtitle.json`. They drop credits and advertising in both languages, strip formatting, and repair typical OCR mistakes such as `Iook` for `look`.

Changed in the presets: `atv2` and `atv3` are gone, English is preferred before Hebrew, and the "Smart" subtitle track is gone. **You said:** players had no way to say "I prefer Hebrew subtitles, but if there are none, show me English", and Smart was that choice, computed in advance.

HandBrake returns 0 even when it gives up, for example on an option it no longer knows, so tubo checks that the file was really written and otherwise aborts the task with HandBrake's reason. HandBrake takes audio settings as one list for all tracks. A rule that leaves a setting out gets `auto` in its place, so the setting of one track never lands on another. 

**iphone** makes H.265 10-bit up to 1080p, with a stereo AAC track for every source track and a surround track next to it when there is one. AC3 and E-AC-3 are copied, other surround sound becomes 5.1 E-AC-3 at 640 kbps. Atmos inside E-AC-3 survives, in HandBrake and in `mp4kit`. **Tested** on clips of two real movies: the sound is the same byte for byte, and the `dec3` atom has the Atmos marker. Atmos in TrueHD is lost, because no iPhone plays TrueHD. New presets for Apple devices and H.265 are a separate piece of work.

### Tested

On files made for the test, with English and Hebrew subtitles, two audio formats, one of them starting 250 milliseconds late, and chapters:

- `prepare` ran six times from nothing and gave the same result each time, with every track in place and the delay kept, also in the m4v.
- `transcode`, `implode`, `update`, `tag` and `optimize` ran on the result, and `mp4kit` read back what was expected. A second `tag` found nothing to do.
- A damaged file stops with the reason, and nothing is packed from it.

I haven't run any of it on your library or your database. Try it first on copies.

### Still missing

- **Playlists.** There is a table and a knowledge address, but no home for a playlist to have.
- **Cleaning up.** The extracted pieces stay in the temporary workspace after packing, as they did before.
- **Dolby Vision, H.265 and burned-in choices.** Nothing in the presets handles them yet.

## 13. What changed since the original code

The aim is to complete the original work, in the way it was designed. An earlier attempt of mine, a website and tools written beside this engine rather than from it, is kept on the branch `lan-library` and is not part of this.

Changes so far:

1. **`similar`** (`ontology.py:595`) treats a concept missing from both entries as an equal null, and needs at least one concept in the set to have a value.
2. **A person in a credit has its own namespace**, one for each stage: `ns/tmdb/credit/person`, keyed by TMDb person id, and `ns/knowledge/credit/person`, keyed by home id. Both add occupation and character.
3. **TMDb records that hold credits have their own namespaces**: `ns/tmdb/movie/people` and `ns/tmdb/tv/show`, `season` and `episode`. The tables in `table.json` point to them.
4. **Core people and groups** are keyed by home id only.
5. **Bio is removed**, with the `tar` and `untar` actions and the chart page, which only worked for it. `boot.json` enables multimedia. The configuration that loads is the same as before.
6. **Deduction keeps its promise.** In the original code the answer could depend on when something was read:
   - What made a rule skip a branch was forgotten, so a concept added later didn't change what had been deduced without it.
   - When a deduced value was dropped, a value that was set explicitly was dropped with it if the same rule provides both.
   - A value decoded from a string hid one that was set explicitly.

   **Tested** in every core and multimedia namespace that has rules, with 2,940 ontologies filled at random and read along the way. In the original, 391 gave a different answer depending on when they were read, home addresses among them. Now none do. In live records it restored `simple tv episode name`, which the knowledge record of an episode was missing.
7. **Freebase is removed**: its ids, the rules and addresses made from them, and the TMDb lookups by them. The service closed in 2016.
8. **Inheritance**, as described in section 4. The namespaces for TMDb's shows, seasons, episodes and credits, and for credits in knowledge, are extensions.
9. **The authoritative id as `similarity`** in 16 namespaces: the home id in 14, and the enumeration key for language and country.
10. **Two faults in merging lists.** Two lists of plain strings that share a value recursed without end, and matching objects failed when the list had no `single` setting. The merge no longer needs that setting.
11. **`spoken languages`** points to `ns/knowledge/language`. The namespace it named doesn't exist.

12. **iTunes no longer supplies** the title, release date, country or artist of a movie, nor the names and dates of shows, seasons and episodes that TMDb also has. The country was that of the store, and the date often that of a later release. A work that only iTunes knows now has no title. The other way round, `long description` is deduced from TMDb's `description` for a movie or show that iTunes doesn't have.
13. **Movies have an `external` record**, as shows already did, and knowledge takes the ids in it. From the Wikidata id, a rule deduces `wikipedia url`, in the language of the record. It isn't stored: whoever shows a page has to ask the ontology for it.

14. **Mistakes in the configuration are reported** when it loads (section 4), and those it found are fixed. Among them are the misspelled `tubo minfor version`, an address of seasons that never matched, and a default for `verbosity` that set `volume`.
15. **It runs on current versions:** Python 3.14, MongoDB 8 and today's Flask. `queue.py` is now `jobqueue.py`, because Python has a module of that name. A task that fails in an unexpected way now ends instead of leaving its job waiting forever.
16. **Local is finished** (section 8), with `tubo set --file` to save a correction.
17. **Deleting cascades** (section 7).
18. **Pages in more than one language** work, and no longer overwrite each other's sources.
19. **iTunes finds shows** by name again.
20. **Paths** can be deduced for every kind of media (section 9). A file in the library has a `kind` again: core leaves the list of extensions to each module, bio had one, and multimedia didn't.
21. **Crawlers and actions** work (section 12).
22. **Wikidata is a source,** `/c/{language}/wikidata/movie/{wikidata id}`, and the same for shows. It gives the Wikipedia article, where a work was filmed and is set, its period, awards, subjects and what it is based on. It has no iTunes ids, on purpose. Records of TMDb's outside ids that were stored before this change have to be dropped once, or the Wikidata id in them isn't seen.
23. **A movie in a collection** has a page again. The movie expanded its collection and the collection its movies, until Python gave up. The collection inside a movie now has a namespace of its own, `ns/knowledge/movie/collection`, the way a credit inside a person does.
24. **Wikipedia is a source that is only used on request,** `/c/{language}/wikipedia/movie/{wikidata id}`, and the same for shows. The record has the title, the address, the introduction, the plot and the whole article as text. No document names it as a source, so nothing fetches it until somebody asks for its address, and then it is kept. This is what a button on the website should do. `resolver.locate` says whether a record is already there, without fetching it. `tubo get --refresh` with the address fetches the article again and replaces the one that was kept. If Wikipedia does not answer, the old one stays. That is the difference from dropping the record first. An article in which no heading is in the list `plot heading` of the service has no plot; the list is in English. A page that shows the text has to credit Wikipedia and link to the article. Wikidata also gives `nominations` and `rotten tomatoes critics score` now, the newest one it has.

`ns/tmdb/movie/people` is not an extension. It has only what TMDb's credits answer contains.

### Running the tests

`python3 tests/test_deduction.py` and the others run by themselves. `tests/test_documents.py` needs a MongoDB and is skipped without one. Set `TUBO_TEST_MONGODB` to its host. It uses a database named `tubo_automatic_test` and deletes it. None of the tests needs the internet. There are 84.

## 14. Answers and open questions

**You decided:**

1. **Deleting cascades.** Deleting a record should also delete what was built from it, to keep things sane. Done, see section 7.
2. **Local is always the last source,** for every kind of thing, so a correction wins.
3. **A local record also holds the ids of outside sources,** so that it can be joined again if homes are ever lost.
4. **Each source supplies what it is good at.** iTunes used to win everywhere, because the aim is files that suit Apple software and TMDb was very young. Now a namespace omits the iTunes name of a concept it shouldn't supply, so it is never parsed. For movies and shows, iTunes supplies descriptions, ratings and its own ids. Titles, release dates and people come from TMDb.
5. **iTunes ids found in files** probably belong in the home, once verified. This is done by a separate script that produces a patch for the database, not by tubo itself. The same goes for matching IMDb ids to iTunes ids.

   A first patch is ready for review, outside this repository, in `tubo-itunes-match/patch.json`. It has 72 of your movies, each with the id already in its file, confirmed by Wikidata and by title. Eleven more were left out, with the reason in `patch-refused.json`. Nothing has been applied.
6. **A file with only a title stays unidentified.** You added an IMDb id or similar to the name by hand. Reliable ways to identify messy names are worth exploring.
7. **The folder layout** in section 9 is mostly still the one you want.
8. **Purchase details stay** when a file bought from iTunes is tagged. Done, see section 12.
9. **An iTunes id is used, never looked for.** When a home has one, iTunes is asked about it. When it doesn't, tubo does without. The search addresses exist, but only answer when asked by hand. **Tested:** resolving a movie, a show and an episode without an id made no request to Apple, and the movie with an id made one.
10. **Ratings come from TMDb,** and are those of the United States. TMDb wins over iTunes, which often says only "Unrated", and a correction wins over both. A movie has the rating of its first release that has one. When TMDb has none, that of iTunes stays. An episode has the rating of its show, unless iTunes or a correction gives it its own. **Tested** (`tests/test_documents.py`), and on the real service: `tag` wrote R in Unforgiven and TV-MA in an episode of Breaking Bad. Movies stored before this need a refresh.
11. **Extracted pieces are temporary.** Their scope can be tied to the job, so the job can delete them when it ends. Not yet: you want things to be stable first. Subtitles are the exception, because they become metadata.

   You remembered storing subtitles in the database for this. They are there, but in the record of the file. **Tested:** `delete` on an srt drops its record, and the slides with it. So before a job cleans up, the slides need a place that outlives the file.

12. **The order is** prepare, transcode, update, tag, optimize. When Apple can play the video as it is, repack it with `prepare -k m4v` and leave transcode out.

**Still open:**

1. What would you change in the folder layout?
2. How a file says which profile it is once its record is gone (section 9). **You said:** leave it for now. The options are: not at all, in the file name, or in the umid.
3. Does the nibble number mean anything in multimedia?
4. Should a correction by hand be able to belong to one language? Today it applies to all of them.
5. Where should the slides of a subtitle live, so that they outlive the file?
6. `tag` still removes the iTunes content id and the xid, because they name the work in the store and not the purchase. Should they stay as well?
7. When a source says it doesn't know a work, that isn't remembered, so every run asks once more. How long should tubo believe a "no"?

## 15. What is left

Everything planned here before is done, and is listed in section 13. What remains:

1. **New presets** for current Apple devices, with H.265, from the presets HandBrake has today.
2. **The website.** It is on `lan-library`, with code of its own beside the engine. It should read this engine instead.
3. **Playlists:** a home and a namespace for them.
4. **Applying the iTunes patch,** after you have looked at it.
5. Whatever comes out of the open questions in section 14.

**Not planned:** TheTVDB. **You said:** there is no reason to pay for access at the moment, and it can be considered if it turns out to offer real value. The older code had a handler, removed in February 2014. TMDb still supplies its ids and the home addresses for them are here, so nothing is lost by waiting. What would change this is episode numbering that TMDb and iTunes can't settle.
