tubo
====
tubo turns media files into an organized library, and keeps what is known about them. It is written for python 3. See `ARCHITECTURE.md`.

The genomic data processing pipeline built on the same engine is on the branch `original`.

Python dependencies: `pymongo`, `xmltodict` and `flask` 

Command line utilities: `make` `mongodump` `mongoexport` `mongoimport` `mongorestore` `rm` `rsync` `tar`  `pigz` `pixz` `pbzip2`

tubo requires a mongodb instance and several JSON config files. 
tubo refers to two environment variables called `TUBO_HOME` and `TUBO_SYSTEM_HOME`, defaulting to `~/.tubo` and `/usr/local/etc/tubo` respectively, 
in those it will look for the `repository.json`, `host.json` and `setting.json` configuration files with files found in `TUBO_HOME` taking precedence.

    usage: tubo [-h] [-S] [--host HOST] [-d] [--version] [-v LEVEL] ACTION ...

    Lior Galanti lior.galanti@nyu.edu NYU Center for Genomics & Systems Biology

    optional arguments:
      -h, --help            show this help message and exit
      -S, --submit          Submit job to queue
      --host HOST           local host name
      -d, --debug           only print commands without executing
      --version             show program's version number and exit
      -v LEVEL, --verbosity LEVEL
                            logging verbosity level

    pipeline operations:

      ACTION
        info                report medium information
        crawl               crawl resources
        copy                copy resource into location
        symlink             symlink resource to location
        move                move resource into location
        delete              delete resource
        get                 get documents
        drop                drop documents
        backup              create a BSON database snapshot
        restore             restore database from BSON snapshot

repository.json
===============
What all the machines share: the volumes, a temporary workspace on each machine, and the database. This is `setting/home/repository.json`:

```json
{
    "enumeration": {
        "temporary workspace": {
            "element": {
                "alice": {
                    "host": "alice", 
                    "path": "/home/lg/.tubo/temp"
                }, 
                "pooh": {
                    "host": "pooh", 
                    "path": "/home/lg/.tubo/temp"
                }
            }
        }, 
        "volume": {
            "element": {
                "croton": {
                    "host": "alice", 
                    "path": "/media/croton"
                }, 
                "denver": {
                    "host": "alice", 
                    "path": "/media/denver"
                }, 
                "haifa": {
                    "host": "alice", 
                    "path": "/media/haifa"
                }, 
                "oakland": {
                    "host": "alice", 
                    "path": "/media/oakland"
                }, 
                "portland": {
                    "host": "pooh", 
                    "path": "/media/portland"
                }, 
                "seattle": {
                    "host": "pooh", 
                    "path": "/media/seattle"
                }, 
                "vancouver": {
                    "host": "alice", 
                    "path": "/media/vancouver"
                }
            }
        }
    }, 
    "repository": {
        "home": {
            "mongodb": {
                "database": "tubo", 
                "host": "pooh"
            }
        }
    }, 
    "rule": {
        "rule/genealogy/volume": {
            "branch": [
                {
                    "apply": [
                        {
                            "property": "volume", 
                            "value": "portland"
                        }
                    ]
                }
            ]
        }
    }, 
    "system": {
        "repository": "home"
    }
}
```

host.json
=========
```json
{
    "system": {
        "host": "pooh"
    },
    "rule": {
        "rule/genealogy/profile": null, 
        "rule/genealogy/volume": {
            "branch": [
                {
                    "apply": [
                        {
                            "property": "volume", 
                            "value": "portland"
                        }
                    ]
                }
            ]
        }, 
        "rule/task/preset": null
    }
}
```

setting.json
============
Finally the setting.json file can be used to override login specific settings. For instance:

```json
{
    "system": {
        "interface": "development"
    },
    "enumeration": {
        "temporary workspace": {
            "element": {
                "localhost": {
                    "host": "localhost", 
                    "path": "~/.tubo/temp"
                }
            }
        },
        "volume": {
            "element": {
                "epsilon": {
                    "host": "localhost", 
                    "path": "~/.tubo/epsilon"
                }
            }
        }
    },
    "rule": {
        "rule/genealogy/profile": null, 
        "rule/genealogy/volume": {
            "branch": [
                {
                    "apply": [
                        {
                            "property": "volume", 
                            "value": "epsilon"
                        }
                    ]
                }
            ]
        }, 
        "rule/task/preset": null
    }
}
```

mongodb setup
=============

```
use admin
db.createUser(
  {
    user: "siteUserAdmin",
    pwd: "<admin password>",
    roles: [ { role: "userAdminAnyDatabase", db: "admin" } ]
  }
)

use tubo
db.createUser(
  {
    user: "tubo",
    pwd: "<tubo password>",
    roles: [ { role: "readWrite", db: "tubo" } ]
  }
)

use tubo
db.grantRolesToUser( "tubo", [ "readWrite" ] )
```