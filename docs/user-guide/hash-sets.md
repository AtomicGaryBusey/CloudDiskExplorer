# Known-file hash sets

A hash set is a list of the hashes of files that are already known. cdexp hashes the files of a volume and finds each one
in your sets:

- A **known-good** set lists the files of usual software, for example NIST's National Software Reference Library (NSRL).
  Set these files aside.
- A **known-bad** set lists files that you must find, for example malware.

## Use a set file

A set can be a file on your computer. No database is necessary. cdexp reads these formats:

- the SQLite database of NSRL RDS version 3
- a CSV file with a header, for example the output of `hashdeep`
- a list with one hash on each line, for example the output of `sha256sum`.

```
cdexp hashsets add my-good known-files.txt --known-good
cdexp hashset --set my-good --show not-known-good web01
```

The second command shows only the files that no known-good set contains.

| `--show` | The files that it shows |
|---|---|
| `matches` | Files in a set (the default) |
| `known-bad` | Files in a known-bad set |
| `not-known-good` | Files that are in no known-good set |
| `all` | All files that cdexp hashed |

cdexp reads each file completely. On a cloud disk, this downloads the data of the volume. To read less, give folder
paths after the disk, or use `--max-size`.

## Keep a large set in PostgreSQL

A large set can be in a PostgreSQL database. Then more than one computer or agent can use the same set. These steps run
the database in [Docker](https://docs.docker.com/get-started/get-docker/) on your computer. We tested them with the
`postgres:17` image.

**Before you start:**

1. Install Docker, and start it.
2. Make sure that cdexp has the `postgres` extra. The commands in [Install](install.md) include it.
3. On Windows ARM64, you must also supply the `libpq` library. Read [Install on Windows](install-windows.md).

**1. Choose a password, and keep it out of your command history.**

On macOS and Linux:

```bash
read -rs PGPASSWORD && export PGPASSWORD
export POSTGRES_PASSWORD="$PGPASSWORD"
```

On Windows, in PowerShell 7:

```powershell
$env:PGPASSWORD = Read-Host -MaskInput 'Database password'
$env:POSTGRES_PASSWORD = $env:PGPASSWORD
```

**2. Start the database.** The command is the same on each system.

```
docker run -d --name cdexp-hashdb --restart unless-stopped -e POSTGRES_PASSWORD -e POSTGRES_DB=hashsets -p 127.0.0.1:5432:5432 -v cdexp-hashdb:/var/lib/postgresql/data postgres:17
```

Only your computer can connect to this database. The volume `cdexp-hashdb` keeps the data when you remove the container.
Docker keeps the password in the settings of the container, where each user of Docker on the computer can read it.

If a PostgreSQL server already uses port 5432, use a different first port, for example `127.0.0.1:5433:5432`, and the
same port in the address below.

**3. Import a set.** cdexp copies the set into a table of the database, and records the name of the set.

```
cdexp hashsets import nsrl RDS_2026.03.1_modern_minimal.db "postgresql://postgres@127.0.0.1:5432/hashsets#nsrl" --known-good
```

Do not put the password in the address. cdexp refuses an address that contains one. It reads the password from
`PGPASSWORD` or from [the password file of PostgreSQL](https://www.postgresql.org/docs/current/libpq-pgpass.html).

**4. Use the set.**

```
cdexp hashset --set nsrl --show not-known-good web01
```

To see your sets, use `cdexp hashsets list`. To remove a name, use `cdexp hashsets remove nsrl`. The table stays in the
database.

### Protect a shared set

**Someone who can write to a known-good set can use it to hide malware.** For a set that stays in use, make two database
accounts: one that owns the tables and imports, and one that can only read them. Register the set with the address of the
read account, so that the command line, the GUI, and the MCP server all use it.

This does not protect against a program that runs as you: it can read your PostgreSQL password file and use the other account.

## The full NSRL set

Get the set from [NIST's download page](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download/current-rds).
The "Modern Minimal" set of 2026.03.1 is large:

| Item | Size or time |
|---|---|
| Download | 18.8 GB (a zip file) |
| Database in the zip file | 181.8 GB |
| Free disk space that you need for the import | About 220 GB |
| Table and index in PostgreSQL | 13 GB |
| Disk space that Docker uses for them | About 19 GB |
| Import | About 40 minutes on a Windows ARM64 laptop |

## In the graphical interface

First record the set with `cdexp hashsets add` or `cdexp hashsets import`. Then, on a volume, select **Any volume** >
**Hash sets…**. After this analysis, the folder view marks each file that is in a known-bad set, and asks you before you download it.

## What a result tells you

- **Known-good** means that the file agrees with a row of a known-good set. It does not show that the file is safe to run.
- A file in a known-bad set stays known-bad, also when a known-good set contains it.
- **`conflict`** means that one hash of the file agrees with a row, but a different hash does not. Examine this file.
- **`md5-only`** means that the set gives only an MD5 for the file. This is not sufficient to set the file aside.

For each option and column, read [`hashset`](cli.md#hashset) in the command guide. It also shows how to give the database
one account that imports and one account that only reads.
