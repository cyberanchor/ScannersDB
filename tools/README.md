# Tools

Scripts that collect the scanner lists and keep the data files in sync. Python 3.9+ with PyYAML
(`dnf install python3-pyyaml` or `pip install pyyaml`); no other packages. Every script reads and writes the records
through `scdb.py`, so the files keep one format. `SCDB_DATA_DIR=/other/folder` points the scripts at a copy of the
records, `SCDB_CACHE` at another cache folder (default `~/.cache/scannersdb`).

| Script | What it does |
|---|---|
| `update.sh` | Full refresh: import, export, README tables, checks. Prints what changed; commit `data/` and `README.md` after reading it |
| `import_sources.py [--apply] [--offline] [--no-lookup] [--only SOURCES]` | Downloads every list in `sources.yaml`, applies the correction rules and compares with the records. With `--apply` it adds new networks (and new records). It never removes networks: those no upstream list has any more are listed in the report (`~/.cache/scannersdb/review.md`) for a decision by hand |
| `sources.yaml` | Upstream lists: download address, format, which record each file or section feeds, and the correction rules (networks put under the wrong company, invalid prefixes) |
| `enrich.py [--refresh] [ID ...]` | Looks up the owner (ASN, ISP, ORG, country) of networks that have none at ip-api.com and regroups the blocks. `--refresh` asks again for every network |
| `set_fields.py CHANGES.yaml` | Writes hand-checked fields into records (`{id: {field: value}}`, `null` removes a field, `rename: new-id` renames) |
| `export.py [OUTDIR]` | Builds `data/lists/`: combined lists, one list per record, CSV and JSON |
| `readme_table.py [--check]` | Writes the generated parts of `README.md` (scanner tables) and `data/README.md` (sources, corrections) |
| `test_data.py [--fix]` | Checks every record, the overlaps between records, `sources.yaml`, `data/lists/` and the README tables. Run it before every commit; `--fix` rewrites records that are only off in format |
| `where.py ADDRESS ...` | Tells which record holds an address (also `-` to read addresses from stdin, for example from a firewall log) |
| `check_rdns.py [--limit N] [ID ...]` | Reverse DNS of single addresses against the record's `rdns` patterns. A PTR that names another host hints that a cloud address has been given to someone else. Only reports (`~/.cache/scannersdb/rdns.md`) |
| `scdb.py` | Shared module: load / save records in the canonical YAML format, checks, grouping networks by owner, the ip-api.com client and its cache |
| `sweep.sh ptr AS... \| irp [END] \| known FILE` | DNS sweeps with dnsfast that find scanner addresses: PTR of every address an AS announces, the Internet Research Project `cloud-scanner-%08x` names, and the match of a PTR result against the records (below) |
| `known_ptr.py [--new-only] [FILE ...]` | Reads `dnsfast ptr` output (`ip<TAB>name`) and prints the PTRs that match a record's `rdns` pattern: `ip  name  record  listed\|new`. `new` = no network of that record holds the address yet |
| `dnsfast/` | dnsfast 1.1.0, the C DNS toolkit behind the sweeps (replaces massdns, dnsx, mapcidr, asnmap, hexsweep and ptrsweep). Build with `dnsfast/build.sh`; its own [README](dnsfast/README.md) (in Russian) has every option, the tests and the benchmarks |

## How a network gets into a record

1. `import_sources.py` reads every upstream list into (source, record, network). Lists name organisations in their own
   way: a file per organisation (OpenFilters, Connie-Wild, wdes), a comment line before each group (OpenFilters
   `universities.nft` and `other.nft`, PublicGuard) or one feed per operator. `sources.yaml` maps each of them to a
   record id.
2. The correction rules drop, move or rewrite the entries that were checked to be wrong.
3. Per record, networks inside a bigger network of the same record are dropped; the rest are looked up at ip-api.com
   (100 per request, 15 requests a minute, answers cached) and grouped into blocks by owner. Adjacent networks of one
   owner are merged.
4. The source files a record got networks from are added to its `sources`.

ip-api.com is free for non-commercial use and answers over plain HTTP; a first full run (about 35 000 networks) takes
about 25 minutes, later runs only look up new networks.

## Updating

```bash
tools/update.sh                # or step by step:
python3 tools/import_sources.py            # compare only, read ~/.cache/scannersdb/review.md
python3 tools/import_sources.py --apply    # add the new networks
python3 tools/export.py && python3 tools/readme_table.py && python3 tools/test_data.py
```

## Finding new scanners with DNS sweeps

Many scanners name their hosts (`*.censys-scanner.com`, `port-scanner-*.prod.linode.com`): the `rdns` patterns of the
records. A PTR sweep of a cloud network finds the addresses a scanner moved to before any list has them; PR #2 came
from a sweep of AS63949 (Linode). The scanners on rented clouds change addresses within hours, so a sweep is a
snapshot: check each `new` address by hand before adding it.

Build dnsfast once (x86-64 Linux; gcc or clang, make, OpenSSL headers or `--no-tls`):

```bash
tools/dnsfast/build.sh                  # -> tools/dnsfast/dnsfast (release: -O3, LTO, hardening flags)
tools/dnsfast/build.sh --pgo --test     # profile-guided build, after the unit tests and 42 offline scenarios
tools/dnsfast/build.sh --install        # also copy it to ~/.local/bin (--install /usr/local for another PREFIX)
tools/dnsfast/build.sh --no-tls         # without OpenSSL: `asn` then asks RADB/NTT/RIPE whois instead of RIPEstat
```

Sweeps (results in `~/.cache/scannersdb/sweep/<job>/`, `SWEEP_DIR` for another folder):

```bash
tools/sweep.sh ptr AS63949                        # Linode: prefixes.txt, ptr.txt, known.tsv (about 1.4 M addresses)
tools/sweep.sh ptr AS14061 AS20473 -- --auth-rate 500   # several ASes in one job, gentler on their name servers
tools/sweep.sh irp 65536                          # cloud-scanner-00000000 .. 0000ffff.internet-research-project.net
tools/sweep.sh known ptr.txt                      # match any ptr result (also an old one) against the records
grep -P '\tnew$' ~/.cache/scannersdb/sweep/ptr-AS63949/known.tsv
```

- `ptr` gets the AS prefixes (RIPEstat, else RADB/NTT/RIPE whois; IPv4 only), finds the authoritative name servers of
  every /24 and asks them directly (RD=0): no public resolver and its rate limits are involved. 3 passes, shuffled
  order, at most 1000 queries per second per name server (`--auth-rate`).
- `irp` asks public resolvers (the 12 built in, `-r FILE` for your own): keep the range small, their terms of use
  apply. The full space is 2^32 names.
- Ctrl-C or a lost connection: run the same command again and it continues from the checkpoint. A finished job is
  kept; remove its folder to sweep again. A second run of the same job is refused while the first one works.
- Exit code 2 means some queries got no answer after every pass; they are listed in `<result>.lost`.
- Options after `--` go to dnsfast unchanged: `--rate Q` (global ceiling), `-t N` (threads), `-q`, `--match REGEX`
  (ptr: print only matching names), `-j` (JSON lines; `known` needs the text output). `tools/dnsfast/dnsfast --help`
  lists them all.
