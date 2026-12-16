# somesota extractors

Malware config extractors in the [MACO](https://github.com/CybercentreCanada/Maco) format, one folder per family.
Each extractor reads a file as data only: it does not run the file or fetch anything. A decoded payload is written to disk
only when the command line asks for it, and is handed to MACO as a binary of the model.

## Families

| Folder | Family | Reads |
|---|---|---|
| [`goflateloader/`](goflateloader/) | GoFlateLoader, a Go loader that carries an encoded PE file | build, payload, key, certificate, junk and decoy strings; the decoded payload itself |

Each folder has its own `README.md` (how it works, how to add a build), `OUTPUT.md` (the fields of the result and its limits),
`requirements.txt` and `tests/`.

## Run
With MACO installed, in an isolated environment, since the input is malware:
```
pip install -r <folder>/requirements.txt
maco <folder> <file> --pretty
```
Each extractor can also run on its own: see the `Run` section of its README.

## Folder layout
```
<family>/
  <family>_maco_extractor.py   MACO class: metadata, YARA rule, call to the extractor
  <family>_extractor.py        the extractor, usable without MACO
  README.md, OUTPUT.md
  requirements.txt
  tests/                       generated fixtures, checks, expected results
```

## Sharing
The extractors are marked `TLP:CLEAR`.
