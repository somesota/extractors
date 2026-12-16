# GoFlateLoader: the result and its limits

## Fields
Hex is lowercase, without prefix. Offsets and lengths are numbers. Lists of strings are sorted.

| Field | Content |
|---|---|
| `version` | `V0`, `V1`, `V2a`, `V2b`, `V2c`, `V2d`, `V2e`, `V2f`, `V2g`, `unknown` (decoded, see below) or `decoder not read` (no payload) |
| `encryption[0]` | `algorithm`, `constants` of a known decoder, and `key` when it is known exactly |
| `other.payload` | `file_offset`, `length`, `encoded_sha256`, `sha256`, `architecture`, `trailing_letters`, `padding_matches_key`; `trailing_words` only when the bytes after the sections are words in UTF-8 with some that are not ASCII (Factory-v3 form) |
| `other.padding_rule` | V0: how the number of letters is chosen when it does not come from the key, absent otherwise |
| `other.key_loaded_before_call` | V0, Factory-v3 form: `true` when the key was read where the call loads it last, in a decoder function of its own. Absent otherwise |
| `other.cut_bytes` | V0: how many bytes the decoder removes at the end of the payload, absent if none. `other.payload` describes the payload before this cut |
| `other.key_range` | V2d: `high_and_middle_bytes` and `rotation` from the code, `lowest` and `highest` of the ten keys that fit the number of letters |
| `other.seeds` | V2e: `stream` and `shuffle`, the first values of the generators, and `cut`, the letters dropped at the end |
| `other.digits` | V2f and V2g: `strings`, how many strings hold the digits, and `order`, `one after the other` or `hundreds, tens, units` (one string for each) |
| `other.steps` | `unknown`, decoded by its loops: the steps, such as `add 29 1` (multiple of the index, constant), `reverse`. |
| `other.decoder` | `decoder not read`: `function` and `address` of the decoder, `file_offset` and `length` of the encoded data, `steps_read`, and `unread_step` with its `address` and `reason` |
| `other.status` | `decoder not read`: a sentence that says it |
| `other.plain_pe_files` | PE files copied as they are: `file_offset`, `length`, `sha256`. They are not the payload |
| `other.go_build` | `version`, `module_path`, `build_id`, `settings`: claims of the file |
| `other.certificate` | `signed`, `subject`, `serial`, `sha256`, `subject_key_identifier`, dates, `valid_days`, `issuer_is_subject`, `own_signature_verifies` |
| `other.junk` | `strings` of the filler code, `copies`, `set_sha256`, `sketch` |
| `other.decoy` | `strings` of the harmless program, `set_sha256`, `sketch`. A URL in it is not infrastructure |
| `other.markers` | the five markers of the build. `extra_steps` is `all`, `none`, some names, or `not visible` |
| `warnings` | what is missing or partial, with the reason |
| `binaries[0]` | MACO class only, when a payload was decoded: the payload, `datatype` `payload`. Its SHA-256 is `other.payload.sha256` |
| `other.parent_tags` | MACO class only, the tags of the loader: `packer:goflateloader` with `binaries`, `family:goflateloader` always, then for a known build `version:<build in lower case>` and its `loading:` and `recipe:` tags (README, [The tags](README.md#the-tags)). `unknown` and `decoder not read` get no version tag |
| `other.child_tags` | MACO class only, with `binaries`: `unpacker:goflateloader` for the payload |

**Version `unknown`.** Look at `encryption[0].constants`. If it is there, the decoder is a known one, and the markers could not be
read (`other.markers` is absent) or are those of no known build (`other.markers` is there), or the letters of a V2f or V2g file do not fit its key. If it is absent, the decoder is new, and
`other.steps` describes it. In each case a warning gives the reason.

**V2f and V2g.** `file_offset` is the place of the first string of digits, `length` counts the digits (three for a byte), and
`encoded_sha256` is the hash of the strings joined in the order of the code. The payload of V2g includes the letters at its end,
as for the other builds: the digits hold them, but the loader stops before.

**Hidden names.** `extra_steps` is `not visible` when not even `VirtualAlloc` can be read, which every build needs: the loader hides
the names of its Windows functions, and nothing is known of these steps. This is the case of V2f and of one V0 file.

**Functions without names.** Two V0 files have hashes in place of all their function names. The functions of the loader are then
those of the compilation unit that holds the copy, and the handover is told by its constant arguments 1, 2, 3 and 4. The result has
the same fields, with a warning that starts with `decoy:`, because the set-up code can only be told by what calls it.
Only V0 is tested on such files.

**Padding.** In V0 to V2c, V2f and V2g, the builder ends the payload with `key // 10` random letters, and `padding_matches_key` says whether
they agree with the key. V2d also has letters, but its code holds only a part of the key: `padding_matches_key` says that
they agree with this part. The exact rule cannot be tested there, and `lowest` and `highest` assume it.
Some V0 files have 512 letters whatever their key: the count is right, `padding_matches_key` is false and `padding_rule` says
`fixed number of letters (512), not key // 10`. This does not weaken the name: the decoder is read in the code and the payload is
a valid PE file. In the four files seen, the code holds the key itself and not a pointer to it. Three of them also cut the letters
(`cut_bytes` is 512).
The Factory-v3 form of V0 ends the payload with words (English, then Chinese in UTF-8; 18 to 72 bytes in the 13 files seen), not
letters. Their count is `trailing_words`, `padding_matches_key` is absent and `padding_rule` starts with `no letter rule`. This
does not weaken the name either.
The letters are never used to find a key. In V2f and V2g, if they do not fit the key, the version is `unknown`, with a warning. Many payloads have 37 bytes of their own before these letters: 4 bytes, the byte
0x20, 32 bytes, of unknown meaning. They are not counted, even if the last ones are letters. If a payload ends in other letters of
its own, they are counted: `padding_matches_key` allows for 16, but `lowest` and `highest` of V2d are then too high by 10 for each. V2e removes its letters itself: `not applicable`.

**Comparing files.** Same `set_sha256`: same strings. Seven or eight shared entries of `sketch`: same template. Keys of V2d are
compared by `high_and_middle_bytes` and `rotation`.

**Counting.** `decoder not read` is a configuration of the family too: count extractions by `other.payload.sha256`.

## Limits
- The payload that is written or sent is the one before any cut (`cut_bytes`) and with its trailing letters or words: the loader
  itself may map a few bytes less. A payload over the size limit of the service that receives it is lost there, not here.
- Only the first 50 MB are read. The certificate of a longer file is usually lost: it is at the end.
- The certificate is read only at the place that the PE header declares. `unreadable signature` means that there is no readable one
  at this place: some files declare a wrong place, and their certificate is elsewhere. `signed` only says that a place is declared.
- The key of a known build is found by the instructions around it. If a compiler writes them in another way, or if a constant of
  the decoder changes, the reader of unknown decoders takes over: the payload is still given, the version is `unknown`,
  and there is no `key`.
- A file whose functions have no names is read only if its decoder is a known one. Otherwise the result is empty.
- Unknown decoders are read on x64 only. On x86, `other.decoder` names the function that copies the encoded data, not the decoder.
- The reader of loops knows byte passes, masks and shuffles of linear congruential
  generators, and index tables, in the function that makes the copy. It explains the decoder.
- V2f is known on x64 only. The order of its strings is not read from the code: both are tried, and the valid PE file decides.
- A V2g file that cannot be decoded gives nothing: it has neither the large copy nor the mapping code that `decoder not read` needs.
- Most V2f files give no junk and no decoy strings, with a warning: no constant text was found for them.
- A payload is read up to the size of the input that is read (50 MB); the largest seen is 42.5 MB, and it takes about 4 s
  and 370 MB. Reading loops is also limited in work: about 10 MB for steps like those of V2e.
- Build, junk and decoy need the Go function table (Go 1.18 or later) and at most 24 MB of code.
- A string without a proven length is left out, and the field is marked `partial` in a warning. Strings under 3 bytes are left out.
- `decoder not read` rests on three habits of the mapping code. Another program that uses the same source gives it too.

## YARA rule
It is wider than the extractor, which then decides. A Go program matches when it has the two divisions of the V1 decoder, a copy of
2 KB or more to the heap, or the test of a relocation block size. V2g has none of them and matches by the first state of its stream: a constant with the upper 44 bits of the
splitmix64 step and other low bits, just before the step itself. The public constants alone never match. A key of 1,048,576 or more
would not match; those seen are below 1,000,000. Most V2e builds match by the last one alone: one with
other mapping code would not be selected. The 13 Factory-v3 x64 files match by the divisions (in their decoder function), the
copy to the heap and the relocation test; the rule did not change in revision 6. A match is not a detection of the family.
