HVP Extractor/Repacker + Automatic Filename Recovery
===========================================================

The HVP header stores CRC32 hashes of entry names. Obscure 2 uses the CRC32
of the NAME itself, not the complete directory path. The public Obscure 2
research tools confirm this and provide hash lists. The two directory hashes
in MIB_EN.hvp resolve to:
  0xaae2dd77 -> voices
  0xf359c142 -> en

IMPORTANT:
MIB_EN.hvp is not the same asset set as the Steam PC OGG voice files. The
archive you supplied contains raw data, so a complete 419-name recovery cannot
be honestly guaranteed from the public PC list alone.

This version solves that problem by allowing the program to automatically
scan a folder containing the ORIGINAL GAME FILES. Every filename is CRC32
hashed and compared with the HVP hashes.

BEST METHOD:
1. Put this tool next to the game or point it at the game's extracted data.
2. Run:
   python hvp_tool.py extract-named "MIB_EN.hvp" "C:\path\to\game"

The program scans all filenames recursively, matches hashes, and extracts
using the recovered original names. Unmatched files retain their hash name.

You can also use a public hash list:
   python hvp_tool.py extract-named "MIB_EN.hvp" hash_lists

Or both:
   python hvp_tool.py extract-named "MIB_EN.hvp" "C:\path\to\game" hash_lists

To only see recovery results:
   python hvp_tool.py recover "MIB_EN.hvp" "C:\path\to\game"

This creates MIB_EN.hvp_names.json with all matches and ambiguous collisions.

For the normal workflow:
   python hvp_tool.py extract "MIB_EN.hvp"
   python hvp_tool.py repack "MIB_EN.hvp_extracted" "MIB_EN_NEW.hvp"

The recovered-name extraction also creates hvp_manifest.json, so it can be
repacked normally.

Why a candidate folder is needed:
CRC32 is one-way and many different strings can produce the same 32-bit value.
There is no mathematically reliable way to reconstruct an unknown filename
from only its CRC32. The reliable method is to compare the hash with a
candidate filename corpus (another platform's files, the executable's
strings, a hash list, or an unpacked game directory).

The included public lists come from the Obscure 2 HVP research tools.
