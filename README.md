# LSPPP

LSPPP is a small PPP packet driver for DOS, originally written by David Lindauer. It provides modem dialling, PPP negotiation and an Ethernet packet driver interface for DOS TCP/IP applications. The original driver also supports dynamic IP and DNS configuration, BOOTP, PAP, CHAP and Van Jacobson TCP header compression.

## Why this repository exists

While testing LSPPP 1.0 with [TPC-VModem](https://github.com/gpdm/TPC-VModem) and [TPC-mwbrowser](https://github.com/gpdm/TPC-mwbrowser), I ran into a number of compatibility and stability issues.

One of them turned out to be related to LCP Echo Replies. LSPPP appears to copy the Magic Number from the incoming Echo Request instead of returning its own negotiated Magic Number, causing pppd to reject the reply and eventually terminate the connection.
Furtherly, LCP Echo Requests were not answered while an application was transmitting its own payload through LSPPP. Both of which would cause premature PPP session disconnects.

As LSPPP is unmaintained for many years, I had to either live with a workaround, or go for a proper bugfix.
I choose the latter to address the root cause in LSPPP to make it work out-of-the-box with my two projects.

This is an independent fork of LSPPP 1.0, based on the [FreeDOS package](https://gitlab.com/FreeDOS/net/lsppp).

## Changes from original LSPPP

I don't intend this to become a major rewrite, but stay true to the original implementation with only some small fixes to move my companion projects forward.

Some fixes include:

* Bugfix to LCP protocol dispatcher and echo reply handler
* Cleanup helper for Packet Driver handles (see also [README](src/README.TXT))
* revised Makefile for TASM 4/5
* assembly patches for Open Watcom (for cross-platform assembly)

For more details see [CHANGES](CHANGES).

## Building

The GitHub project includes two builds:

* a native build assembled in DOSBox-X using TASM 5.0
* a cross-platform assembled build using OpenWatcom

I provide both builds for now, just to rule potential compat issue caused by cross-platform OpenWatcom assembly.

Additionally, both builds are also available as a [UPX](https://github.com/upx/upx) compressed package.

### Native Build on DOS

The original source and Borland MAKEFILE are in `SOURCE/LSPPP`. The original build requires Turbo Assembler (`TASM.EXE`), Turbo Linker (`TLINK.EXE`) and Borland Make (`MAKE.EXE`).

With those tools available on the DOS PATH, change to the source directory and run `MAKE`:

```bat
CD SRC
MAKE ALL
```

The distfiles will be placed into `build/TASM`.

### Cross-platform Build on Linux and Unix systems

LSPPP can also be built natively on Linux and macOS using Open Watcom V2.
With `wasm` and `wlink` available in your PATH, simply run:

```bash
./build.sh
```

NOTE: For assembling with `wasm`, some compatibility patches are required to the source code.
These patches are not part of the plain source files found in `src`, but are only applied temporarily
during the assembly run.
See [patches/README.md](patches/README.md) for more details.

The resulting dist files are placed in the `build/WATCOM` directory.

### UPX Compression

The repo provides the `compress.sh` script, which can apply UPX compression to the binaries, if desired.
Compression is not applied by default on local builds.

It should be straight forward:

```text
Usage: ./compress.sh TASM|WATCOM
```

## Documentation

See the [original LSPPP documentation](src/README.TXT) for command line options, usage and limitations.

## License

LSPPP is Copyright (C) 1997 to 2003 David Lindauer and is distributed under the GNU General Public License, version 2, or (at your option) any later version. See [LICENSE](LICENSE).

Modifications and extensions Copyright (C) 2026, Gianpaolo Del Matto (THE PHINTAGE COLLECTOR).