# Build the intentionally-vulnerable teaching samples.
#
# These programs are INTENTIONALLY VULNERABLE and exist only as static-analysis
# demo targets. They are not real software/firmware. See each .c file's header.
#
# Requires mingw-w64:  brew install mingw-w64
#
# Three families:
#   * PE samples        (*.c except *_fw_*.c / *_elf_*.c): Windows x86 PE (.exe) +
#                        Intel HEX (.hex via objcopy). Dangerous calls resolve by
#                        NAME via the PE import table -- name-based detection demo.
#   * Firmware samples  (*_fw_*.c): freestanding, no libc, built to a flat Intel
#                        HEX code image (-j .text) the way embedded/industrial
#                        firmware ships. No import table -- STRUCTURAL detection.
#   * ELF samples       (*_elf_*.c): 32-bit x86 ELF relocatable objects (.o) built
#                        with clang -- the format used across embedded Linux / RTOS
#                        / ground systems. Dangerous calls stay named via ELF
#                        relocations -- name-based detection, like a PE.

CC      := i686-w64-mingw32-gcc
OBJCOPY := i686-w64-mingw32-objcopy
CLANG   := clang

# -O0            keep the code straightforward to read as a CFG
# -fno-builtin   don't fold strcpy / byte-copy loops into rep-movs/intrinsics
# -fno-stack-protector  no __stack_chk guards cluttering the frame
PE_CFLAGS := -O0 -fno-builtin -fno-stack-protector -g0
FW_CFLAGS := -O0 -fno-builtin -fno-stack-protector -ffreestanding -nostdlib -g0
# -target i386-...  32-bit x86 ELF;  -fno-pic  keep calls as direct, linkable rel32
ELF_CFLAGS := -target i386-unknown-linux-gnu -O0 -fno-pic -fno-builtin -fno-stack-protector -g0

FW_SRCS  := $(wildcard *_fw_*.c)
ELF_SRCS := $(wildcard *_elf_*.c)
PE_SRCS  := $(filter-out $(FW_SRCS) $(ELF_SRCS),$(wildcard *.c))

PE_EXES  := $(PE_SRCS:.c=.exe)
PE_HEXS  := $(PE_SRCS:.c=.hex)
FW_HEXS  := $(FW_SRCS:.c=.hex)
ELF_OBJS := $(ELF_SRCS:.c=.o)

all: $(PE_EXES) $(PE_HEXS) $(FW_HEXS) $(ELF_OBJS)

# Extra link libraries, per target. log_telemetry uses wnsprintfA from shlwapi.
LDLIBS :=
log_telemetry_vuln.exe log_telemetry_fixed.exe: LDLIBS := -lshlwapi
handle_telemetry_packet_vuln.exe: LDLIBS := -lshlwapi -lws2_32
handle_telemetry_packet_fixed.exe: LDLIBS := -lws2_32

# --- PE (Windows) samples: .exe then .hex from the .exe ---
$(PE_EXES): %.exe: %.c
	$(CC) $(PE_CFLAGS) -o $@ $< $(LDLIBS)

$(PE_HEXS): %.hex: %.exe
	$(OBJCOPY) -O ihex $< $@

# --- Firmware samples: freestanding object -> flat .text as Intel HEX ---
$(FW_HEXS): %.hex: %.c
	$(CC) $(FW_CFLAGS) -c -o $*.o $<
	$(OBJCOPY) -O ihex -j .text $*.o $@
	rm -f $*.o

# --- ELF samples: 32-bit x86 ELF relocatable object via clang ---
$(ELF_OBJS): %.o: %.c
	$(CLANG) $(ELF_CFLAGS) -c -o $@ $<

clean:
	rm -f *.exe *.hex *.o

.PHONY: all clean
