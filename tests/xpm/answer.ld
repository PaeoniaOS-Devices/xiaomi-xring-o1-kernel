/* SPDX-License-Identifier: GPL-2.0 */
ENTRY(answer)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
	. = 0x1000;
	.text : { *(.text) . = ALIGN(0x1000); } :code
	/DISCARD/ : { *(.comment) *(.note*) }
}
