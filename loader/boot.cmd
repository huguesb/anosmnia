# Run by U-Boot from the first eMMC partition. Never returns to U-Boot, whose next
# steps would be to boot from USB and then from the network.

# The loader asks for rescue with two words in memory (loader/src/platform), which
# survive a reset but not a power cut. Clear them first, so that rescue starts once.
# Nothing here writes to the eMMC.
if itest.l *0x100000 == 0x43534552 && itest.l *0x100004 == 0xbcacbaad; then
	echo "Rescue was requested"
	mw.l 0x100000 0 2
	dcache flush
else
	for attempt in 1 2 3; do
		if load mmc 0:1 0x1000000 loader.bin; then
			# U-Boot would take 8 bytes of the board's random generator for a kaslr-seed in
			# the device tree. The generator then needs about five seconds before it has
			# the 64 bytes that our system waits for. A kaslr-seed that is there already
			# is left alone, so give it one, in a copy of the device tree. It is not
			# random, and nothing uses it.
			if fdt move ${fdtcontroladdr} 0x2000000 0x40000 && fdt set /chosen kaslr-seed "<0x0 0x1>"; then
				bootz 0x1000000 - 0x2000000
			fi
			bootz 0x1000000 - ${fdtcontroladdr}
		fi
	done
	echo "The loader is missing or damaged"
fi

# The mode that starts a shell and changes nothing: 7 LEDs on the reset button.
setenv omnia_reset 6
run bootcmd_rescue
reset
