# Run by U-Boot from the first eMMC partition. Never returns to U-Boot, whose next
# steps would be to boot from USB and then from the network.

# The rescue flag is block 0x400 of the third partition (crates/layout), "RESC".
# Clear it first, so that rescue starts once and not forever.
part start mmc 0 3 omnia_area
setexpr omnia_flag ${omnia_area} + 0x400
mw.l 0x2000000 0 0x80
if mmc read 0x2000000 ${omnia_flag} 1 && itest.l *0x2000000 == 0x43534552; then
	echo "Rescue was requested"
	mw.l 0x2000000 0 0x80
	mmc write 0x2000000 ${omnia_flag} 1
else
	if load mmc 0:1 0x1000000 loader.bin; then
		bootz 0x1000000 - ${fdtcontroladdr}
	fi
	echo "The loader is missing or damaged"
fi

# The mode that starts a shell and changes nothing: 7 LEDs on the reset button.
setenv omnia_reset 6
run bootcmd_rescue
reset
