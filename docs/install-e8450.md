# Installing on a Linksys E8450

Status: carried out on one router on 2027-01-01, with updates over the network and losses of power after that. No router of this kind is in use at a site. The radios have no driver.

The router must run OpenWrt with the layout that has all in UBI (`linksys,e8450-ubi`), as its installer of 2022 and later makes it. Its serial port is inside the case, and nothing here needs it. With a cable there, U-Boot, our loader and the kernel can all be read at 115200 baud.

## What goes where

U-Boot starts the program in the volume `fit`, and the recovery system in `recovery` if that one is damaged or if memory holds the record of a crash.

| Volume | Before | After |
|---|---|---|
| `fip`, `factory`, `ubootenv`, `ubootenv2`, `recovery`, `boot_backup` | U-Boot, the router's own data, the recovery system | the same |
| `fit` | OpenWrt's system | our loader |
| `openwrt` | | OpenWrt's system, under this name |
| `rootfs_data` | OpenWrt's settings | empty and small: U-Boot would make it again, and starts nothing if it cannot |
| `anosmnia` | | our partition, as on the Omnia but without room for blocklists |

## The steps

1. **Copies.** On the running OpenWrt, copy each volume (`/dev/ubi0_N`, whose name is in `/sys/class/ubi/ubi0_N/name`) to a file `ubi-NAME.bin` on your computer. They contain passwords and keys. Without `ubi-rootfs_data.bin` OpenWrt's settings are lost, and `ubi-factory.bin` exists only once in the world.
2. **The files.** For the first installation, build loader and system with `GUARD=1`:

   ```
   export IMAGE_KEYS=... DISK_WRITE=1 GUARD=1
   tools/build e8450; tools/build-loader e8450
   omniactl image sign --platform e8450 --version VERSION --signing-key KEY target/kernel-e8450-guard-write.bin IMAGE
   mkdisk VOLUME --uboot-image UBOOT_IMAGE --loader target/loader-e8450.bin --slot-a IMAGE --config FIRST.toml --router-key NAME=FILE
   ```

   With `--router-key`, which the config names in `[keys]`, the pin of the router is known before it starts. There is no console to read it from.
3. **The recovery system.** Crash OpenWrt with `echo c >/proc/sysrq-trigger`. After half a minute the recovery system answers at 192.168.1.1, without a password: nobody else may be on that cable.
4. **Write.** `tools/install-e8450 VOLUME UBOOT_IMAGE`. It compares all that it has written, and then whether the volumes that must stay are as they were. Until its last step, which exchanges two names at once, U-Boot starts OpenWrt's old system. Then `reboot` there.
5. **Confirm within ten minutes**, from the LAN of the config: `omniactl status`, then `omniactl flash-confirm`.

## If it does not answer

With `GUARD=1`, each start leaves the record of a crash in memory, and only `flash-confirm` removes it. After ten minutes without it, the router restarts into the recovery system, and `/sys/fs/pstore` there has what our loader and kernel have said. Any other restart leads there, too, until somebody has confirmed.

This holds for every start and not only the first, except after a loss of power, which empties the memory. So it is for trying things out: a router that stays must get a system and a loader without it. An update replaces only the system. To replace the loader, go to the recovery system again and repeat step 4, which also begins with a new config and new keys.

Without `GUARD=1`, only a loader that finds no good system in either slot starts the recovery system.

## Back to OpenWrt

`tools/install-e8450 --restore FOLDER`, with the copies of step 1, from the recovery system. It takes two runs, each followed by a restart: after the first one OpenWrt starts without its settings, and after the second one with them. The first run erases our volume with the router's keys.
