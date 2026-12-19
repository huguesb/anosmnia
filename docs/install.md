# Installing on a router

Status: a plan, not carried out. Nothing here has been written to a router. It needs the owner's approval, and the open points at the end settled first.

Block numbers count 512-byte blocks from the start of the eMMC. They were read from router b; check router a before relying on them.

## What is there now

| Blocks | Contents |
|---|---|
| 0 | Partition table; entries 3 and 4 are empty |
| 2048 to 35327 | Partition 1, FAT: OpenWrt's `boot.scr`, `zImage` and device tree |
| 36864 to 250367 | Partition 2: OpenWrt's root and settings |
| 250368 to 15269887 | Not in any partition |

U-Boot is in a separate chip (SPI NOR), with its environment and the rescue system.

## What installing writes

In this order, so that OpenWrt boots until the last step:

| Step | Where | What |
|---|---|---|
| 1 | Blocks 262144 to 438271 | Our area, copied from a disk built by `host/mkdisk`: boot state, empty storage areas, the signed image in slot A |
| 2 | Block 0, bytes 478 to 493 | Partition entry 3: type `da`, first block 262144, 176128 blocks. The rest of block 0 stays as it is |
| 3 | Partition 1 | New files `loader.bin` and `openwrt.scr`, a copy of OpenWrt's `boot.scr` |
| 4 | Partition 1 | `boot.scr` is replaced. From here on, our loader starts |

Partition 2 is not touched. Nor are U-Boot, the rescue system, the eMMC boot partitions and the eMMC's own settings.

Closing the network boot hole (architecture, section 2.2) is a separate decision: `boot_targets=mmc0` in the U-Boot environment, one write to SPI NOR.

All of this can be done from OpenWrt. Before step 1:

- copy the first 128 MiB of the eMMC to another machine, and check the copy's hash;
- check that block 0 matches the table above and that blocks 262144 to 438271 are not in use;
- connect the serial console.

After each step, read back what was written and compare.

## What the running system writes

| Who | When | Where |
|---|---|---|
| Loader | Every boot | Boot state: 2 blocks in blocks 262144 to 263167 |
| Loader | No good image in either slot | Rescue flag: block 263168 |
| Boot script | Rescue flag is set | Clears that block |
| System | Update | The slot that is not running, and the boot state |

The loader and the storage driver never write outside partition 3.

## Back to OpenWrt

**Once.** Stop U-Boot at its prompt on the serial console, then:

```
setenv devtype mmc; setenv devnum 0; setenv distro_bootpart 1
load mmc 0:1 0x1800000 openwrt.scr
source 0x1800000
```

**For good.** In OpenWrt, copy `openwrt.scr` over `boot.scr`. Partition entry 3 and the area behind it do not disturb OpenWrt and may stay.

**If neither script works.** Load `zImage` and the device tree by hand, as `openwrt.scr` does, or write back the copy of the first 128 MiB from the rescue shell (reset button, 7 LEDs).

## What can go wrong

| Problem | Result | Way out |
|---|---|---|
| Power is lost in step 1 or 3 | OpenWrt still boots | Start again |
| Block 0 is damaged in step 2 | Neither system boots. U-Boot goes on to USB, then network boot from the WAN side | Serial console or rescue shell; write block 0 again. Unplug WAN during the installation |
| `boot.scr` is damaged in step 4 | The same | Start OpenWrt at the prompt, as above |
| The loader cannot read the eMMC, or hangs | Resets, at most 60 s apart | Start OpenWrt at the prompt |
| The new system does not work | After 3 starts the other slot is tried. With one slot filled, the same image starts again and again | Start OpenWrt at the prompt. Fill both slots before a router leaves the bench |
| Neither slot has a good image | Rescue shell; the router does not route | Someone on site, with the serial console |
| The loader was built with the wrong public keys | It trusts no image, so rescue | Test the exact `loader.bin` from RAM first |
| An OpenWrt upgrade | May replace the partition table, which removes entry 3 **[assumption]** | Do not upgrade OpenWrt while both are installed |

## Open points

None of these has been tested:

- Writing to a real eMMC. The write code ran only against QEMU's emulated card and a model in unit tests.
- The loader on a router with a disk of ours. In RAM on router b it started, read the eMMC, found no partition and reset. The hand-over to the kernel was tested separately, with an image inside the test program.
- `loader/boot.cmd`, in any U-Boot. Test it at the prompt first, with the rescue flag clear and then set.
- The rescue system on these routers, and that mode 6 in `omnia_reset` means the shell. The number is inferred: 7 LEDs, counted from 0, as U-Boot does for its memory speed mode.
- Power cuts on real flash. The driver asks the card for reliable writes, which should protect neighbouring data. QEMU cannot show whether that works.
- The kernel has no storage code yet. It cannot install or confirm an update, or report that it is healthy.
