# Installing on a router

Status: carried out twice on 2026-12-19. On the test router on serial line b, next to a fresh OpenWrt 25.12.6; `tools/test-storage` tests updates, rollback, damaged images, rescue and resets during writes there. And on the one on line a, in place of OpenWrt (next section). Any other router needs the owner's approval first.

The steps around it, for replacing a router at a site, are in [migration.md](migration.md). The Linksys E8450 has [a page of its own](install-e8450.md).

Block numbers count 512-byte blocks from the start of the eMMC. They hold for OpenWrt's official image; check each router before relying on them.

There are two ways. The rest of this page is about the first, which keeps OpenWrt. The first start, and what the system writes, are the same in both.

## In place of OpenWrt

This erases OpenWrt and everything else in the first 214 MiB of the eMMC, which is all that OpenWrt's image uses. Our partition goes on for another 938 MiB. Of those, only the first MiB of each copy of the blocklists is erased, and what else was there stays. It needs no OpenWrt that works, only the serial console and the network adapter of the lab:

```
mkdisk DISK --loader target/loader-omnia-release.bin --slot-a IMAGE --slot-b IMAGE --config FIRST.toml
tools/install-router a DISK --unit-file FILE
```

FILE holds the router's serial number, as `printenv serial#` shows it in U-Boot. Keep it outside the repository. The tool stops if the router has another one. A router that runs a release ignores what is typed on its console, so the tool then asks you to restart it, with `omniactl reboot` or by its plug, and waits ten minutes for U-Boot. U-Boot writes the disk, with the workaround for its clock ("What the running system writes"), and then the tool reads all that it wrote back. That takes less than two minutes. Then the router starts by itself.

What differs from the way that keeps OpenWrt:

- **The partition table** has only our entries 1 and 3. Partition 1 is new, and has nothing but `boot.scr` and `loader.bin`. No file of OpenWrt is left, so it cannot start by accident, and `openwrt.scr` is not there to go back to.
- **An interruption** leaves a card without a partition table. U-Boot then finds nothing on it and tries the next targets, at last the network. Do it again.
- **Both slots** have the same image, so a damaged one does not matter.
- **U-Boot's settings** stay as they are. If `boot_targets` has more than `mmc0`, a router whose card fails still tries the network (architecture, section 2.2).

**Back to OpenWrt.** Load OpenWrt's initramfs image into RAM at U-Boot's prompt and start it with `bootm`. Then write OpenWrt's image for the eMMC to `/dev/mmcblk0` from there, not with U-Boot. It brings its own partition table, so nothing of ours starts any more. Our area stays on the card beyond it, with the router's private keys, preshared keys, logins, config and what it knows about the LAN. If the router is given away, write zeros to blocks 262144 to 307199, which is everything there except the images and blocklists, and to both slots and the lists as well if you want nothing left. A card may keep old contents in places that nobody can write to, so also make the keys useless: remove the router's public key from the hub and the other site, and replace the preshared keys and logins that it had. This way back was not tried after our installation; it needs nothing but U-Boot, which the installation does not touch.

Tested on router a: five restarts, a config changed and confirmed, an update to slot B confirmed, and three more restarts, each without a key pressed. It answered over HTTPS after each one.

## What is there now

| Blocks | Contents |
|---|---|
| 0 | Partition table; entries 3 and 4 are empty |
| 2048 to 35327 | Partition 1, FAT: OpenWrt's `boot.scr`, `zImage` and device tree |
| 36864 to 250367 | Partition 2: OpenWrt's root and settings |
| 250368 to 15269887 | Not in any partition |

U-Boot is in a separate chip (SPI NOR), with its environment and the rescue system.

**An old rescue system does not start any more.** What Turris delivered with the first routers is a bare `zImage`, which their old U-Boot could start, and newer ones refuse ("Wrong Image Type"). A router with a new U-Boot and such a rescue system has no way back but the serial console if neither slot has a good image. `tools/install-router` looks, and warns. We never write that chip.

## What installing writes

In this order, so that OpenWrt boots until the last step:

| Step | Where | What |
|---|---|---|
| 1 | Blocks 262144 to 438271 | Our area, copied from a disk built by `host/mkdisk`: boot state, empty storage areas, the signed image in slot A. Then zeros in blocks 438272 to 440319 and 503808 to 505855, the start of each copy of the blocklists |
| 2 | Block 0, bytes 478 to 493 | Partition entry 3: type `da`, first block 262144, 2097152 blocks (1 GiB). The rest of block 0 stays as it is |
| 3 | Partition 1 | New files `loader.bin` and `openwrt.scr`, a copy of OpenWrt's `boot.scr` |
| 4 | Partition 1 | `boot.scr` is replaced. From here on, our loader starts |

Partition 2 is not touched. Nor are U-Boot, the rescue system, the eMMC boot partitions and the eMMC's own settings.

Closing the network boot hole (architecture, section 2.2) is a separate decision: `boot_targets=mmc0` in the U-Boot environment, one write to SPI NOR.

All of this can be done from OpenWrt. Before step 1:

- copy the first 128 MiB of the eMMC to another machine, and check the copy's hash. OpenWrt keeps writing to partition 2, so hash the same bytes that are sent, not the eMMC a second time;
- check that block 0 matches the table above and that blocks 262144 to 2359295 are in no partition;
- connect the serial console.

After each step, read back what was written and compare. After steps 2 and 3, restart and see that OpenWrt still starts. After step 2, start the exact `loader.bin` from RAM, which shows that it accepts the image:

```
tools/hwboot b loader.bin --unit-file FILE --wait 'starting slot'
```

## The commands

The loader must be built with `DISK_WRITE=1` and the right `IMAGE_KEYS`. On the build machine:

```
umask 077  # with keys from outside (see below), these files are secret
mkdisk disk --loader target/loader-omnia-release.bin --slot-a IMAGE --config FIRST.toml
dd if=disk of=area.bin bs=512 skip=262144 count=176128
dd if=disk of=entry.bin bs=1 skip=478 count=16
mkimage -A arm -T script -d loader/boot.cmd boot.scr
```

Copy `area.bin`, `entry.bin`, `boot.scr` and the loader, as `loader.bin`, to `/tmp` in OpenWrt and check their hashes there. `/tmp` is lost with every restart. OpenWrt has `wget` and `nc`, but no `sfdisk`. Then:

```
# Step 1
dd if=/tmp/area.bin of=/dev/mmcblk0 bs=1M seek=128 conv=notrunc,fsync
dd if=/dev/zero of=/dev/mmcblk0 bs=1M seek=214 count=1 conv=notrunc,fsync
dd if=/dev/zero of=/dev/mmcblk0 bs=1M seek=246 count=1 conv=notrunc,fsync
# Step 2
dd if=/tmp/entry.bin of=/dev/mmcblk0 bs=1 seek=478 conv=notrunc,fsync
# Step 3
mkdir -p /tmp/p1; mount /dev/mmcblk0p1 /tmp/p1
cp /tmp/p1/boot.scr /tmp/p1/openwrt.scr; cp /tmp/loader.bin /tmp/p1/
sync; umount /tmp/p1
# Step 4
mount /dev/mmcblk0p1 /tmp/p1; cmp /tmp/p1/boot.scr /tmp/p1/openwrt.scr || exit
cp /tmp/boot.scr /tmp/p1/boot.new; sync; mv /tmp/p1/boot.new /tmp/p1/boot.scr
sync; umount /tmp/p1
# Before reading back
sync; echo 3 > /proc/sys/vm/drop_caches
```

## The first start

`FIRST.toml` is the router's config with the admin's SSH key: the line from `~/.ssh/id_ed25519.pub`. `ssh-mldsa44-ed25519`, Ed25519 and ECDSA P-256 work, RSA and keys on security keys do not. The hybrid kind works with `omniactl` only, not with curl. Without it nobody can log in. Give each computer a key of its own and a name in `[[admin.key]]`; the log and `omniactl status` show it. The keys of the other routers may not exist yet; put any valid public key there and correct it later.

If the keys come from the provisioning machine, which is the usual way, go on with "Keys from outside" after this list. In any case the router makes keys of its own at its first start and prints the public ones on the serial console:

```
public keys: tunnel ...
public keys: admin sha256//...
public keys: curl sha256//...
```

1. Copy all from the console, not from the network. Whoever could change them there could pose as the router.
2. Check from the LAN: `omniactl --router-key sha256//... --router ADDRESS --key ~/.ssh/id_ed25519 keys` only gets an answer from a router that has the private key. It must show the same tunnel key.
3. Store the preshared keys that the config names: `omniactl psk add hub-1 FILE`, with a file made by `(umask 077; wg genpsk > FILE)`. Like ssh, `omniactl` refuses private and preshared keys that others may read. Until then those tunnels stay down, and the console says so. The hub and the other site need the same keys. If the config names a login for the server that gets the numbers, store it too: `omniactl login add metrics-1 --user NAME FILE`, with the password in a file that only you can read, or `--token FILE`. Until then no numbers are sent.
4. Give the tunnel key to the hub and put it into the other site's config, with `omniactl config apply`. Not needed if they know it already.

If the console says `keys: DAMAGED`, both copies are unreadable. The router never replaces them by itself, because the fault may be temporary: restart it first. To give up the old keys, write zeros to blocks 264192 to 266239 with the router stopped. It then makes new ones, and the steps above are due again.

If it says `preshared keys: DAMAGED`, the same holds for those: restart first. If that does not help, `omniactl psk discard-damaged` from the LAN gives them up. Then store them again. For `tunnel keys`, `router keys` and `logins` it is `omniactl tunnel-key`, `router-key` or `login` with `discard-damaged`. Without the logins only the numbers are missing. Without the router keys the router shows the key that it made itself, so `--router-key` needs the pin from the console.

Do not copy our area from one router to another after the first start, and treat a backup of it as secret: it contains the private keys.

### Routers that `omniactl` knows

So that nobody has to type addresses and keys, `omniactl` reads `~/.config/omniactl/routers.toml` (or `$XDG_CONFIG_HOME/omniactl/routers.toml`):

```toml
[router.a]
address = "10.1.0.1"           # with a port if it is not 443
router_key = "sha256//..."     # as on the console after "admin"
```

Then `omniactl --router a status` is enough. The file is like `known_hosts` of ssh, with one difference: `omniactl` never adds a router by itself, since the key is known from the console or from `omniactl router-key show`. A router that is neither in the file nor given with its key is refused, and so is one that has another key than the file says. There is no default router, so that no config goes to the wrong site.

Without `--key`, `omniactl` tries your SSH keys in `~/.ssh` that have the usual names, `id_mldsa44_ed25519`, `id_ed25519` and `id_ecdsa`, until the router takes one. Those with a passphrase come last, so that it only asks if none of the others will do. A line `key = "~/.ssh/NAME"` at the top of the file names the only one to use, for all routers. The first key that the router knows is used even if it has only the role `read`; name another one then. Keys that are only in an agent cannot be used.

Options on the command line count more than the environment (`OMNIA_ROUTER`, `OMNIA_ROUTER_KEY`, `OMNIA_KEY`), and that more than the file. Only one case is special: if `--router` names a router of the file, `OMNIA_ROUTER_KEY` is ignored, as it belongs to `OMNIA_ROUTER`. After `config apply --new-router-key`, change the key in the file as well; `omniactl` says so.

## Keys from outside

Make them on the provisioning machine, one of each for every router, and keep them there:

```
umask 077
wg genkey > a-tunnel-1                              # public key: wg pubkey < a-tunnel-1
ssh-keygen -q -t ed25519 -N '' -C '' -f a-router-1  # pin: omniactl router-key show a-router-1
```

The config names them in `[keys]` (architecture, section 6.1.3), and may do so from the first installation on. The console then shows a router key that the router made itself, and says that the tunnels wait. With that key as `--router-key`:

```
omniactl psk add hub-1 FILE;  omniactl psk add site-1 FILE;  omniactl login add metrics-1 --user NAME FILE
omniactl router-key add a-router-1 FILE
```

From then on the router has the pin of the brought key, so use that one for the last step:

```
omniactl tunnel-key add a-tunnel-1 FILE
```

The tunnels start at once. Everything can be repeated: what is there already stays, and nothing is written. All of this works from the LAN and through the hub.

**Two routers with the same tunnel key must never be connected to the internet at the same time.** The hub sends to the one that it heard last, so they take the tunnel from each other.

### On the disk from the start

`mkdisk` can put the same secrets on the disk, so that the router comes up complete, and with a pin that is known before it exists:

```
mkdisk DISK --loader target/loader-omnia-release.bin --slot-a IMAGE --slot-b IMAGE --config FIRST.toml \
  --router-key a-router-1=FILE --tunnel-key a-tunnel-1=FILE --psk hub-1=FILE --psk site-1=FILE --login metrics-1=NAME:FILE
```

`--token NAME=FILE` is for a login with a token. The names are those in the config; `mkdisk` warns if it names one that is not there. Secrets come from files only, which others must not be able to read. The command prints the pin and the public tunnel key.

- **Such a disk is secret.** It is a new file that only its owner can read. Delete it, and what was cut from it (`area.bin`), as soon as the router is installed. `tools/install-router` sends it over the cable of the lab without encryption. Meanwhile a copy is in `~/.local/state/omnia/tftp`, in a folder that nobody else can enter. It is removed at the end, also after Ctrl-C or `kill`; after `kill -9` or a loss of power, the next run for the same router removes it.
- **The router uses its tunnel key from the first start on.** If another router with that key is still running, leave `--tunnel-key` out and store that key last, or keep the WAN cable unplugged ([migration.md](migration.md)).
- The images in the slots have no keys, as before: `RELEASE=1` refuses to build one with them.

### Replacing a failed router

Switch the failed one off for good. Install the new one with the same config, and store the same secrets, or put them on its disk. Nothing changes on the hub, at the other site or for `omniactl`. The hub tunnel needs the time of day first, because the old router has used the key until now. If the old one had started within the last ten minutes, it takes until then, or until the hub begins by itself (architecture, section 8.3).

### Another tunnel key

A key has to change at three places: the router, the hub and the other site. In this order:

1. `omniactl tunnel-key add a-tunnel-2 FILE`. Nothing is interrupted.
2. Write the hub's command to a file on the hub. In WireGuard an address belongs to one key only, so it must not run early. As a single command it works completely or not at all:

   ```
   wg set INTERFACE peer OLD-KEY remove peer NEW-KEY preshared-key HUB-PSK-FILE allowed-ips ROUTER-TUNNEL/32,SITE-LAN
   ```

3. `omniactl config apply --allow-loss --needs hub --seconds 300 FILE` with the new name in `[keys]`. **Both tunnels of this router drop now.** Whoever comes through the hub loses the connection, and `omniactl` keeps trying.
4. Run the file on the hub, over a way that does not use this router's tunnel. **The hub tunnel is back** within seconds, and `omniactl` confirms through it. If nobody confirms, the router returns to the old key after the 300 seconds. Then undo the change on the hub.
5. At the other site, put the public NEW-KEY into `[tunnel.site]` and apply it, also with `--allow-loss`. **The site tunnel is back.** The hub tunnel of that site is not affected.
6. `omniactl status` on both, since `--allow-loss` switches off the check of all connections but those that `--needs` names. Without `--needs hub`, it would even confirm a key that the hub does not know, if you are in the LAN.
7. `omniactl tunnel-key remove a-tunnel-1`, and the new key in the provisioning of the hub.

Scripts do step 3 in two parts, each of which ends at once: `omniactl config try --seconds 300 FILE`, then step 4, then `omniactl config confirm --allow-loss --needs hub FILE` until its exit code is neither 3 nor 6. [playbook.yml](playbook.yml) has the whole sequence.

**If it fails**, ask the router which key it uses: `omniactl keys`, or `status`, which also says whether the trial still runs. The hub needs the same key. The command above gives it to the hub, in either direction. **If you reach the router only through the hub, it cannot answer while the hub has the other key.** Then give the hub the old key once the 300 seconds are over, and ask again for a minute. If there is still no answer, either the router has kept the new one, so the hub needs that, or it cannot be reached at all. The playbook does all this by itself.

`omniactl config revert FILE` ends the trial early. With the file it ends no other trial than that of this config, and does nothing if the router has gone back already. Without a file it ends any trial, also somebody else's.

### Another router key

`omniactl router-key add a-router-2 FILE`, then `omniactl config apply --new-router-key PIN FILE` with the new name. No tunnel is interrupted. Without the option `omniactl` does not confirm, and the old key returns.

## For playbooks

[playbook.yml](playbook.yml), with [playbook-find-router.yml](playbook-find-router.yml) next to it, is an example for Ansible with made-up names. `tools/test-router playbook` runs its commands against a router in QEMU and a real hub, without Ansible. `tools/test-playbook` runs it with Ansible against stand-ins for both, where every step fails once and the same command then has to repair it. It needs an `ansible-playbook` that is there already, in `PATH` or named with `ANSIBLE_PLAYBOOK=/path/to/ansible-playbook`, also for `tools/check --full`. Without one, both say that the test was not run.

**After a change of the tunnel key** the playbook has asked the router which key it uses, and has given the hub that one, whether all went well or not. If it cannot do so, its last message says that the two may not agree. In every case the same command can be run again:

- It stops while anything is on trial, also its own trial from before, and says for how long.
- It repairs a hub that has another key than the router, for instance because the hub has read its old settings again.
- **If the router does not answer**, the way to it may be through the hub, which has the other key. So the playbook waits until the trial must be over, about six minutes after its begin. Then it gives the hub the old key and asks the router, and after that the new key. Each may take two minutes. The hub keeps the key with which the router answers, and only a router with the pinned key counts. If there is no answer with either, the hub is left with the old key, or with the new one if the router had confirmed it. The message then says that the two may not agree, and has the command for the other key.
- During this search the hub may switch between two keys. Both belong to this router, and it has only one of them at a time, so nobody else gains anything. No other entry of the hub changes. If the router was only out of reach for the administrator, its hub tunnel is interrupted while the hub has the wrong one.
- After Ctrl-C nothing is cleaned up. The router goes back to the old key within five minutes, unless it had confirmed the new one. The hub keeps what it has. The next run finds out what holds, also after Ctrl-C in the middle of the search, and also through the hub. For that, both public keys are in `tunnel-key.change` in the build folder until the change is complete. Do not delete it before. If it stops because the trial still runs, wait and run it again.
- Before it changes anything, it stops if a value of the inventory that the hub's shell would see is not an address or a name, if the hub has one of the networks for another router, if the config does not name the new key, or if `tunnel-key.change` is damaged or about another router. The message says what to correct.
- The search needs that file or a change of its own. If the router does not answer at the beginning and nothing was interrupted, the playbook stops and leaves the hub alone. It also leaves a hub alone that has a key which is neither of the two.

Every command that changes a router can be repeated: what is as it should be already stays. That holds for `config apply` and `config try`, `flash`, and `add` and `remove` for `psk`, `login`, `tunnel-key` and `router-key`.

- `--json` prints one line to standard output, with `"changed": true` or `false`. Everything else goes to standard error. `status`, `keys` and `router-key show` have it too.
- `--check` says what would happen and changes nothing. The router itself answers for secrets, as nobody else can tell whether a stored one is the same. A config that names a secret which is not there yet only gives a warning, because the secret may come first. `remove` is refused as long as the config that runs now needs the secret.
- What `--check` does not foresee, because only a real attempt shows it: an image with the wrong signature or for another router; a new tunnel key that is also that of the hub or the other site; a config that the packet path refuses; a disk that fails; another administrator who sends something at the same moment. It cannot say either whether all tunnels will work.
- `ansible-playbook --check` skips what needs a key that it would have to make first.
- `flash` does nothing if the running image has the same version and the same contents. An image on trial does not count. If another image waits for a restart, because an update was interrupted, `status` shows it (`waiting` in JSON). `flash` then sees to it that it does not start, which is a change without a restart. If it is the wanted one, it is not sent again.
- `config try` prints `"answered": false` if all of the config was sent but the router has not answered since. That is normal if the change cuts the way to the router. `config confirm` then finds out: 5 means that it has not arrived, or is over.

| Exit code | Meaning | What to do |
|---|---|---|
| 0 | Done, or nothing to do | |
| 1 | Something else | Read the message |
| 2 | Wrong usage, or a file that is missing or wrong. No router was changed | Correct it |
| 3 | No router with the expected key answers, or the connection broke off. A change that had begun may have been made, but not one from `config try` | Try again |
| 4 | The router refused, for instance because it does not know the SSH key, or something else is on trial | Correct it |
| 5 | Not confirmed. The old config or system is back, or returns by itself. Also from `config confirm` if that config is not on trial any more, or never was | Find out why, and begin again |
| 6 | Only from `config confirm`: still on trial, but something does not work yet | Try again, until it is 0 or 5 |

`config revert FILE` also returns 4 if this config is stored already, so that it cannot be taken back.

The lists of blocked names have commands of their own (architecture, section 8.5), which are not meant to be compared with anything.

## What the running system writes

| Who | When | Where |
|---|---|---|
| Loader | Every boot | Boot state: 2 blocks in blocks 262144 to 263167 |
| System | Update, first 30 s in good health | The slot that is not running, and the boot state |
| System | Config confirmed | One of the two records in each of its two areas: first blocks 276480 to 284671, in the previous schema, then blocks 266240 to 274431 |
| System | Time mark every 8 minutes; leases at most every 5 minutes | One of the two records of that area, in blocks 274432 to 276479 |
| System | The other site or the hub has a new address, at most every 10 minutes and before a planned restart | One of the two records, in blocks 284672 to 285695 |
| System | A host is blocked or unblocked; while one is blocked, every 10 minutes (for a time) or once a day (for good), and before a planned restart | One of the two records, in blocks 285696 to 286719 |
| System | A preshared key is added or removed, twice each time | Both copies, in blocks 263168 to 264191 |
| System | The same for logins, tunnel keys and router keys | Both copies, in blocks 286720 to 287743, 287744 to 288767 and 288768 to 289791 |
| System | First start: the router's keys. Later only if one copy is damaged | Blocks 264192 to 266239 |

The loader never writes outside partition 3. The boot script writes nothing. A request for rescue is passed in memory.

Do not use `mmc write` in U-Boot 2026.10 as it is: it sometimes fails, in our test for 55 of 95 writes of 1 MiB and 18 of 20 of 4 MiB, because U-Boot leaves the controller on the wrong clock edge (erratum FE-2946959). If it must be used, enter `mw.l 0xf1018454 2` first and read back the result. With that, none of the same writes failed. A fix in U-Boot belongs in `drivers/mmc/mv_sdhci.c`, which never sets this register. Linux clears bits 0 and 2 for this card's mode, and so does our driver.

## Back to OpenWrt

**Once.** Stop U-Boot at its prompt on the serial console, then:

```
setenv devtype mmc; setenv devnum 0; setenv distro_bootpart 1
load mmc 0:1 0x1800000 openwrt.scr
source 0x1800000
```

**For good.** In OpenWrt, copy `openwrt.scr` over `boot.scr`. Partition entry 3 and the area behind it do not disturb OpenWrt and may stay.

**If neither script works.** Load `zImage` and the device tree by hand, as `openwrt.scr` does, or write back the copy of the first 128 MiB from the rescue shell (reset button, 7 LEDs; on the serial console). Do not touch the button again while the rescue system starts: it would select another mode, and some of those erase the eMMC.

## What can go wrong

| Problem | Result | Way out |
|---|---|---|
| Power is lost in step 1 or 3 | OpenWrt still boots | Start again |
| Block 0 is damaged in step 2 | Neither system boots. U-Boot goes on to USB, then network boot from the WAN side | Serial console or rescue shell; write block 0 again. Unplug WAN during the installation |
| `boot.scr` is damaged in step 4 | The same | Start OpenWrt at the prompt, as above |
| The loader cannot read the eMMC, or hangs | Resets, at most 60 s apart | Start OpenWrt at the prompt |
| The new system does not work | After 3 starts the other slot is tried. With one slot filled, the same image starts again and again | Start OpenWrt at the prompt. Fill both slots before a router leaves the bench |
| Entry 3 of the partition table is lost or wrong | The loader restarts again and again, and does not ask for rescue: it cannot tell whether there is a good image | Serial console or rescue shell; write block 0 again |
| Neither slot has a good image | Rescue shell; the router does not route | Someone on site, with the serial console |
| The loader was built with the wrong `IMAGE_KEYS` | It trusts no image, so rescue | Test the exact `loader.bin` from RAM first |
| `loader.bin` is missing or cannot be read | Rescue shell, after three attempts | As above |
| An OpenWrt upgrade | May replace the partition table, which removes entry 3 **[assumption]** | Do not upgrade OpenWrt while both are installed |

## Open points

- Power cuts on real flash. The driver asks the card for reliable writes, which should protect neighbouring data. Neither QEMU nor a reset can show whether that works: a reset leaves the card powered. `tools/test-storage b --unit-file FILE power` tests it with someone who pulls the plug when asked, or with a switchable plug: `--off COMMAND --on COMMAND --cuts 150`, about half a minute for each cut. The commands must fail if the plug does not answer. Every cut comes while the eMMC is written: while configs are stored, or while a large update is received, after the delay of the plug has been allowed for. It lasts 1 to 5 seconds. Every fifth cut, right after one of a config, the router restarts into U-Boot, which looks at the copies of the config and at everything next to our areas. With `--simulate` instead of a plug, resets from the console come at any moment of small updates: that tests the logic of updates, which needs no real loss of power. Both routers can run at the same time, as each has its own LAN and its own address for U-Boot, and they share the lab's interface (`lab hw share`). If the router goes on running or does not come back, the test ends with an error. Either way it switches the plug on at the end; only if this computer or the test itself is killed (SIGKILL) can it stay off. 
  **Done by hand** on 2026-12-19 on router b, with the system of commit acaf6fa: 25 cuts, 1184 configs stored, and all checks passed. The cuts came while an update waited to be confirmed (9), the last config was stored again and again (6), the router restarted with an update (5), a config was stored (3), an update was checked (1) and a large update was written (1). Afterwards the router ran the version before (12), the config before (9), the good one of two copies of the config, the other being torn (6), or the new version on trial (4). Nothing next to our areas had changed.

  **What that does not show:** only one cut fell into the writing of an update, and 25 cuts cannot exclude faults that are rare. A run of some hundreds with a switchable plug is planned.
