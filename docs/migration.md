# Replacing the two routers

Status: a plan. No step has been carried out at a site, and the exact commands for the hub and OpenWrt depend on how the owner set them up.

The two present routers run OpenWrt. Each is replaced by another Omnia that was prepared and tested on the bench. The old router stays as it is, switched off next to the new one. The new one has the same tunnel key, so nothing changes on the hub or at the other site. Going back means putting the cables back.

**What the same key means.** Both routers can prove to be this site, as long as the hub accepts that key. So the old one must be kept as safe as the new one, and erased before it is given away or used for something else. **They must never be connected to the internet at the same time:** the hub sends to the one that it heard last. New keys are a step for later ("New keys", at the end of section 5).

**Owner** marks what only the owner can decide or provide. Capital letters in commands stand for values from the site sheet below. Nothing filled in belongs in the repository.

## 1. Before a date is set

Do not start while one of these is open:

- [ ] The power cut test on real flash has passed with some hundreds of cuts from a switchable plug. 25 by hand have passed, which is too few to exclude rare faults ([install.md](install.md), "Open points").
- [ ] Both new routers have run on the bench for the agreed time, against a test hub, with no reset. **Owner:** how long.
- [ ] Going back to the old router (section 6) was practised on the bench once.
- [ ] **Owner:** two Omnias for the new system, besides the two in use. If there are none to spare, a router in use would have to be converted in place. Going back then needs the serial console, and this plan does not cover it.
- [ ] **Owner:** whether to set `boot_targets=mmc0` in U-Boot (architecture, section 2.2).

Check that nothing at either site depends on what the new system does not have. **Owner**, for each site:

- [x] The ISP assigns the address by plain DHCP: no PPPoE, no VLAN tag, no login. True at both sites.
- [x] The internet arrives as Ethernet at the WAN port, from the box that ends the fiber ("fiber box" below). True at both sites; there is no modem, and the SFP port is not used.
- [ ] The WAN address is public. Otherwise the other site cannot connect directly.
- [ ] Nothing needs Wi-Fi, the SFP or USB ports of the router, a second LAN or VLANs, UPnP, or SSH to it. The router can be the time server of the LAN (`[time_server]`, architecture section 8.4.1).
- [ ] No device needs special DHCP options. The router offers its address, DNS, the local suffix, and routes to the other site (option 121).
- [ ] No other service or package runs on the old router, such as dynamic DNS or a script.

## 2. Site sheet

One for each site, kept outside the repository. **Owner** provides all of it, mostly from the old router's settings.

| Item | Where it goes in the config |
|---|---|
| LAN address and size of the network; same as now | `[lan]` |
| DHCP range, lease time, fixed addresses with their Ethernet addresses | `[dhcp]` |
| Local DNS suffix, extra names; same as now | `[dns]` |
| Names that only the hub may be asked about | `dns.hub_only` |
| Names of the internet with another address in the LAN | `[[dns.override]]` |
| Router's address in the tunnel; same as now | `tunnel.address` |
| Router's WireGuard port | `tunnel.port` |
| Hub: public key, public name, port, networks, DNS address, address and port of `hubd` | `[tunnel.hub]` |
| Hub's public address, if it is fixed, for when its name cannot be found | `tunnel.hub.fallback` |
| Other site: its name for `hubd`, tunnel address, networks, suffix, DNS address | `[tunnel.site]` |
| Other site's public address or name and port, if it is fixed; needed without a hub | `tunnel.site.endpoint` |
| Firewall rules and port forwards | `[[firewall.rule]]`, `[[nat.forward]]` |
| Devices that must not reach the internet, such as cameras: their Ethernet addresses, or the first three bytes for all of a vendor | `macs` in a `[[firewall.set]]`, as the `source` of a `[[firewall.rule]]` that comes before those that accept |
| Public names that point to devices in the LAN | `private.names` |
| The NAS boxes' own tunnel, both ends. Leave it out until both sites have moved | `[nas]` |
| Names for the preshared keys, such as `hub-1` and `site-1`, for the tunnels that have one now. Not the keys themselves | `tunnel.hub.preshared_key`, `tunnel.site.preshared_key` |
| Names for the router's private keys, such as `a-tunnel-1` and `a-router-1` | `[keys]` |
| Public keys of the administrators, two at least, each with the name of its computer | `[[admin.key]]` |

Also note for each site:

- [ ] the public key of the old router, and the complete entries for it on the hub and at the other site (`wg show`), in case that one has to be added again;
- [ ] the names and addresses that others use (section 3);
- [ ] who is on site, how to reach them without that site's internet connection, and when an outage hurts least;
- [ ] where the fiber box is, and how to switch it off and on.

## 3. What others rely on

These must work as before. Fill in the real names, and try every row **before** the change too, so that an old fault is not taken for a new one.

| From | To | Check |
|---|---|---|
| Hub | Router's tunnel address | `ping -c3 ROUTER-TUNNEL` |
| Hub | DNS on the router, for the site's suffix | `dig +short @ROUTER-TUNNEL NAME.SITE-SUFFIX` |
| Hub's own DNS | The same, forwarded | `dig +short @HUB-DNS NAME.SITE-SUFFIX` |
| A device at the other site | Router's LAN address | `ping -c3 ROUTER-LAN` |
| A device at the other site | A name of this site | `dig +short NAME.SITE-SUFFIX` |
| A device at the other site | A device here, and back | `ping`, and a large file each way |
| Monitoring on the hub | Whatever it watches at this site. **Owner:** list | All green |
| Internet | Port forwards, if any. **Owner:** list | From outside, such as a phone without Wi-Fi |

The router tells the hub and the other site only its own names: those under its suffix, and the reverse zone of its LAN. For anything else they get no answer. If a check asks the router for another name, change that check first.

## 4. Preparation

### The hub

- [ ] **Owner:** a way into the hub that does not use either site's tunnel.
- [ ] Install `hubd` as a service without privileges. It is part of a release, as a program for Linux on x86-64 that needs no library: `artifacts get anosmnia VERSION hubd`. It has no signature, so its hash belongs in the hub's provisioning, taken from `SHA256SUMS` after `tools/get-release` has checked the release. The same goes for `omniactl`. **Owner:** where, and in the hub's provisioning. Its config:

  ```toml
  listen = "HUB-TUNNEL:LOOKUP-PORT"
  interface = "WIREGUARD-INTERFACE"

  [[router]]
  name = "a"
  tunnel = "ROUTER-A-TUNNEL"
  lookup = ["b"]

  [[router]]
  name = "b"
  tunnel = "ROUTER-B-TUNNEL"
  lookup = ["a"]
  # Until this site has its new router: where its OpenWrt is, which does not say so itself.
  address = "WAN-ADDRESS-OF-B:WIREGUARD-PORT-OF-B"
  ```

  The names must be those in `[tunnel.site]` of the other router's config. `address` is for the site that moves second, and wrong as soon as its provider gives it another address: check it on the day.
- [ ] The hub's firewall lets UDP to that port in from the tunnel, and nowhere else.
- [ ] For sites that may have only IPv6: the hub has a public IPv6 address, its firewall lets UDP to WireGuard's port in over IPv6 too, and the routers have the address in `[tunnel_ipv6]`.
- [ ] Forwarding of each site's suffix, and of the reverse zone of its LAN if used, stays as it is, since the addresses stay the same. Check that it points to an address of the router that the hub reaches.

- [ ] The hub's entries for the routers stay as they are. Make sure that they are in its provisioning.

### Keys and image

- [ ] `omniactl keygen FILE` twice, on different machines. Each file has an Ed25519 and an ML-DSA-65 key, which sign together. The router trusts both files, so that losing one does not matter. **Owner:** where they are kept.
- [ ] An SSH key of each administrator, `ssh-mldsa44-ed25519`, Ed25519 or ECDSA P-256: the line from the `.pub` file goes into the config. There should be a second one that is usable if the first one's computer is lost.
- [ ] Their public halves, from `omniactl pubkey FILE`, are in `tools/release-keys`.
- [ ] Build, sign and publish from a commit on `main` on which `tools/check --release` has passed, on the machine with the signing key:

  ```
  tools/release 1.0.0 --signing-key FILE --publish
  ```

- [ ] Get it on another machine, which builds the same commit and takes the release only if every file is the same. So one compromised machine is not enough to get something into a router unnoticed. Both routers get this image:

  ```
  tools/get-release 1.0.0
  ```

  The files are then in `target/published-1.0.0`. Do not use the store's files without this: `omnia.img` is signed, but `loader.bin` is not. Without a store, `--expect` and `--header` of `tools/release` do the same with files that you bring.

- [ ] From the old router: its private key, in a file for `omniactl` (`umask 077; uci get network.INTERFACE.private_key > FILE`), and the preshared keys of its two tunnels, if there are any. `wg pubkey < FILE` must show the key that the hub has. Bring the files to the provisioning machine in a way that nobody can record, and erase other copies.
- [ ] A key for administrators for each new router: [install.md](install.md), "Keys from outside".

### Each new router, on the bench

- [ ] Write the site's config from the sheet. `crates/config/ingress.toml` has the policy of the present routers with made-up values. `omniactl config check FILE` must say "good", without warnings that nobody understands.
- [ ] Install as in [install.md](install.md), with the image in **both** slots (`mkdisk ... --slot-a IMAGE --slot-b IMAGE --config FILE`), or in one step with `tools/get-release 1.0.0 --install a --config FILE`. Make a disk of its own for each router. `mkdisk` can also put the secrets on it, except the tunnel key, which must come last of all ([install.md](install.md), "On the disk from the start").
- [ ] Copy the public admin key from the serial console. From a LAN port, store everything but the tunnel key: `omniactl psk add`, `login add`, `router-key add`. `omniactl status` then says only of the tunnel key "IS NOT STORED". The router cannot reach the hub so far, whatever it is connected to.
- [ ] A computer on a LAN port gets an address in the right range, reaches the internet through the bench network and resolves names. Fixed addresses and forwards work, as far as they can be tried.
- [ ] Pull the plug and start it again. `omniactl status` still shows a good disk and every service running. Its keys are the same.
- [ ] Sign the same kernel once more with a higher version and install that with `omniactl flash`, to see that updates work. The image that runs already would change nothing.
- [ ] Label the router: site, WAN port, LAN ports, and "not on the internet while the old one is".
- [ ] **Last of all, with the WAN cable unplugged:** `omniactl tunnel-key add NAME FILE`. It must print the public key that the hub has. If a playbook like [playbook.yml](playbook.yml) prepares the router, `old_router_runs: true` in its inventory keeps it from doing this too early, and from making a new key if the file is missing. Take that out after the move. From now on the WAN cable stays out until the move. If the router got onto the internet, it would take the hub's tunnel from the old one, which gets it back when it sends its next packet.

Put each router into `~/.config/omniactl/routers.toml` ([install.md](install.md), "Routers that `omniactl` knows"), and say with `--router NAME` which one you mean.

## 5. Moving a site

### Which site first

**Owner** decides. Recommended: the site where the owner can be in person, and stay for some hours, and whose outage hurts less. If they differ, take the one where the owner can be. Leave at least a week before the second, so that problems that need time show up once and not twice. **Owner:** how long.

Between the two moves one site has the new system and one has OpenWrt, which does not tell `hubd` where it is. The site tunnel works all the same:

- **The new router calls OpenWrt**, at the `address` in `hubd`'s config. OpenWrt then answers to wherever that came from, so it needs no change even if the new router has another WAN address than the old one.
- **If the new router's WAN address changes** later, it calls again from the new one. **If OpenWrt's address changes,** OpenWrt calls the new router, as long as its peer entry has a keepalive and the new router's address has not changed too. Correct `address` then.
- **If the hub or `hubd` is down** at the first start, the new router does not know where OpenWrt is. The tunnel then waits for the hub, or for OpenWrt's call to the endpoint in its own config, which only fits if the WAN address has stayed the same.
- **Nothing has to change on the other site's OpenWrt.** If something does after all, such as the endpoint: OpenWrt does not use a changed peer until its interface starts again. Tried with 25.12.6 on the bench: after `uci commit network` and `/etc/init.d/network reload` the settings showed the new key, and WireGuard went on with the old one, without a word. `ifup INTERFACE` applies it. That makes the whole interface anew, and every tunnel on it stops for a moment: the one to the hub for 0.8 s. Always look at `wg show INTERFACE peers` afterwards. Coming through one of these tunnels was not tried. A mistake in the settings cuts you off then, so do it from that site's LAN, or have somebody there who can restart the router.
- Leave `[nas]` out of the config. Backups between the NAS boxes then use the site tunnel. If that is not possible or too slow, pause them. **Owner** decides.

### The day before

- [ ] Shorten the lease time on the old router, to an hour for example. Devices then notice the new one sooner.
- [ ] Try every row of section 3 and note the result.
- [ ] Save the old router's settings to another machine.
- [ ] Check `address` in `hubd`'s config against the other site's present WAN address.
- [ ] Bring: the new router with its power supply, the old one's cable layout as a photo, serial adapter, a computer with `omniactl`, both keys and this page **offline**, a phone with mobile data that reaches the hub, for the case that something fails.
- [ ] Agree when to give up. Recommended: if the internet does not work after 15 minutes, or a tunnel after 45, go back (section 6).

### Before the old router is unplugged

- [ ] The new router, with power but **without any cable to the network**, starts. With a computer on its LAN port, `omniactl status` shows the right version, no "ON TRIAL", a good disk and all services running. Then disconnect the computer.
- [ ] You can log in to the hub over mobile data.
- [ ] No backup, update or call is running. People at the site know.

### The change

Expect 5 to 15 minutes without internet.

1. [ ] Switch the old router off, before the new one gets any cable. `ifdown wan` before that may give its address back to the ISP.
2. [ ] Move the WAN cable, then the LAN cables. Do not connect both routers to the LAN at the same time: they have the same address.
3. [ ] Start the new router. Disconnect the computer that you use from the LAN for a moment, so that it asks for an address anew. It gets an address, and `omniactl status` shows a WAN address, without "NOT A PUBLIC ADDRESS".
   - No WAN address: switch the fiber box off and on, and wait 5 minutes. Some providers accept only the device that they saw first, for a while.
4. [ ] Open a web page. If this works, the site is usable, and the rest is less urgent. Devices that did not notice the change still send to the old router's Ethernet address. The new router tells them its own several times in the first half minute, and most listen. The others need up to a minute, or their cable or Wi-Fi off and on.
5. [ ] Wait a minute. `omniactl status` shows the hub and the site "up", and DNS "through the hub". The first handshake waits until the router knows the time of day, because the old one has used the key until now. On the bench it knew the time 12 s after its start, and both tunnels were up a second later. Nothing has to be done on the hub or at the other site.

### After it

- [ ] Every row of section 3, compared with the results from before.
- [ ] Fixed devices have their addresses: `omniactl leases` for the others, `ping` for those with fixed ones. Names of LAN devices appear only when they have renewed their lease.
- [ ] Devices that still seem dead: disconnect and connect them.
- [ ] From outside: the forwards work, and nothing else answers.
- [ ] A large file from and to the internet, and to the other site. Compare the speed with before.
- [ ] Restart the router once by pulling its plug, while you are there. Everything must return without help. Do this last: for some 20 minutes afterwards, the tunnels refuse the old router (section 6, step 4).
- [ ] Leave the old router there, switched off and labelled, with section 6 on paper. Someone at the site knows where it is.
- [ ] After an hour and after a day: `omniactl status`. No service has restarted, the disk is good, the last reset is the one you made.

### After the second site

- [ ] Take `address` out of `hubd`'s config, and restart it.
- [ ] `[nas]` in the config of **both** sites. Then watch one backup from start to end.
- [ ] Both routers find each other through `hubd`: disconnect the WAN cable of one router for some minutes, so that the WAN address may change, and see the site tunnel return within a few minutes.
- [ ] **Owner:** when the old routers may be used for something else. Recommended: not before a month and one system update without trouble. Keep one as a spare. Erase their settings: until there are new keys, they can pose as the site.

### New keys

Optional, and best done when both sites have moved and nobody will go back any more: from then on the old routers' keys are worthless, and OpenWrt can only return with the new ones. One site after the other, as in [install.md](install.md), "Another tunnel key". Preshared keys, if there were none, can be added the same way.

## 6. Going back

Takes a few minutes. Someone without experience can do steps 2 and 3, after which everything should work.

1. [ ] If the new router still answers, save `omniactl status` and `omniactl logs` first, and `wg show` on the hub. The log is only in memory: it is lost when the power goes. Do not let this hold you up if the site has no internet.
2. [ ] Switch the new router off. Then move the WAN cable and the LAN cables to the old one, and start it. Never connect both routers at the same time: they have the same address and the same key.
3. [ ] Wait 3 minutes, and switch the fiber box off and on if there is no internet. Disconnect and connect every device that has none: OpenWrt does not tell the LAN that another router is there now. It takes about half a minute to start, after which a Linux computer on the bench found it by itself, but others may go on sending to the new router for longer.
4. [ ] **If the tunnels stay down:** the hub and the other site refuse handshakes that look older than the last one of the new router. That does not happen if it was started only once since the move: on the bench the tunnels then came up with the internet. But each further start puts its handshakes up to ten minutes further ahead of the time (architecture, section 8.3). After three starts within three minutes, the old router was refused for 18 minutes, and then accepted without anybody's help. So wait that long, or make them forget the new router, on the hub and on the other site's OpenWrt, which brought the tunnels up within 6 s:

   ```
   wg set INTERFACE peer KEY remove
   wg set INTERFACE peer KEY preshared-key PSK-FILE allowed-ips NETWORKS endpoint ADDRESS:PORT persistent-keepalive SECONDS
   ```

   with everything as it was before. Leave out the preshared key, the endpoint or the keepalive if there was none. Restarting the WireGuard interface does the same, on OpenWrt with `ifup INTERFACE`, and interrupts its other tunnels for a moment: on the bench 0.8 s. If the other site has the new system already, restart that router instead: it only keeps the last handshake in memory.
5. [ ] If the other site has the new system: it finds this one through `hubd`, which gives out the fixed `address` of this site again five minutes after the new router has stopped. So `address` must be in its config, and right. Without it, `hubd` goes on with the last address of the new router, which is right too if the WAN address is the same.
6. [ ] Section 3 again.

If only the hub tunnel fails, the site still has internet, and DNS uses public resolvers. That is no reason to hurry. Look for the cause first: `omniactl logs`, and `wg show` on the hub.

Do not change the new router after that. It can be examined on the bench, **without the internet**: it still has the key.

## 7. What can go wrong

| What you see | Likely cause | What to do |
|---|---|---|
| No WAN address | The ISP holds on to the old router, or needs more than DHCP | Switch the fiber box off and on, wait. Otherwise go back |
| WAN address, but "NOT A PUBLIC ADDRESS" | The ISP translates addresses | The internet and the hub work. The other site must be reachable instead, or the ISP asked for a public address |
| Internet, but the hub is down | The router does not know the time yet, or has another key than the old one | `omniactl status`: at least 3 time servers must agree. `omniactl keys` must show the key in `wg show` on the hub. If the time cannot be had, the remedy in section 6, step 4 |
| The hub loses the old router while the new one is on the bench | The new one has the key and is connected to the internet | Unplug its WAN cable |
| `status` shows "IS NOT STORED", or "CANNOT BE READ" | A key was never stored, or the disk is damaged | From the LAN: `omniactl tunnel-key add`, `psk add`; [install.md](install.md), "The first start" |
| No numbers arrive | `omniactl logs` says why: the login is not stored or not accepted, the certificate does not fit, no answer | Architecture, section 9.6 |
| The log does not arrive on its server | `omniactl logs` says why, as for the numbers. `omnia_log_send_failures_total` counts the tries | Architecture, section 9.7 |
| `status` shows the right names, but the hub or the site never answers a handshake | The preshared keys differ. WireGuard does not say so | `omniactl psk add` under a new name, and a config with that name |
| Hub up, site down | `hubd` does not run, or names differ; between the moves: `address` in its config is wrong | Log of `hubd`; correct `address` and restart it |
| Hub up, but `status` shows "PUBLIC RESOLVERS" | The hub's DNS does not answer through the tunnel | Check its DNS and firewall. Until then names of the hub do not resolve |
| Tunnel was up and stays down after a restart, handshakes arrive but are refused | The router lost its time mark, so its timestamps look old until it knows the time | Wait a minute; else section 6, step 4 |
| Monitoring is red, though all works | It asks for a name that is not the router's, or checks something that only OpenWrt had | Section 3 |
| One device has no network | It still uses the old router's Ethernet address, or has an address set by hand | Reconnect it; add it to the config |
| A name in the LAN does not resolve | Its lease was not renewed since the change | Reconnect the device, or give it a fixed address |
| A public name for a device in the LAN gives no address | Protection against DNS rebinding | Add it to `private.names` |
| `omniactl` gets no answer | Not from the LAN or the hub; wrong router key; an SSH key that is not in the config. curl alone: OpenSSL older than 3.5 | It never answers on the WAN, and not through the site tunnel unless `admin.from_site` is set |
| A config change cuts you off | | Wait. The router returns to the last config by itself, after 120 s unless set otherwise |
| The router restarts again and again, or does not start | Damaged image or partition table | Go back. Examine it on the bench with the serial console ([install.md](install.md), "What can go wrong") |

## 8. For the owner to decide or provide

- [ ] Hardware: two routers besides the present ones.
- [ ] Site sheets, for both sites.
- [ ] Order of the sites, dates, and who is at each.
- [ ] Time on the bench before the first move, and between the two.
- [ ] Hub: access without the tunnels, place of `hubd`, list of what the monitoring checks.
- [ ] Between the moves: what happens to the backups.
- [ ] Whether and when the sites get new keys.
- [ ] Where the signing keys are kept, which SSH keys may log in, and who else has one.
- [ ] `boot_targets=mmc0` in U-Boot.
- [ ] When the old routers are free.
