# Replacing the two routers

Status: a plan. No step has been carried out at a site, and the exact commands for the hub and OpenWrt depend on how the owner set them up.

The two present routers run OpenWrt. Each is replaced by another Omnia that was prepared and tested on the bench. The old router stays as it is, switched off next to the new one. Going back means putting its cables back and giving its key back to the hub.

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
- [ ] Nothing needs IPv6, Wi-Fi, the SFP or USB ports of the router, a second LAN or VLANs, UPnP, a time server on the router, or SSH to it.
- [ ] No device needs special DHCP options. The router offers its address, DNS and the local suffix.
- [ ] No other service or package runs on the old router, such as dynamic DNS or a script.

## 2. Site sheet

One for each site, kept outside the repository. **Owner** provides all of it, mostly from the old router's settings.

| Item | Where it goes in the config |
|---|---|
| LAN address and size of the network; same as now | `[lan]` |
| DHCP range, lease time, fixed addresses with their Ethernet addresses | `[dhcp]` |
| Local DNS suffix, extra names; same as now | `[dns]` |
| Names that only the hub may be asked about | `dns.hub_only` |
| Router's address in the tunnel; same as now | `tunnel.address` |
| Router's WireGuard port | `tunnel.port` |
| Hub: public key, public name, port, networks, DNS address, address and port of `hubd` | `[tunnel.hub]` |
| Hub's public address, if it is fixed, for when its name cannot be found | `tunnel.hub.fallback` |
| Other site: its name for `hubd`, tunnel address, networks, suffix, DNS address | `[tunnel.site]` |
| Firewall rules and port forwards | `[[firewall.rule]]`, `[[nat.forward]]` |
| Public names that point to devices in the LAN | `private.names` |
| The NAS boxes' own tunnel, both ends. Leave it out until both sites have moved | `[nas]` |
| Names for the preshared keys, such as `hub-1` and `site-1`. Not the keys themselves | `tunnel.hub.preshared_key`, `tunnel.site.preshared_key` |
| Public keys of the administrators, two at least, each with the name of its computer | `[[admin.key]]` |

Also note for each site:

- [ ] public keys of the old router, and the hub's complete entry for it;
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
- [ ] Build `hubd` (`cargo build --release -p hubd`) and install it as a service without privileges. **Owner:** where, and in the hub's provisioning. Its config:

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
  ```

  The names must be those in `[tunnel.site]` of the other router's config.
- [ ] The hub's firewall lets UDP to that port in from the tunnel, and nowhere else.
- [ ] Forwarding of each site's suffix, and of the reverse zone of its LAN if used, stays as it is, since the addresses stay the same. Check that it points to an address of the router that the hub reaches.

**The hub's entry for a new key must not be made early.** In WireGuard an address belongs to one key only. Adding the new key with the same addresses takes them from the old router at once, and cuts it off. Prepare the commands in files, and do not run them:

```
# forward-SITE
wg set INTERFACE peer OLD-KEY remove
wg set INTERFACE peer NEW-KEY preshared-key HUB-PSK-FILE allowed-ips ROUTER-TUNNEL/32,SITE-LAN persistent-keepalive SECONDS
# back-SITE
wg set INTERFACE peer NEW-KEY remove
wg set INTERFACE peer OLD-KEY preshared-key OLD-PSK-FILE allowed-ips ROUTER-TUNNEL/32,SITE-LAN persistent-keepalive SECONDS
```

`peer OLD-KEY remove` also forgets everything else about it, so write it down before:

- [ ] The preshared key: `wg show INTERFACE preshared-keys`. Each line has the public key of a peer and then its preshared key. OLD-PSK-FILE gets **only the second**, and nobody else may read it. Leave the option out for a peer that shows `(none)`.
- [ ] The keepalive: `wg show INTERFACE persistent-keepalive`. Put the same number in both files, and leave the option out if it shows `off`.
- [ ] Compare the `allowed-ips` with the old entry (`wg show INTERFACE allowed-ips`) and keep whatever else is in it.
- [ ] The commands do not survive a restart of the hub. Prepare the same change for its provisioning. Make sure that no automatic run brings the old key back in between.

### Keys and image

- [ ] `omniactl keygen FILE` twice, on different machines. The router trusts both keys, so that losing one does not matter. **Owner:** where they are kept.
- [ ] An SSH key of each administrator, Ed25519 or ECDSA P-256: the line from the `.pub` file goes into the config. There should be a second one that is usable if the first one's computer is lost.
- [ ] Build from a tagged commit after `tools/check`, `tools/test-router` and `tools/test-loader` have passed. Both routers get the same image:

  ```
  export IMAGE_KEYS=SIGNING-KEY-1,SIGNING-KEY-2     # public, from omniactl pubkey
  DISK_WRITE=1 tools/build-loader omnia
  RELEASE=1 DISK_WRITE=1 tools/build omnia
  omniactl image sign --platform omnia --version 1.0.0 --signing-key FILE target/kernel-omnia-write.bin IMAGE
  omniactl image check --platform omnia --public-key SIGNING-KEY-1 IMAGE
  ```

- [ ] `wg genpsk` once for each new router and the hub, and once for the site tunnel. That one must stay the key which the other site's OpenWrt has now, if it has one: then only the peer's public key changes there. Keep the files as secret as private keys. Bring them to the hub and to the bench over a connection that nobody can record, such as a USB stick: a preshared key protects against a future quantum computer, which could also read an SSH or WireGuard connection of today without one.

### Each new router, on the bench

- [ ] Never connect it to the real hub with the real key entry while the old router is in use.
- [ ] Write the site's config from the sheet. `crates/config/ingress.toml` has the policy of the present routers with made-up values. `omniactl config check FILE` must say "good", without warnings that nobody understands.
- [ ] The other site's key in it: if that site still has its old router, the old router's key.
- [ ] Install as in [install.md](install.md), with the image in **both** slots (`mkdisk ... --slot-a IMAGE --slot-b IMAGE --config FILE`). Make a disk of its own for each router.
- [ ] At the first start copy both public keys from the serial console to the site sheet, and check them with `omniactl keys`. The tunnel key is NEW-KEY above.
- [ ] From a LAN port: `omniactl psk add NAME FILE` for both names in the config. `omniactl status` then shows "hub uses" and "site uses" with these names, and not "IS NOT STORED". If the config has a login in `[telemetry_tls]`, also `omniactl login add NAME --user USER FILE`.
- [ ] A computer on a LAN port gets an address in the right range, reaches the internet through the bench network and resolves names. Fixed addresses and forwards work, as far as they can be tried.
- [ ] Pull the plug and start it again. `omniactl status` still shows a good disk and every service running. Its keys are the same.
- [ ] Install the same image once with `omniactl flash`, to see that updates work.
- [ ] Label the router: site, WAN port, LAN ports.

Set these in the shell for each router:

```
export OMNIA_ROUTER=ADDRESS OMNIA_ROUTER_KEY=ROUTER-ADMIN-KEY OMNIA_KEY=ADMIN-KEY-FILE
```

## 5. Moving a site

### Which site first

**Owner** decides. Recommended: the site where the owner can be in person, and stay for some hours, and whose outage hurts less. If they differ, take the one where the owner can be. Leave at least a week before the second, so that problems that need time show up once and not twice. **Owner:** how long.

Between the two moves one site has the new system and one has OpenWrt. This differs from the final state in one point: the new router learns where the other site is from `hubd`, and OpenWrt does not register there. So for that time **OpenWrt must call the new router**. This was tried in QEMU, with a router made of Linux's own WireGuard in place of OpenWrt: the site tunnel came up at once, with ping, DNS and the NAS boxes' tunnel through it.

- The peer entry for this site on the other site's OpenWrt needs an endpoint and a keepalive of 25 s. The new router then answers to wherever the packets come from.
- The endpoint is the new router's WAN address and its `tunnel.port`. That address may differ from the old router's. If a public name follows it today, find out who updates that name: if the old router does, it stops now.
- **OpenWrt does not use a changed peer until its interface starts again.** Tried with 25.12.6 on the bench: after `uci commit network` and `/etc/init.d/network reload` the settings showed the new key, and WireGuard went on with the old one, without a word. `ifup INTERFACE` applies it. That makes the whole interface anew, and every tunnel on it stops for a moment: the one to the hub for 0.8 s. Always look at `wg show INTERFACE peers` afterwards.
- Coming through one of these tunnels was not tried. A mistake in the settings cuts you off then, so do it from that site's LAN, or have somebody there who can restart the router.
- Write down the old entry before: public key, preshared key, endpoint and keepalive. Section 6 needs them.
- If the WAN address of the new site changes in that time, the site tunnel stays down until someone corrects the endpoint. If the other one changes, it repairs itself.
- Leave `[nas]` out of the config. Backups between the NAS boxes then use the site tunnel. If that is not possible or too slow, pause them. **Owner** decides.

### The day before

- [ ] Shorten the lease time on the old router, to an hour for example. Devices then notice the new one sooner.
- [ ] Try every row of section 3 and note the result.
- [ ] Save the old router's settings to another machine.
- [ ] Bring: the new router with its power supply, the old one's cable layout as a photo, serial adapter, a computer with `omniactl`, both keys and this page **offline**, a phone with mobile data that reaches the hub.
- [ ] Agree when to give up. Recommended: if the internet does not work after 15 minutes, or a tunnel after 45, go back (section 6).

### Before the old router is unplugged

- [ ] The new router, with power but **without any cable to the network**, starts. With a computer on its LAN port, `omniactl status` shows the right version, no "ON TRIAL", a good disk and all services running. Then disconnect the computer.
- [ ] You can log in to the hub over mobile data, and both `forward` and `back` files are there, with the right keys.
- [ ] You can reach the other site's router in a way that does not need this site: from the hub, or someone there.
- [ ] No backup, update or call is running. People at the site know.

### The change

Expect 5 to 15 minutes without internet.

1. [ ] On the old router: `ifdown wan`, which may give its address back to the ISP. Then switch it off.
2. [ ] Move the WAN cable, then the LAN cables. Do not connect both routers to the LAN at the same time: they have the same address.
3. [ ] Start the new router. Disconnect the computer that you use from the LAN for a moment, so that it asks for an address anew. It gets an address, and `omniactl status` shows a WAN address, without "NOT A PUBLIC ADDRESS".
   - No WAN address: switch the fiber box off and on, and wait 5 minutes. Some providers accept only the device that they saw first, for a while.
4. [ ] Open a web page. If this works, the site is usable, and the rest is less urgent. Devices that did not notice the change still send to the old router's Ethernet address. The new router tells them its own several times in the first half minute, and most listen. The others need up to a minute, or their cable or Wi-Fi off and on.
5. [ ] On the hub: run `forward-SITE`. Within a minute `omniactl status` shows the hub "up" and DNS "through the hub".
6. [ ] The other site gets the new key:
   - **with OpenWrt:** replace the key of the peer for this site, and its endpoint. Set the preshared key of the site tunnel, if it had none. Remove the old peer rather than leaving it. Then `ifup INTERFACE`, and `wg show INTERFACE peers` must list NEW-KEY;
   - **with the new system:** put NEW-KEY into its `[tunnel.site]` and run `omniactl config apply --allow-loss FILE`, from its LAN or through the hub. The option is needed because the site tunnel may still count as working. It switches off the check of the other connections too, so look at `omniactl status` right after.
7. [ ] `omniactl status` shows the site "up".

### After it

- [ ] Every row of section 3, compared with the results from before.
- [ ] Fixed devices have their addresses: `omniactl leases` for the others, `ping` for those with fixed ones. Names of LAN devices appear only when they have renewed their lease.
- [ ] Devices that still seem dead: disconnect and connect them.
- [ ] From outside: the forwards work, and nothing else answers.
- [ ] A large file from and to the internet, and to the other site. Compare the speed with before.
- [ ] Restart the router once by pulling its plug, while you are there. Everything must return without help.
- [ ] Make the change of the hub's provisioning and run it. Check that the tunnel stays up.
- [ ] Leave the old router there, switched off and labelled, with section 6 on paper. Someone at the site knows where it is.
- [ ] After an hour and after a day: `omniactl status`. No service has restarted, the disk is good, the last reset is the one you made.

### After the second site

- [ ] On the first site: the second one's NEW-KEY (step 6), and `[nas]` on **both**. Then watch one backup from start to end.
- [ ] Both routers find each other through `hubd`: disconnect the WAN cable of one router for some minutes, so that the WAN address may change, and see the site tunnel return within a few minutes.
- [ ] **Owner:** when the old routers may be used for something else. Recommended: not before a month and one system update without trouble. Keep one as a spare.

## 6. Going back

Takes a few minutes. Someone without experience can do steps 2 and 3, after which the internet works.

1. [ ] If the new router still answers, save `omniactl status` and `omniactl logs` first, and `wg show` on the hub. The log is only in memory: it is lost when the power goes. Do not let this hold you up if the site has no internet.
2. [ ] Switch the new router off. Then move the WAN cable and the LAN cables to the old one, and start it. Never connect both routers to the LAN at the same time: they have the same address.
3. [ ] Wait 3 minutes, and switch the fiber box off and on if there is no internet. Disconnect and connect every device that has none: OpenWrt does not tell the LAN that another router is there now. It takes about half a minute to start, after which a Linux computer on the bench found it by itself, but others may go on sending to the new router for longer.
4. [ ] On the hub: `back-SITE`. If the provisioning was changed already, undo that too.
5. [ ] The other site gets the old entry back:
   - the old key, and the preshared key that belonged to it;
   - **with OpenWrt** also the endpoint and the keepalive. The provider may have given the old router another address than before, so look at its WAN address first, and use that. Here too, only `ifup INTERFACE` makes OpenWrt use it.
6. [ ] Section 3 again.

If only the hub tunnel fails, the site still has internet, and DNS uses public resolvers. That is no reason to hurry. Look for the cause first: `omniactl logs`, and `wg show` on the hub.

Do not change the new router after that. It can be examined on the bench. Its keys stay valid for the next try.

## 7. What can go wrong

| What you see | Likely cause | What to do |
|---|---|---|
| No WAN address | The ISP holds on to the old router, or needs more than DHCP | Switch the fiber box off and on, wait. Otherwise go back |
| WAN address, but "NOT A PUBLIC ADDRESS" | The ISP translates addresses | The internet and the hub work. The other site must be reachable instead, or the ISP asked for a public address |
| Internet, but the hub is down | `forward-SITE` not run, wrong key, or the hub's provisioning has put the old key back | `wg show` on the hub: is there a handshake for NEW-KEY? |
| The hub loses the old router while the new one is on the bench | The new key was added early and took the addresses | `back-SITE` |
| `status` shows "IS NOT STORED", or "PRESHARED KEYS CANNOT BE READ" | The preshared key was never stored, or the disk is damaged | From the LAN: `omniactl psk add`; [install.md](install.md), "The first start" |
| No numbers arrive | `omniactl logs` says why: the login is not stored or not accepted, the certificate does not fit, no answer | Architecture, section 9.6 |
| `status` shows the right names, but the hub or the site never answers a handshake | The preshared keys differ. WireGuard does not say so | `omniactl psk add` under a new name, and a config with that name |
| Hub up, site down | The other site has the old key, or OpenWrt there has the new one only in its settings (`wg show`); between the moves: OpenWrt's endpoint is wrong; after them: `hubd` does not run, or names differ | Step 6; log of `hubd` |
| Hub up, but `status` shows "PUBLIC RESOLVERS" | The hub's DNS does not answer through the tunnel | Check its DNS and firewall. Until then names of the hub do not resolve |
| Tunnel was up and stays down after a restart, handshakes arrive but are refused | The router lost its time mark, so its timestamps look old | Remove its peer entry and add it again, on the hub and at the other site |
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
- [ ] Hub: access without the tunnels, place of `hubd`, change of the keys in the provisioning, list of what the monitoring checks.
- [ ] Between the moves: how OpenWrt finds the new router, and what happens to the backups.
- [ ] Where the signing keys are kept, which SSH keys may log in, and who else has one.
- [ ] `boot_targets=mmc0` in U-Boot.
- [ ] When the old routers are free.
