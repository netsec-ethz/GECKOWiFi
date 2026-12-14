# Troubleshooting the testbed

The dashboard (`lab/dashboard/`) diagnoses most of these and offers a fix
button. This is the reference for doing it by hand. Addresses and roles are in
[../lab/README.md](../lab/README.md).

## Laptop and WSL

**No map server, or no SSH to the routers.** The USB Ethernet adapter
(`Ethernet 4`) must have `192.168.137.1`. Internet Connection Sharing sometimes
drops it, especially after the laptop changes WiFi networks, and the adapter
falls back to a `169.254.x.x` address. Re-add it as administrator:

```powershell
New-NetIPAddress -InterfaceAlias 'Ethernet 4' -IPAddress 192.168.137.1 -PrefixLength 24
```

If that doesn't help, the sharing service has usually frozen; restart the laptop.

**Map server exits with `failed to connect to 127.0.0.1:8090`.** Trillian isn't
running. Start Docker Desktop (its containers come back on their own), then the
map server again.

**Routers have no internet** (SSH and the map server work, but `example.com`
doesn't). ICS stopped forwarding. Re-enable sharing on the WiFi adapter
(Properties → Sharing, home network `Ethernet 4`); if that fails, reboot. Only
package installs and the portal's "internet after login" need this; the checks
themselves don't.

**The map server or FreeRADIUS isn't reachable from the routers.** Confirm WSL
is in mirrored networking (`networkingMode=mirrored` in `.wslconfig`, then
`wsl --shutdown`). Without it, WSL has its own address and the routers can't
reach these services.

## Reaching the servers

```powershell
curl.exe http://192.168.137.1:1234/                                 # map server (404 = reachable)
curl.exe http://192.168.137.1:1234/v1/named/realm/uni-wipkingen.ch  # realm records (200, binary)
```

A firewall rule limits each port to `192.168.137.0/24`; `lab/eduroam/firewall-rules.ps1`
(as administrator) creates them.

## Routers

```bash
ssh mango-a "ping -c3 1.1.1.1"                       # router has internet?
ssh mango-a "ndsctl json"                            # portal clients and their auth state
ssh mango-a "ndsctl deauth <mac>"                    # log a client out to see the portal again
ssh mango-a "logread -f"                             # live log (hostapd, RADIUS, openNDS)
```

**`ssh mango-b` fails but A is up.** B is reached through A (`ProxyJump`), so A
must be up first. After an openNDS change on A, note that openNDS once rejected
A's own replies to its LAN, which broke the jump; `/usr/sbin/gecko-opennds-fix`
(installed on A, run from cron) is the workaround.

**Cable drops.** The laptop-to-A USB Ethernet link has dropped intermittently
(cable or adapter). A login during a drop times out; the next one works. Check
with `ssh mango-a "dmesg | grep 'link down'"`.

## Tablet

```powershell
adb shell "dumpsys wifi | grep -m1 mWifiInfo"        # which access point, which security
adb shell ping -c3 1.1.1.1                           # real connectivity (not just the WiFi icon)
adb logcat -s PortalDiscovery PortalCheckLog CertProbe NetworkObserver GeckoClient OnboardingSession
```

**"Connected" but nothing loads.** The WiFi icon only means the tablet
associated with the router. Check with `adb shell ping 1.1.1.1`.

**No location indoors.** Without internet the tablet often has no fix. Mock one
(developer options, or adb):

```
adb shell appops set com.android.shell android:mock_location allow
adb shell cmd location providers add-test-provider gps
adb shell cmd location providers set-test-provider-enabled gps true
adb shell cmd location providers set-test-provider-location gps --location 47.37643,8.54674 --accuracy 15
```

Remove it afterwards with `... remove-test-provider gps`.

**A manually saved enterprise network wins over the app's profile.** Android
prefers a network the user saved to a suggestion. Forget any hand-saved
`eduroam-lab` on the tablet before an enterprise run.
