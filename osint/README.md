# 🕵️ OSINT (Open Source Intelligence)

> **Goal:** Find information about people, places, or organizations using only public sources.

---

## Table of Contents
1. [Username & People Recon](#1-username--people-recon)
2. [Image & Geolocation](#2-image--geolocation)
3. [Domain & Website Recon](#3-domain--website-recon)
4. [Social Media Investigation](#4-social-media-investigation)
5. [Email Investigation](#5-email-investigation)
6. [Metadata & Document OSINT](#6-metadata--document-osint)
7. [Reverse Image Search](#7-reverse-image-search)

---

## 1. Username & People Recon

### Username Search
```bash
# sherlock — search username across 300+ platforms
pip install sherlock-project
sherlock username
sherlock username --timeout 10 --print-found

# whatsmyname
python3 whatsmyname.py -u username

# Online: https://whatsmyname.app/
# Online: https://namechk.com/
# Online: https://usersearch.org/
```

### People Search
```
# Public records
https://www.spokeo.com/
https://www.whitepages.com/
https://pipl.com/
https://hunter.io/          (professional email finder)

# LinkedIn
Search: "Name" site:linkedin.com

# Google dork for person
"First Last" site:twitter.com OR site:linkedin.com OR site:github.com
"First Last" "email" OR "contact"
"First Last" filetype:pdf
```

### Phone Number Lookup
```
https://www.truecaller.com/
https://www.numverify.com/
https://www.phoneinfoga.tools/ (or run phoneinfoga locally)

phoneinfoga scan -n "+40XXXXXXXXX"
```

---

## 2. Image & Geolocation

### Step-by-Step: Geolocate a Photo

**Step 1 — Check EXIF metadata**
```bash
exiftool photo.jpg | grep -i "GPS\|Location\|Lat\|Lon"
# GPS Latitude: 45 deg 45' 14.40" N
# GPS Longitude: 21 deg 13' 55.00" E
# → Paste into Google Maps
```

**Step 2 — Visual landmark identification**
- Look for: signs, flags, architecture style, vegetation, vehicles, road markings
- Sun position → compass direction + time of day
- License plates → country/region
- Electrical outlet style → country
- Language on signs

**Step 3 — Tools**
```
Google Street View — verify on-the-ground match
https://www.geospy.ai/          — AI geolocation from photo
https://geoestimation.com/      — ML geolocation
https://www.mapillary.com/      — crowdsourced street-level photos
https://maps.google.com/        — terrain + satellite comparison
https://www.bing.com/maps       — sometimes better satellite

GeoGuessr (practice): https://www.geoguessr.com/
```

**Step 4 — Shadow analysis**
```
https://www.suncalc.org/        — sun position by location+time
Compare shadow direction/length with known sun angles
```

### Aircraft / Ship Tracking
```
https://www.flightradar24.com/  — real-time aircraft
https://www.marinetraffic.com/  — ships
https://www.adsbexchange.com/   — unfiltered aircraft (military visible)
https://globe.adsbexchange.com/ — map view
```

---

## 3. Domain & Website Recon

### WHOIS & DNS
```bash
whois target.com
dig target.com ANY
dig target.com MX
nslookup target.com
host target.com

# Subdomains
subfinder -d target.com
amass enum -d target.com
sublist3r -d target.com
# Online: https://dnsdumpster.com/
# Online: https://crt.sh/?q=%.target.com  (SSL cert transparency logs!)
```

### Historical Data
```
# Wayback Machine — old versions of site
https://web.archive.org/web/*/target.com

# DNS history
https://securitytrails.com/
https://viewdns.info/

# Old page source may contain flags, comments, credentials
```

### Google Dorking
```
site:target.com              # all indexed pages
site:target.com filetype:pdf # PDF files
site:target.com inurl:admin  # admin pages
site:target.com intitle:"index of" # directory listings
site:target.com "flag{"      # literal flag string
intext:"flag{" site:target.com
"target.com" ext:sql OR ext:env OR ext:bak  # exposed files
cache:target.com             # Google cache
```

### Exposed Files & Config
```
# Common sensitive paths to check:
/.env
/.git/config
/robots.txt
/sitemap.xml
/backup.zip
/database.sql
/config.php.bak
/.htpasswd
/admin
/wp-config.php
/phpinfo.php
```

### Shodan (Internet-connected devices)
```
# https://www.shodan.io/
# Queries:
hostname:target.com
org:"Company Name"
ssl:"target.com"
ip:x.x.x.x
port:21 org:"Company"   # FTP servers
```

---

## 4. Social Media Investigation

### Twitter/X
```
# Advanced search
https://twitter.com/search-advanced
from:username since:2023-01-01 until:2023-12-31
"keyword" near:"city" within:10mi
to:username

# Export tweets
https://github.com/twintproject/twint
twint -u username --csv -o tweets.csv

# Deleted tweets
https://cacheview.nl/
https://web.archive.org/
```

### Instagram
```
# View without account
https://www.imginn.com/username/
https://www.picuki.com/profile/username

# Metadata from posts
Download image → exiftool image.jpg
```

### Reddit
```
https://www.reddit.com/user/username/
# Old/deleted content:
https://unddit.com/
https://camas.github.io/reddit-search/
```

### Facebook
```
# Even private profiles leak info:
Search: site:facebook.com "Name"
Check: About, friends lists (sometimes public), check-ins

# Graph search (still partially works):
https://www.facebook.com/search/
```

### Discord
```
# User ID → profile
https://discord.id/
# Or in Discord: type @username → click → Copy ID

# Server search
https://disboard.org/
https://discord.me/
```

---

## 5. Email Investigation

### Email Verification & Source
```bash
# Who owns this email domain?
whois email.com

# Check if email exists (SMTP)
telnet mail.target.com 25
EHLO test.com
MAIL FROM: <test@test.com>
RCPT TO: <target@target.com>
# 250 = exists, 550 = doesn't exist

# Online tools
https://hunter.io/email-verifier    # verify email
https://haveibeenpwned.com/         # breach check
https://emailrep.io/                # reputation check
```

### Email Header Analysis
```
# Paste full email header:
https://mxtoolbox.com/EmailHeaders.aspx
https://toolbox.googleapps.com/apps/messageheader/

# What to look for:
- Originating IP (X-Originating-IP, Received: from)
- Mail server path
- Spoofing indicators (SPF/DKIM fail)
- Timezone of sender
```

---

## 6. Metadata & Document OSINT

```bash
# Image EXIF
exiftool *.jpg
exiftool -csv *.jpg > metadata.csv    # batch export

# PDF metadata
exiftool document.pdf
pdfinfo document.pdf

# Office documents
exiftool document.docx
# Unzip docx → check docProps/core.xml for author, revision history

# Key fields:
# Creator / Author → real name
# Last Modified By → who edited last
# GPS → location photo was taken
# Software → editing tool used (can reveal OS, version)
# Thumbnail → embedded small version of original (before edits!)
```

### Extract Hidden Thumbnail
```bash
# Original photo before cropping might be in EXIF thumbnail
exiftool -ThumbnailImage -b photo.jpg > thumbnail.jpg
```

---

## 7. Reverse Image Search

### Tools (use all of them!)
```
Google Images:       https://images.google.com → camera icon
Bing Visual Search:  https://www.bing.com/visualsearch
Yandex Images:       https://yandex.com/images/  ← best for faces/locations
TinEye:              https://tineye.com/           ← finds exact copies
PimEyes:             https://pimeyes.com/          ← face search
```

### Workflow
1. Try Google Images first
2. Try Yandex — often finds results Google misses, especially for European/Russian content
3. Try TinEye for finding earliest occurrence of the image
4. If person: try PimEyes
5. Crop to specific landmark/object and search that portion

### OSINT Framework (everything indexed)
```
https://osintframework.com/   ← huge tree of every OSINT tool by category
https://start.me/p/b5ynOQ/   ← OSINT toolkit bookmark collection
```

### 🔗 References
- https://github.com/jivoi/awesome-osint
- https://osintframework.com/
- https://www.bellingcat.com/resources/how-tos/  (professional OSINT guides)
- https://inteltechniques.com/tools/
